package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// directDNSServers 是系统 DNS 接管期间使用的独立上游，地址必须为 IP，避免引导解析递归。
var directDNSServers = []string{"223.5.5.5:53", "119.29.29.29:53"}

// DirectDNSServers 返回内置直连 DNS 上游地址副本，供系统 DNS 接管选址复用。
func DirectDNSServers() []string {
	return append([]string(nil), directDNSServers...)
}

// dnsAttemptTimeout 限制单个上游的等待时间，保留切换备用服务器的时间。
const dnsAttemptTimeout = 1500 * time.Millisecond

// SetDNSUpstreams 更新经过配置校验的 DNS 上游，空列表使用默认值。
// @param servers 上游地址，复制后用于后续查询。
func (d *Dialer) SetDNSUpstreams(servers []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dnsUpstreams = append([]string(nil), servers...)
}

// dnsServers 返回本次解析使用的上游快照。
func (d *Dialer) dnsServers() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.dnsUpstreams) == 0 {
		return directDNSServers
	}
	return d.dnsUpstreams
}

// ExchangeDNS 使用绑定物理网卡的 socket 查询独立上游，不经过系统 resolver。
// param ctx 控制查询生命周期，query 为原始问题；返回保留记录类型与响应码的报文，上游全部失败时返回错误。
func (d *Dialer) ExchangeDNS(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, server := range d.dnsServers() {
		attempt, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
		client := &dns.Client{Net: "udp", Dialer: d.socketDialer(), Timeout: dnsAttemptTimeout}
		resp, _, err := client.ExchangeContext(attempt, query, server)
		if err == nil && resp.Truncated {
			client.Net = "tcp"
			resp, _, err = client.ExchangeContext(attempt, query, server)
		}
		cancel()
		if err == nil && resp.Rcode != dns.RcodeServerFailure && resp.Rcode != dns.RcodeRefused {
			return resp, nil
		}
		if err == nil {
			err = fmt.Errorf("DNS 上游返回 %s", dns.RcodeToString[resp.Rcode])
		}
		lastErr = err
	}
	return nil, fmt.Errorf("独立 DNS 查询失败: %w", lastErr)
}

// outboundResolver 为直连目标和代理服务器域名解析提供独立出口。
// param 无；返回强制使用 Go DNS 协议栈的解析器，避免接管后调用系统 DNS 得到 Fake-IP。
func (d *Dialer) outboundResolver() *net.Resolver {
	var next atomic.Uint64
	servers := d.dnsServers()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			server := servers[(next.Add(1)-1)%uint64(len(servers))]
			return d.dialDNS(ctx, network, server)
		},
	}
}

// dnsConn 限制 Go 解析器的 I/O 截止时间，保留底层连接的取消和关闭行为。
type dnsConn struct {
	net.Conn
	deadline time.Time
}

// SetDeadline 采用解析器给出的更短期限，避免一次丢包耗尽备用上游的预算。
func (c dnsConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() || deadline.After(c.deadline) {
		deadline = c.deadline
	}
	return c.Conn.SetDeadline(deadline)
}

// dnsPacketConn 暴露数据报接口，使 Go 解析器继续使用 UDP DNS 报文格式。
type dnsPacketConn struct {
	*net.UDPConn
	deadline time.Time
}

// SetDeadline 限制 UDP DNS 等待，并维持数据报接口。
func (c dnsPacketConn) SetDeadline(deadline time.Time) error {
	return (dnsConn{Conn: c.UDPConn, deadline: c.deadline}).SetDeadline(deadline)
}

// dialDNS 创建独立 DNS socket，并限制当前查询的读写时长。
func (d *Dialer) dialDNS(ctx context.Context, network, server string) (net.Conn, error) {
	attempt, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
	defer cancel()
	conn, err := d.socketDialer().DialContext(attempt, network, server)
	if err != nil {
		return nil, err
	}
	deadline, _ := attempt.Deadline()
	bounded := dnsConn{Conn: conn, deadline: deadline}
	if packets, ok := conn.(*net.UDPConn); ok {
		return dnsPacketConn{UDPConn: packets, deadline: deadline}, nil
	}
	return bounded, nil
}

// ResolveIPv4 为 Fake-IP 连接上的 IP/CIDR 规则获取真实 IPv4，不经过系统 DNS。
// param ctx 为期限，domain 为目标域名；返回真实地址，解析错误时调用方不得跳过前置规则。
func (d *Dialer) ResolveIPv4(ctx context.Context, domain string) ([]netip.Addr, error) {
	var lastErr error
	for _, server := range d.dnsServers() {
		attempt, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.socketDialer().DialContext(ctx, network, server)
		}}
		addresses, err := resolver.LookupNetIP(attempt, "ip4", domain)
		cancel()
		var dnsErr *net.DNSError
		if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			return addresses, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
	}
	return nil, lastErr
}
