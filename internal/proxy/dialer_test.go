package proxy

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tunnelpilot/internal/config"
)

// TestProxyHandshakeHonorsDeadline 验证 TCP 接受但不响应协议时，握手仍受调用期限限制。
func TestProxyHandshakeHonorsDeadline(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, c)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	p := config.DefaultProfile()
	p.ProxyServers[0].Port = uint16(listener.Addr().(*net.TCPAddr).Port)
	start := time.Now()
	conn, err := New().Dial(ctx, config.RuleAction{Type: config.ActionProxy, ProxyID: 100}, p, "example.com:443")
	if conn != nil {
		conn.Close()
	}
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("握手没有按期限结束", err)
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("握手失败后连接未释放")
	}
}

// TestOutboundDNSBypassesSystemResolver 验证 TCP/UDP 的域名拨号使用独立 DNS，真实解析目标不会再进入系统 DNS。
func TestOutboundDNSBypassesSystemResolver(t *testing.T) {
	dnsSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsDone := make(chan struct{})
	server := &dns.Server{PacketConn: dnsSocket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		}
		w.WriteMsg(r)
	})}
	go func() { defer close(dnsDone); server.ActivateAndServe() }()
	defer func() { server.Shutdown(); dnsSocket.Close(); <-dnsDone }()
	original := directDNSServers
	directDNSServers = []string{dnsSocket.LocalAddr().String()}
	defer func() { directDNSServers = original }()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err == nil {
			c.Close()
		}
	}()
	d := New()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	target := net.JoinHostPort("only-in-local-test.invalid", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	conn, err := d.Dial(ctx, config.RuleAction{Type: config.ActionDirect}, config.DefaultProfile(), target)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	udp, err := d.DialUDP(ctx, "only-in-local-test.invalid:54321")
	if err != nil {
		t.Fatal(err)
	}
	udp.Close()
}

// TestMissingProxyAndChainMemberFailClosed 验证失效引用不能偷偷改用其它代理或跳过链中一跳。
func TestMissingProxyAndChainMemberFailClosed(t *testing.T) {
	p := config.DefaultProfile()
	p.ProxyChains = []config.ProxyChain{{ID: 7, Type: config.ChainSimple, ProxyIDs: []int{100, 999}}}
	for _, action := range []config.RuleAction{{Type: config.ActionProxy, ProxyID: 999}, {Type: config.ActionChain, ChainID: 7}} {
		conn, err := New().Dial(context.Background(), action, p, "example.com:443")
		if conn != nil {
			conn.Close()
		}
		if err == nil {
			t.Fatal("不存在的代理引用应失败")
		}
	}
}
