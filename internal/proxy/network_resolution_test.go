package proxy

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tunnelpilot/internal/config"
)

// TestDirectUsesRuleResolvedAddresses 验证 TCP 与 UDP 都能复用规则选定的地址，无需再查测试域名。
func TestDirectUsesRuleResolvedAddresses(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	target := net.JoinHostPort("test-only.invalid", strconv.Itoa(port))
	ip := netip.MustParseAddr("127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	dialer := New()
	tcp, err := dialer.Dial(ctx, config.RuleAction{Type: config.ActionDirect}, nil, target, ip)
	if err != nil {
		t.Fatal(err)
	}
	tcp.Close()
	udp, err := dialer.DialUDP(ctx, target, ip)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if udp.RemoteAddr().String() != listener.Addr().String() {
		t.Fatalf("UDP 拨号没有使用规则选定的地址: %s", udp.RemoteAddr())
	}
}

// TestResolveIPv4SwitchesAfterSilentUpstream 验证主 DNS 不回包时在限制时间内尝试备用 DNS。
func TestResolveIPv4SwitchesAfterSilentUpstream(t *testing.T) {
	primary, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	secondary, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer secondary.Close()
	started := make(chan struct{})
	server := &dns.Server{PacketConn: secondary, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		msg := new(dns.Msg).SetReply(q)
		msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 10)}}
		if err := w.WriteMsg(msg); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	defer func() {
		if err := server.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dialer := New()
	dialer.SetDNSUpstreams([]string{primary.LocalAddr().String(), secondary.LocalAddr().String()})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := dialer.ResolveIPv4(ctx, "test-only.invalid.")
	if err != nil || len(got) != 1 || got[0].String() != "192.0.2.10" {
		t.Fatalf("备用 DNS 未返回 IPv4: %v, %v", got, err)
	}
}
