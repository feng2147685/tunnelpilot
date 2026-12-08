package tunengine

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"tunnelpilot/internal/config"
	"tunnelpilot/internal/fakeip"
	"tunnelpilot/internal/proc"
	"tunnelpilot/internal/proxy"
	"tunnelpilot/internal/rule"
)

// testHandler 构建不修改系统状态的 TUN 处理器；param profile 为规则；返回隔离处理器。
func testHandler(profile *config.Profile) *Handler {
	return NewHandler(proc.NewResolver(time.Second), rule.New(profile), proxy.New(), fakeip.New(netip.MustParsePrefix("198.18.0.0/15")), nil)
}

// dnsQuery 编码测试 DNS 问题；param t 为测试，qtype 为类型；返回原始报文。
func dnsQuery(t *testing.T, qtype uint16) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("Example.COM.", qtype)
	data, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestDNSDefersApplicationAndPortDecision 验证 DNS 阶段保留域名，后续真实端口仍可命中规则。
func TestDNSDefersApplicationAndPortDecision(t *testing.T) {
	p := config.DefaultProfile()
	p.Rules = append([]config.Rule{{Enabled: true, Name: "HTTPS", Targets: []string{"*.com"}, Ports: []string{"443"}, Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}}}, p.Rules...)
	h := testHandler(p)
	data, err := h.dnsResponse(context.Background(), dnsQuery(t, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(data); err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("DNS 无 A 记录: %v", resp)
	}
	addr, ok := netip.AddrFromSlice(resp.Answer[0].(*dns.A).A)
	if !ok {
		t.Fatal("无效 IP")
	}
	d := h.decide(context.Background(), false, M.ParseSocksaddr("127.0.0.1:0"), M.SocksaddrFrom(addr.Unmap(), 443), 443)
	if d.domain != "example.com" || d.action.Type != config.ActionProxy {
		t.Fatalf("分流错误: %+v", d)
	}
}

// TestDNSAAAAIsEmpty 验证 AAAA 不被错误回答为 A，也不分配 Fake-IP。
func TestDNSAAAAIsEmpty(t *testing.T) {
	h := testHandler(config.DefaultProfile())
	data, err := h.dnsResponse(context.Background(), dnsQuery(t, dns.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(data); err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || len(h.fakeip.Mappings()) != 0 {
		t.Fatalf("AAAA 响应错误: %v", resp)
	}
}

// captureDNSWriter 保存响应源地址，并模拟底层接管 buffer 的所有权。
type captureDNSWriter struct {
	address M.Socksaddr
	data    []byte
}

// WritePacket 模拟真实写回；param packet 为待释放 buffer，address 为回包源；返回成功。
func (w *captureDNSWriter) WritePacket(packet *buf.Buffer, address M.Socksaddr) error {
	w.address = address
	w.data = append([]byte(nil), packet.Bytes()...)
	packet.Release()
	return nil
}

// TestDNSReplyUsesOriginalDestination 验证回包不得使用客户端地址作为源。
func TestDNSReplyUsesOriginalDestination(t *testing.T) {
	h := testHandler(config.DefaultProfile())
	writer := new(captureDNSWriter)
	source, destination := M.ParseSocksaddr("198.18.0.0:51000"), M.ParseSocksaddr("198.19.255.254:53")
	h.NewDNSPacket(dnsQuery(t, dns.TypeA), source, destination, writer)
	if writer.address != destination || len(writer.data) == 0 {
		t.Fatal("回包地址或数据错误")
	}
}

// TestDNSTCPHandlesConsecutiveQuestions 验证 TCP DNS 长度帧、连续请求及连接关闭。
func TestDNSTCPHandlesConsecutiveQuestions(t *testing.T) {
	h := testHandler(config.DefaultProfile())
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); defer server.Close(); h.handleDNSStream(context.Background(), server) }()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := dnsQuery(t, qt)
		frame := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(frame, uint16(len(q)))
		copy(frame[2:], q)
		if _, err := client.Write(frame); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(client, size[:]); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(client, data); err != nil {
			t.Fatal(err)
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(data); err != nil || resp.Question[0].Qtype != qt {
			t.Fatal("TCP DNS 响应错误", err)
		}
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TCP DNS 未退出")
	}
}
