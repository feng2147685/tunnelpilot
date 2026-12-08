package tunengine

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"tunnelpilot/internal/config"
)

// packetReply 保存 TUN 回包，便于核查响应源和负载。
type packetReply struct {
	address M.Socksaddr
	payload string
}

// testPacketConn 模拟 TUN 会话，写回立即释放 buffer，与 sing-tun 的所有权一致。
type testPacketConn struct {
	input  chan []byte
	output chan packetReply
	done   chan struct{}
	once   sync.Once
}

// newPacketConn 创建隔离会话；param 无；返回可以显式关闭的双向数据通道。
func newPacketConn() *testPacketConn {
	return &testPacketConn{input: make(chan []byte, 4), output: make(chan packetReply, 4), done: make(chan struct{})}
}

// ReadPacket 等待测试输入；param buffer 为目标缓冲区；关闭时返回 io.EOF。
func (c *testPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case data := <-c.input:
		_, err := buffer.Write(data)
		return M.Socksaddr{}, err
	case <-c.done:
		return M.Socksaddr{}, io.EOF
	}
}

// WritePacket 捕获回包并释放 buffer；param buffer/address 为负载与响应源；关闭时返回错误。
func (c *testPacketConn) WritePacket(buffer *buf.Buffer, address M.Socksaddr) error {
	defer buffer.Release()
	select {
	case c.output <- packetReply{address, string(buffer.Bytes())}:
		return nil
	case <-c.done:
		return net.ErrClosed
	}
}

// Close 结束会话；param 无；返回成功，允许两个方向重复清理。
func (c *testPacketConn) Close() error { c.once.Do(func() { close(c.done) }); return nil }

// LocalAddr 提供测试本地端点；param 无；返回占位地址。
func (c *testPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

// SetDeadline 接受测试期限；param t 为期限；实际生命周期由 done 控制，返回成功。
func (c *testPacketConn) SetDeadline(t time.Time) error { return nil }

// SetReadDeadline 接受读期限；param t 为期限；返回成功。
func (c *testPacketConn) SetReadDeadline(t time.Time) error { return nil }

// SetWriteDeadline 接受写期限；param t 为期限；返回成功。
func (c *testPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// udpEcho 创建真实回环 UDP 回显服务；param t 为测试；返回系统分配端口的服务端。
func udpEcho(t *testing.T) net.PacketConn {
	t.Helper()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			if _, err := server.WriteTo(buffer[:n], addr); err != nil {
				return
			}
		}
	}()
	return server
}

// checkUDPExchange 验证连续回包地址、buffer 所有权以及双向结束。
// param t/h/destination 为测试路由；失败通过测试报告，所有 socket 由调用者和 handler 清理。
func checkUDPExchange(t *testing.T, h *Handler, destination M.Socksaddr) {
	t.Helper()
	conn := newPacketConn()
	defer conn.Close()
	source := M.ParseSocksaddr("198.18.0.0:0")
	rec := h.newRecord("udp", source, destination)
	done := make(chan struct{})
	go func() { defer close(done); h.handleUDP(context.Background(), conn, rec, source, destination) }()
	for _, payload := range []string{"first", "second"} {
		conn.input <- []byte(payload)
		select {
		case reply := <-conn.output:
			if reply.address != destination || reply.payload != payload {
				t.Fatalf("回包错误: %+v", reply)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("UDP 回包超时")
		}
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP 一侧结束后会话仍挂起")
	}
}

// TestUDPDirectRepliesAndShutdown 验证真实 UDP 直连连续收发及及时结束。
func TestUDPDirectRepliesAndShutdown(t *testing.T) {
	server := udpEcho(t)
	checkUDPExchange(t, testHandler(config.DefaultProfile()), M.ParseSocksaddr(server.LocalAddr().String()))
}

// TestUDPProxyRepliesAndShutdown 验证 SOCKS5 UDP 关联与 Fake-IP 回包源。
func TestUDPProxyRepliesAndShutdown(t *testing.T) {
	udp := udpEcho(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		ctrl, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer ctrl.Close()
		if err := ctrl.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			serverDone <- err
			return
		}
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(ctrl, greeting); err != nil {
			serverDone <- err
			return
		}
		if _, err := ctrl.Write([]byte{5, 0}); err != nil {
			serverDone <- err
			return
		}
		request := make([]byte, 10)
		if _, err := io.ReadFull(ctrl, request); err != nil {
			serverDone <- err
			return
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		_, err = ctrl.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		if err == nil {
			_, err = io.Copy(io.Discard, ctrl)
		}
		serverDone <- err
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	p := config.DefaultProfile()
	p.ProxyServers = []config.ProxyServer{{ID: 100, Protocol: config.ProtocolSOCKS5, Address: "127.0.0.1", Port: uint16(port)}}
	p.Rules = []config.Rule{{Enabled: true, Name: "UDP proxy", Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}}}
	h := testHandler(p)
	ip, ok := h.fakeip.Allocate("example.com")
	if !ok {
		t.Fatal("无法分配 Fake-IP")
	}
	checkUDPExchange(t, h, M.SocksaddrFrom(ip, 443))
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 控制连接未关闭")
	}
}

// TestUDPUnsupportedProxyDoesNotDialDirect 验证不支持 UDP 的代理不会泄漏成直连。
func TestUDPUnsupportedProxyDoesNotDialDirect(t *testing.T) {
	p := config.DefaultProfile()
	p.ProxyServers[0].Protocol = config.ProtocolHTTPS
	p.Rules = []config.Rule{{Enabled: true, Name: "HTTPS", Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}}}
	h := testHandler(p)
	c := newPacketConn()
	source, destination := M.ParseSocksaddr("198.18.0.0:0"), M.ParseSocksaddr("127.0.0.1:53")
	rec := h.newRecord("udp", source, destination)
	h.handleUDP(context.Background(), c, rec, source, destination)
	select {
	case <-c.done:
	default:
		t.Fatal("拒绝后未关闭会话")
	}
	if h.Snapshot(1)[0].Status != "failed" {
		t.Fatal("未报告代理不支持 UDP")
	}
}

// TestTCPHalfCloseDeliversResponse 验证客户端发送 FIN 后，等待 EOF 的服务仍能回传完整响应。
func TestTCPHalfCloseDeliversResponse(t *testing.T) {
	remote, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	go func() {
		c, err := remote.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, err := io.ReadAll(c)
		if err == nil {
			io.WriteString(c, "reply:"+string(data))
		}
	}()
	inbound, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	client, err := net.Dial("tcp4", inbound.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := inbound.Accept()
	if err != nil {
		t.Fatal(err)
	}
	h := testHandler(config.DefaultProfile())
	source := M.ParseSocksaddr("127.0.0.1:0")
	destination := M.ParseSocksaddr(remote.Addr().String())
	rec := h.newRecord("tcp", source, destination)
	done := make(chan struct{})
	go func() { defer close(done); h.handleTCP(context.Background(), conn, rec, source, destination) }()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "request"); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(client)
	if err != nil || string(data) != "reply:request" {
		t.Fatalf("半关闭响应失败: %q %v", data, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TCP 会话未结束")
	}
}

// TestUDPCancellationClosesBlockedReaders 验证空闲会话取消时两个阻塞读都能结束。
func TestUDPCancellationClosesBlockedReaders(t *testing.T) {
	server := udpEcho(t)
	h := testHandler(config.DefaultProfile())
	c := newPacketConn()
	defer c.Close()
	source := M.ParseSocksaddr("198.18.0.0:0")
	destination := M.ParseSocksaddr(net.JoinHostPort("127.0.0.1", strconv.Itoa(server.LocalAddr().(*net.UDPAddr).Port)))
	rec := h.newRecord("udp", source, destination)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.handleUDP(ctx, c, rec, source, destination) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("取消后未结束")
	}
}

// TestStoppedCachedFakeIPTCPStillConnects 验证上游代理持有旧 Fake-IP 时，不重启应用仍可经兼容通道获得响应。
func TestStoppedCachedFakeIPTCPStillConnects(t *testing.T) {
	remote, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	go func() {
		c, err := remote.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, err := io.ReadAll(c)
		if err == nil {
			io.WriteString(c, "cached:"+string(data))
		}
	}()
	inbound, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	client, err := net.Dial("tcp4", inbound.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := inbound.Accept()
	if err != nil {
		t.Fatal(err)
	}
	p := config.DefaultProfile()
	p.Rules = []config.Rule{{Enabled: true, Name: "阻断", Action: config.RuleAction{Type: config.ActionBlock}}}
	h := testHandler(p)
	ip, ok := h.fakeip.Allocate("localhost")
	if !ok {
		t.Fatal("映射失败")
	}
	h.SetBypass(true)
	source := M.ParseSocksaddr("127.0.0.1:0")
	destination := M.SocksaddrFrom(ip, uint16(remote.Addr().(*net.TCPAddr).Port))
	rec := h.newRecord("tcp", source, destination)
	done := make(chan struct{})
	go func() { defer close(done); h.handleTCP(context.Background(), conn, rec, source, destination) }()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "request"); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(client)
	if err != nil || string(data) != "cached:request" {
		t.Fatalf("旧假地址访问失败: %q %v", data, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("兼容会话未结束")
	}
}
