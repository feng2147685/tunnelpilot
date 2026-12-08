package tunmgr

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"tunnelpilot/internal/tunengine"

	"github.com/sagernet/sing-tun"
	"tunnelpilot/internal/logx"
	"tunnelpilot/internal/netfix"
)

// trackedStack 隔离协议栈清理，不创建真实网络资源。
type trackedStack struct {
	tun.Stack
	events *[]string
}

// Close 记录栈的关闭顺序；param 无；返回成功。
func (s trackedStack) Close() error { *s.events = append(*s.events, "stack"); return nil }

// trackedDevice 隔离虚拟网卡清理，不调用系统网络接口。
type trackedDevice struct {
	tun.Tun
	events *[]string
}

// Close 记录网卡关闭顺序；param 无；返回成功。
func (d trackedDevice) Close() error { *d.events = append(*d.events, "device"); return nil }

// TestStopRetainsTunUntilDNSRestored 验证 DNS 失败时保留 TUN；重试成功后先恢复 DNS 再取消流与拆网卡。
func TestStopRetainsTunUntilDNSRestored(t *testing.T) {
	var events []string
	fail := true
	m := New(nil, nil, nil, logx.New(false))
	m.running = true
	m.ifName = "utun-test"
	m.dnsBackups = []netfix.DNSBackup{{Service: "Wi-Fi", Servers: []string{"192.0.2.53"}}}
	m.restoreDNS = func(backups []netfix.DNSBackup) error {
		events = append(events, "dns")
		if fail {
			return errors.New("injected restore failure")
		}
		return nil
	}
	m.stack = trackedStack{events: &events}
	m.device = trackedDevice{events: &events}
	m.cancel = func() { events = append(events, "cancel") }
	m.cleanup = func() error { events = append(events, "monitor"); return nil }
	if err := m.Stop(); err == nil {
		t.Fatal("DNS 失败必须报告错误")
	}
	if !m.Running() || len(m.dnsBackups) != 1 || !reflect.DeepEqual(events, []string{"dns"}) {
		t.Fatalf("恢复前已拆除资源: %v", events)
	}
	fail = false
	events = nil
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"dns", "cancel", "stack", "device", "monitor"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("清理顺序错误: %v", events)
	}
	if m.Running() || m.LastError() != "" || m.InterfaceName() != "" || len(m.dnsBackups) > 0 {
		t.Fatal("成功恢复后状态未清理")
	}
}

// TestStopAndResumeReuseFakeIPStack 验证普通停止保留栈、反复启停不销毁缓存，退出才关闭全部资源。
func TestStopAndResumeReuseFakeIPStack(t *testing.T) {
	r, _ := testRoutes(t)
	var events []string
	m := New(nil, tunengine.NewHandler(nil, nil, nil, nil, nil), nil, logx.New(false))
	m.running = true
	m.ifName = "utun-test"
	m.routes = r
	m.options = tun.Options{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}}
	m.stack = trackedStack{events: &events}
	m.device = trackedDevice{events: &events}
	m.restoreDNS = func([]netfix.DNSBackup) error { events = append(events, "dns"); return nil }
	m.overrideDNS = func(string) ([]netfix.DNSBackup, error) { return []netfix.DNSBackup{{Service: "test"}}, nil }
	m.dnsBackups = []netfix.DNSBackup{{Service: "test"}}
	for i := 0; i < 2; i++ {
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
		if m.Running() || !m.Compatibility() || m.device == nil || m.stack == nil {
			t.Fatal("停止未保留兼容栈")
		}
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		if !m.Running() || m.Compatibility() {
			t.Fatal("重启状态错误")
		}
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if m.device != nil || m.Compatibility() || m.Running() {
		t.Fatal("退出未清理资源")
	}
	for _, event := range events[:len(events)-2] {
		if event == "stack" || event == "device" {
			t.Fatal("普通停止提前销毁了缓存栈")
		}
	}
}

// TestResumeDNSFailureReturnsToCompatibility 验证重新开启时 DNS 接管失败仍保留原缓存通道及非运行状态。
func TestResumeDNSFailureReturnsToCompatibility(t *testing.T) {
	r, kernel := testRoutes(t)
	if err := r.pause(); err != nil {
		t.Fatal(err)
	}
	m := New(nil, tunengine.NewHandler(nil, nil, nil, nil, nil), nil, logx.New(false))
	m.compatibility = true
	m.routes = r
	m.options = tun.Options{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}}
	m.overrideDNS = func(string) ([]netfix.DNSBackup, error) { return nil, errors.New("injected DNS failure") }
	if err := m.Start(); err == nil {
		t.Fatal("未返回启动失败")
	}
	if m.Running() || !m.Compatibility() || len(kernel) != 1 || !kernel[r.compatibility] {
		t.Fatal("失败后未回到缓存兼容模式")
	}
}
