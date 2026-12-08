package tunmgr

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun"

	"tunnelpilot/internal/logx"
	"tunnelpilot/internal/netfix"
	"tunnelpilot/internal/tunengine"
)

// TestResumeKeepsDNSRouteUntilRollbackSucceeds 验证部分 DNS 回滚失败时继续处理系统 DNS，停止重试可恢复。
func TestResumeKeepsDNSRouteUntilRollbackSucceeds(t *testing.T) {
	routes, kernel := testRoutes(t)
	if err := routes.pause(); err != nil {
		t.Fatal(err)
	}
	manager := New(nil, tunengine.NewHandler(nil, nil, nil, nil, nil), nil, logx.New(false))
	manager.compatibility = true
	manager.routes = routes
	manager.options = tun.Options{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}}
	manager.overrideDNS = func(string) ([]netfix.DNSBackup, error) {
		return []netfix.DNSBackup{{Service: "test"}}, errors.New("部分 DNS 回滚失败")
	}
	if err := manager.Start(); err == nil {
		t.Fatal("启动应报告回滚错误")
	}
	if !manager.Running() || manager.Compatibility() || len(kernel) <= 1 {
		t.Fatal("DNS 仍可能指向 TUN 时提前撤销了接管路由")
	}
	manager.restoreDNS = func([]netfix.DNSBackup) error { return nil }
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	if manager.Running() || !manager.Compatibility() || len(kernel) != 1 || !kernel[routes.compatibility] {
		t.Fatal("重试后未恢复至 Fake-IP 兼容模式")
	}
}
