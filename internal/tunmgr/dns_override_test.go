package tunmgr

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun"

	"tunnelpilot/internal/config"
	"tunnelpilot/internal/logx"
	"tunnelpilot/internal/netfix"
	"tunnelpilot/internal/proxy"
	"tunnelpilot/internal/rule"
	"tunnelpilot/internal/tunengine"
)

// TestResumeLockedOverridesWithVirtualDNS 验证再次接管时仍选择未排除的系统 DNS。
func TestResumeLockedOverridesWithVirtualDNS(t *testing.T) {
	profile := config.DefaultProfile()
	dialer := proxy.New()
	handler := tunengine.NewHandler(nil, rule.New(profile), dialer, nil, nil)
	routes, _ := testRoutes(t)
	if err := routes.pause(); err != nil {
		t.Fatalf("pause routes: %v", err)
	}

	var gotDNS string
	m := &Manager{
		profile: func() *config.Profile { return profile },
		handler: handler,
		dialer:  dialer,
		logger:  logx.New(false),
		routes:  routes,
		options: tun.Options{
			Inet4Address:             []netip.Prefix{profile.FakeIPPrefixValue()},
			Inet4RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("223.5.5.5/32")},
		},
		compatibility: true,
		restoreDNS:    func([]netfix.DNSBackup) error { return nil },
		overrideDNS: func(addr string) ([]netfix.DNSBackup, error) {
			gotDNS = addr
			return []netfix.DNSBackup{{Service: "Wi-Fi 2"}}, nil
		},
	}

	if err := m.Start(); err != nil {
		t.Fatalf("Start (resumeLocked): %v", err)
	}
	if gotDNS != "198.19.255.254" {
		t.Fatalf("overrideDNS received %q, want 198.19.255.254", gotDNS)
	}

	if err := m.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	m.profile = nil
	m.options.Inet4RouteExcludeAddress = nil
	if err := m.Start(); err != nil {
		t.Fatalf("Start with nil profile: %v", err)
	}
	if gotDNS != "198.19.255.254" {
		t.Fatalf("overrideDNS with nil profile received %q, want 198.19.255.254", gotDNS)
	}
}

// TestSystemDNSRouteWithDefaultUpstreamExclusions 验证系统入口经过真实的 sing-tun 路由计算仍会进入 TUN。
func TestSystemDNSRouteWithDefaultUpstreamExclusions(t *testing.T) {
	profile := config.DefaultProfile()
	prefix := profile.FakeIPPrefixValue()
	options := tun.Options{Inet4Address: []netip.Prefix{prefix}, AutoRoute: true}
	for _, upstream := range proxy.DirectDNSServers() {
		options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, netip.MustParseAddrPort(upstream).Addr())
	}
	entry, err := systemDNSAddress(prefix, options.Inet4RouteExcludeAddress)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	if !prefixContainsAddr(routes, netip.MustParseAddr(entry)) {
		t.Fatalf("系统 DNS %s 不在 TUN 路由内，域名规则会绕过", entry)
	}
	for _, upstream := range proxy.DirectDNSServers() {
		if prefixContainsAddr(routes, netip.MustParseAddrPort(upstream).Addr()) {
			t.Fatalf("独立上游 %s 被错误送回 TUN", upstream)
		}
	}

	options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, netip.MustParseAddr(entry))
	if _, err := systemDNSAddress(prefix, options.Inet4RouteExcludeAddress); err == nil {
		t.Fatal("不得将已经排除的虚拟 DNS 写入系统")
	}
}
