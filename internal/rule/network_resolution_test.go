package rule

import (
	"errors"
	"net/netip"
	"testing"

	"tunnelpilot/internal/config"
)

// TestLiteralIPOnlyPreservesExplicitProxy 验证局域网直连规则可以跳过域名查址，保存原顺序及真实 IP 匹配。
func TestLiteralIPOnlyPreservesExplicitProxy(t *testing.T) {
	lan := config.Rule{Enabled: true, LiteralIPOnly: true, Targets: []string{"192.168.0.0/16", "router.local"}, Action: config.RuleAction{Type: config.ActionDirect}}
	explicit := config.Rule{Enabled: true, Targets: []string{"example.com"}, Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}}
	profile := &config.Profile{Rules: []config.Rule{lan, explicit}}
	engine := New(profile)
	lookup := func() ([]netip.Addr, error) {
		t.Fatal("直接匹配的目标不应发起独立 DNS")
		return nil, nil
	}
	match, err := engine.EvaluateWithIPLookup(Context{Host: "example.com"}, lookup)
	if err != nil || match.Action != explicit.Action || match.Profile != profile {
		t.Fatalf("明确的代理规则未生效: %+v, %v", match, err)
	}
	for _, target := range []Context{{IP: netip.MustParseAddr("192.168.1.1")}, {Host: "router.local"}} {
		match, err := engine.EvaluateWithIPLookup(target, lookup)
		if err != nil || !match.Found || match.Action != lan.Action {
			t.Fatalf("局域网直连条件未命中: %+v, %v", match, err)
		}
	}
}

// TestDNSFailureDoesNotSkipIPBlock 验证解析失败不能绕过前置 IP 阻断，旧直连规则也维持原语义。
func TestDNSFailureDoesNotSkipIPBlock(t *testing.T) {
	dnsErr := errors.New("DNS 暂时不可用")
	for _, action := range []string{config.ActionBlock, config.ActionDirect} {
		engine := New(&config.Profile{Rules: []config.Rule{
			{Enabled: true, LiteralIPOnly: action == config.ActionBlock, Targets: []string{"10.0.0.0/8"}, Action: config.RuleAction{Type: action}},
			{Enabled: true, Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}},
		}})
		_, err := engine.EvaluateWithIPLookup(Context{Host: "example.com"}, func() ([]netip.Addr, error) { return nil, dnsErr })
		if !errors.Is(err, dnsErr) {
			t.Fatalf("解析失败后跳过了前置 %s 规则: %v", action, err)
		}
	}
}

// TestDirectIPRuleOnlyReusesMatchingAddresses 避免多地址域名因直连规则拨到规则外的地址。
func TestDirectIPRuleOnlyReusesMatchingAddresses(t *testing.T) {
	engine := New(&config.Profile{Rules: []config.Rule{
		{Enabled: true, Targets: []string{"10.0.0.0/8"}, Action: config.RuleAction{Type: config.ActionDirect}},
	}})
	private := netip.MustParseAddr("10.1.2.3")
	match, err := engine.EvaluateWithIPLookup(Context{Host: "example.com"}, func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), private}, nil
	})
	if err != nil || len(match.ResolvedIPs) != 1 || match.ResolvedIPs[0] != private {
		t.Fatalf("候选应限于命中地址: %+v, %v", match, err)
	}
}
