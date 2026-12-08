package rule

import (
	"net/netip"
	"testing"

	"tunnelpilot/internal/config"
)

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"*.openai.com", "api.openai.com", true},
		{"*.openai.com", "openai.com", false},
		{"*.openai.com", "API.OPENAI.COM", true},
		{"api.*.com", "api.openai.com", true},
		{"*", "anything", true},
		{"curl", "curl", true},
		{"curl", "curlx", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"*.github.com", "raw.githubusercontent.com", false},
	}

	for _, c := range cases {
		if got := wildcardMatch(c.pattern, c.value); got != c.want {
			t.Errorf("wildcardMatch(%q, %q) = %v, 期望 %v", c.pattern, c.value, got, c.want)
		}
	}
}

func TestMatchPorts(t *testing.T) {
	cases := []struct {
		spec []string
		port uint16
		want bool
	}{
		{[]string{"443"}, 443, true},
		{[]string{"443"}, 80, false},
		{[]string{"80", "443"}, 80, true},
		{[]string{"8000-8100"}, 8050, true},
		{[]string{"8000-8100"}, 8101, false},
		{[]string{"53", "8000-8100"}, 53, true},
	}

	for _, c := range cases {
		if got := matchPorts(c.spec, c.port); got != c.want {
			t.Errorf("matchPorts(%v, %d) = %v, 期望 %v", c.spec, c.port, got, c.want)
		}
	}
}

func TestEvaluateFirstMatchWins(t *testing.T) {
	profile := &config.Profile{
		Rules: []config.Rule{
			{
				Enabled:      true,
				Name:         "指定应用直连",
				Applications: []string{"curl"},
				Action:       config.RuleAction{Type: config.ActionDirect},
			},
			{
				Enabled: true,
				Name:    "其余全部走代理",
				Action:  config.RuleAction{Type: config.ActionProxy, ProxyID: 100},
			},
		},
	}
	engine := New(profile)

	got := engine.Evaluate(Context{ProcessName: "curl", Host: "api.openai.com", Port: 443})
	if got.Rule.Name != "指定应用直连" || got.Action.Type != config.ActionDirect {
		t.Fatalf("curl 应命中首条规则并直连，实际: %+v", got)
	}

	got = engine.Evaluate(Context{ProcessName: "node", Host: "api.openai.com", Port: 443})
	if got.Rule.Name != "其余全部走代理" || got.Action.Type != config.ActionProxy {
		t.Fatalf("node 应命中兜底规则并走代理，实际: %+v", got)
	}
}

func TestEvaluateDisabledRuleSkipped(t *testing.T) {
	profile := &config.Profile{
		Rules: []config.Rule{
			{Enabled: false, Name: "已禁用", Applications: []string{"curl"}, Action: config.RuleAction{Type: config.ActionBlock}},
			{Enabled: true, Name: "兜底", Action: config.RuleAction{Type: config.ActionDirect}},
		},
	}
	engine := New(profile)

	got := engine.Evaluate(Context{ProcessName: "curl", Port: 443})
	if got.Rule.Name != "兜底" {
		t.Fatalf("禁用的规则不应命中，实际: %+v", got)
	}
}

func TestMatchTargetsIPAndCIDR(t *testing.T) {
	targets := []string{"10.0.0.0/8", "192.168.1.5", "*.example.com"}

	cases := []struct {
		host string
		ip   string
		want bool
	}{
		{"", "10.20.30.40", true},
		{"", "192.168.1.5", true},
		{"", "192.168.1.6", false},
		{"foo.example.com", "1.2.3.4", true},
		{"example.org", "1.2.3.4", false},
	}

	for _, c := range cases {
		ctx := Context{Host: c.host}
		if c.ip != "" {
			ctx.IP = netip.MustParseAddr(c.ip)
		}
		if got := matchTargets(targets, ctx); got != c.want {
			t.Errorf("matchTargets(host=%q ip=%q) = %v, 期望 %v", c.host, c.ip, got, c.want)
		}
	}
}

func TestEvaluateFallsBackToDirect(t *testing.T) {
	engine := New(&config.Profile{})
	got := engine.Evaluate(Context{ProcessName: "curl", Port: 443})
	if got.Action.Type != config.ActionDirect {
		t.Fatalf("无规则时应默认直连，实际: %+v", got)
	}
}

// TestApplicationNamesDoNotMatchSubstrings 验证进程名必须按完整模式匹配，不能把 go 规则应用到 Google Chrome。
func TestApplicationNamesDoNotMatchSubstrings(t *testing.T) {
	if matchApplications([]string{"go"}, Context{ProcessName: "Google Chrome", ProcessPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}) {
		t.Fatal("go 不应命中 Google Chrome")
	}
	if !matchApplications([]string{"Cursor"}, Context{ProcessName: "Cursor Helper", ProcessPath: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"}) {
		t.Fatal("应从所属 app 识别 Cursor 子进程")
	}
	if !matchApplications([]string{"Google*"}, Context{ProcessName: "Google Chrome"}) {
		t.Fatal("应保留显式通配符")
	}
}

// TestIPWildcardAndLazyLookup 验证纯 IP 通配符及 Fake-IP 域名连接的 CIDR 规则按顺序生效。
func TestIPWildcardAndLazyLookup(t *testing.T) {
	if !matchTargets([]string{"192.168.*.*"}, Context{IP: netip.MustParseAddr("192.168.1.3")}) {
		t.Fatal("IP 通配符应匹配")
	}
	p := &config.Profile{Rules: []config.Rule{
		{Enabled: true, Name: "LAN", Targets: []string{"10.0.0.0/8"}, Action: config.RuleAction{Type: config.ActionDirect}},
		{Enabled: true, Name: "Domain", Targets: []string{"*.example.com"}, Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}},
	}}
	calls := 0
	m, err := New(p).EvaluateWithIPLookup(Context{Host: "api.example.com", Port: 443}, func() ([]netip.Addr, error) { calls++; return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil })
	if err != nil || m.Rule.Name != "LAN" || calls != 1 {
		t.Fatalf("CIDR 优先级错误: %+v %v", m, err)
	}
	p.Rules = p.Rules[1:]
	calls = 0
	m, err = New(p).EvaluateWithIPLookup(Context{Host: "api.example.com", Port: 443}, func() ([]netip.Addr, error) { calls++; return nil, nil })
	if err != nil || m.Rule.Name != "Domain" || calls != 0 {
		t.Fatal("纯域名匹配不应额外解析")
	}
}
