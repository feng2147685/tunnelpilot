package tunengine

import (
	"context"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	"tunnelpilot/internal/config"
)

// TestCachedFakeIPBypassesRulesWhenStopped 验证停止后缓存假地址还原为域名直连，重启后继续命中原规则。
func TestCachedFakeIPBypassesRulesWhenStopped(t *testing.T) {
	p := config.DefaultProfile()
	p.Rules = []config.Rule{{Enabled: true, Name: "代理", Action: config.RuleAction{Type: config.ActionProxy, ProxyID: 100}}}
	h := testHandler(p)
	ip, ok := h.fakeip.Allocate("gemini.google.com")
	if !ok {
		t.Fatal("无法分配地址")
	}
	source := M.ParseSocksaddr("127.0.0.1:0")
	destination := M.SocksaddrFrom(ip, 443)
	h.SetBypass(true)
	d := h.decide(context.Background(), false, source, destination, 443)
	if d.blocked || d.action.Type != config.ActionDirect || d.target != "gemini.google.com:443" {
		t.Fatalf("缓存地址未直连还原: %+v", d)
	}
	if !h.decide(context.Background(), false, source, M.ParseSocksaddr("1.1.1.1:443"), 443).blocked {
		t.Fatal("兼容模式不应处理普通流量")
	}
	h.SetBypass(false)
	if h.decide(context.Background(), false, source, destination, 443).action.Type != config.ActionProxy {
		t.Fatal("重启未恢复规则")
	}
}
