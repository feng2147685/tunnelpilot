package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tunnelpilot/internal/config"
	"tunnelpilot/internal/rule"
)

// TestProfileDNSValidation 验证 API 保存时拦截虚拟 DNS，并把合法选项保留到实时配置。
func TestProfileDNSValidation(t *testing.T) {
	initial := config.DefaultProfile()
	engine := rule.New(initial)
	handler := New(Options{Profile: initial, Rules: engine}).Handler()
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, httptest.NewRequest(http.MethodPut, "/api/profile", strings.NewReader(
		`{"options":{"dns_upstreams":["198.19.255.254"]}}`)))
	if rejected.Code != http.StatusBadRequest || engine.Profile() != initial {
		t.Fatalf("非法 DNS 配置被发布: %d", rejected.Code)
	}
	accepted := httptest.NewRecorder()
	handler.ServeHTTP(accepted, httptest.NewRequest(http.MethodPut, "/api/profile", strings.NewReader(
		`{"options":{"dns_upstreams":["192.0.2.53"]},"rules":[{"enabled":true,"literal_ip_only":true,"action":{"type":"Direct"}}]}`)))
	if accepted.Code != http.StatusOK {
		t.Fatalf("合法 DNS 配置被拒绝: %d", accepted.Code)
	}
	got := engine.Profile()
	if len(got.Rules) != 1 || !got.Rules[0].LiteralIPOnly || len(got.Options.DNSUpstreams) != 1 || got.Options.DNSUpstreams[0] != "192.0.2.53" {
		t.Fatalf("配置没有完整保留: %+v", got)
	}
}
