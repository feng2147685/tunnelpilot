package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"tunnelpilot/internal/config"
)

// compatibilityController 模拟已停止全局接管但仍保留旧地址通道的控制器。
type compatibilityController struct{ TUNController }

// Running 返回全局接管标志；param 无；测试固定为 false。
func (compatibilityController) Running() bool { return false }

// InterfaceName 返回兼容网卡；param 无；返回测试网卡名。
func (compatibilityController) InterfaceName() string { return "utun-test" }

// Compatibility 返回旧地址兼容状态；param 无；测试固定为 true。
func (compatibilityController) Compatibility() bool { return true }

// Stop 模拟幂等停止；param 无；返回成功。
func (compatibilityController) Stop() error { return nil }

// TestStatusDistinguishesCompatibility 验证 Web 与菜单栏能区分兼容通道和全局运行状态。
func TestStatusDistinguishesCompatibility(t *testing.T) {
	s := New(Options{Profile: config.DefaultProfile(), TUN: compatibilityController{}})
	for _, path := range []string{"/api/status", "/api/tun/stop"} {
		response := httptest.NewRecorder()
		s.Handler().ServeHTTP(response, httptest.NewRequest("POST", path, nil))
		var status map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if response.Code != 200 || status["running"] != false || status["fakeip_compatibility"] != true {
			t.Fatalf("状态不一致: %s", response.Body.String())
		}
	}
}
