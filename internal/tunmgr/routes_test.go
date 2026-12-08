package tunmgr

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun"
)

// testRoutes 创建已启动状态的路由集合，所有写操作仅修改内存。
// param t 为测试；返回操作器及模拟内核路由表，不创建真实路由。
func testRoutes(t *testing.T) (*routeSet, map[netip.Prefix]bool) {
	t.Helper()
	r, err := newRouteSet(tun.Options{AutoRoute: true, Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}})
	if err != nil {
		t.Fatal(err)
	}
	kernel := make(map[netip.Prefix]bool)
	for prefix := range r.installed {
		kernel[prefix] = true
	}
	r.change = func(add bool, p netip.Prefix, g netip.Addr) error {
		if add {
			kernel[p] = true
		} else {
			delete(kernel, p)
		}
		return nil
	}
	return r, kernel
}

// TestPauseRetainsOnlyFakeIPRoute 验证停止撤销全局路由但缓存地址仍可到达，再启动恢复同一组路由。
func TestPauseRetainsOnlyFakeIPRoute(t *testing.T) {
	r, kernel := testRoutes(t)
	if err := r.pause(); err != nil {
		t.Fatal(err)
	}
	if len(kernel) != 1 || !kernel[r.compatibility] {
		t.Fatalf("停止后不是仅缓存网段: %v", kernel)
	}
	if kernel[r.compatibility] && !r.compatibility.Contains(netip.MustParseAddr("198.18.0.15")) {
		t.Fatal("缓存假地址不可达")
	}
	if err := r.resume(); err != nil {
		t.Fatal(err)
	}
	for _, p := range r.global {
		if !kernel[p] {
			t.Fatal("未恢复全局路由", p)
		}
	}
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	if len(kernel) != 0 {
		t.Fatal("退出残留路由", kernel)
	}
}

// TestPauseFailureRollsBack 验证部分撤销失败时恢复原全局路由，不误报停止成功。
func TestPauseFailureRollsBack(t *testing.T) {
	r, kernel := testRoutes(t)
	change := r.change
	calls := 0
	r.change = func(add bool, p netip.Prefix, g netip.Addr) error {
		if !add {
			calls++
			if calls == 2 {
				return errors.New("injected delete failure")
			}
		}
		return change(add, p, g)
	}
	if err := r.pause(); err == nil {
		t.Fatal("未报告路由失败")
	}
	for _, p := range r.global {
		if !kernel[p] {
			t.Fatal("未回滚全局路由", p)
		}
	}
}

// TestPauseAddFailureKeepsGlobal 验证专用路由建立失败时不会撤销任何全局路由。
func TestPauseAddFailureKeepsGlobal(t *testing.T) {
	r, kernel := testRoutes(t)
	before := len(kernel)
	r.change = func(bool, netip.Prefix, netip.Addr) error { return errors.New("injected conflict") }
	if err := r.pause(); err == nil || len(kernel) != before {
		t.Fatal("专用通道失败后错误删除了路由")
	}
}
