package netfix

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeDNS 模拟系统命令，所有验证仅作用于测试临时目录。
type fakeDNS struct {
	t        *testing.T
	settings dnsSettings
	state    map[string][]string
	failSet  string
	failRead bool
}

// newFakeDNS 构建可注入读写故障的 DNS 环境；param t 为测试；返回隔离操作器。
func newFakeDNS(t *testing.T) *fakeDNS {
	f := &fakeDNS{t: t, state: map[string][]string{"Wi-Fi": {"192.0.2.53"}, "USB LAN": nil}}
	f.settings = dnsSettings{path: filepath.Join(t.TempDir(), "dns.json"), run: f.run}
	return f
}

// run 模拟 networksetup；param name/args 为命令；返回输出或注入错误。
func (f *fakeDNS) run(name string, args ...string) ([]byte, error) {
	if name != "networksetup" {
		return nil, nil
	}
	switch args[0] {
	case "-listallnetworkservices":
		return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nUSB LAN\n*Disabled\n"), nil
	case "-getdnsservers":
		if f.failRead {
			return nil, errors.New("read failed")
		}
		if len(f.state[args[1]]) == 0 {
			return []byte("There aren't any DNS Servers set on " + args[1]), nil
		}
		return []byte(strings.Join(f.state[args[1]], "\n")), nil
	case "-setdnsservers":
		if args[1] == f.failSet {
			return []byte("** Error: failed"), nil
		}
		if args[2] == "198.18.0.6" {
			// 接管发生时，磁盘必须已经有完整的原始配置。
			data, err := os.ReadFile(f.settings.path)
			if err != nil || !strings.Contains(string(data), "192.0.2.53") {
				f.t.Error("接管前未落盘原始 DNS")
			}
		}
		f.state[args[1]] = append([]string(nil), args[2:]...)
		if args[2] == "Empty" {
			f.state[args[1]] = nil
		}
		return nil, nil
	}
	return nil, errors.New("unexpected command")
}

// TestDNSBackupBeforeOverrideAndRestore 验证先备份后写入，以及静态与 DHCP 配置的完整恢复。
func TestDNSBackupBeforeOverrideAndRestore(t *testing.T) {
	f := newFakeDNS(t)
	original := map[string][]string{"Wi-Fi": {"192.0.2.53"}, "USB LAN": nil}
	backups, err := f.settings.override("198.18.0.6")
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 2 {
		t.Fatalf("禁用服务不应被接管: %v", backups)
	}
	if err := f.settings.restore(backups); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.state, original) {
		t.Fatalf("恢复错误: %v", f.state)
	}
	if _, err := os.Stat(f.settings.path); !os.IsNotExist(err) {
		t.Fatal("成功恢复后未清除备份")
	}
}

// TestDNSReadFailureDoesNotChangeSystem 验证读取失败不能被当作 DHCP，也不能开始接管。
func TestDNSReadFailureDoesNotChangeSystem(t *testing.T) {
	f := newFakeDNS(t)
	f.failRead = true
	if _, err := f.settings.override("198.18.0.6"); err == nil {
		t.Fatal("应拒绝读取失败")
	}
	if f.state["Wi-Fi"][0] != "192.0.2.53" {
		t.Fatal("不应修改系统")
	}
}

// TestDNSRestoreFailureKeepsJournal 验证恢复失败保留原备份，且拒绝再次接管覆盖它。
func TestDNSRestoreFailureKeepsJournal(t *testing.T) {
	f := newFakeDNS(t)
	backups, err := f.settings.override("198.18.0.6")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.settings.path)
	if err != nil {
		t.Fatal(err)
	}
	f.failSet = "USB LAN"
	if err := f.settings.restore(backups); err == nil {
		t.Fatal("应报告部分恢复失败")
	}
	if _, err := f.settings.override("198.18.0.6"); err == nil {
		t.Fatal("不得覆盖未恢复备份")
	}
	after, err := os.ReadFile(f.settings.path)
	if err != nil || string(data) != string(after) {
		t.Fatal("原始备份被覆盖或丢失")
	}
	f.failSet = ""
	if err := f.settings.restore(backups); err != nil {
		t.Fatal(err)
	}
}

// TestDNSPartialOverrideRollsBack 验证部分接管失败后恢复已修改服务并保留未完成回滚的日志。
func TestDNSPartialOverrideRollsBack(t *testing.T) {
	f := newFakeDNS(t)
	f.failSet = "USB LAN"
	backups, err := f.settings.override("198.18.0.6")
	if err == nil || len(backups) == 0 {
		t.Fatal("失败及未恢复备份必须可见")
	}
	if f.state["Wi-Fi"][0] != "192.0.2.53" {
		t.Fatal("已修改服务未回滚")
	}
	if _, err := os.Stat(f.settings.path); err != nil {
		t.Fatal("回滚失败必须保留日志")
	}
}

// TestDNSBackupFailureNeverOverrides 验证无法写入恢复日志时不修改 DNS。
func TestDNSBackupFailureNeverOverrides(t *testing.T) {
	f := newFakeDNS(t)
	if err := os.Mkdir(f.settings.path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.settings.override("198.18.0.6"); err == nil {
		t.Fatal("应拒绝无法落盘的接管")
	}
	if f.state["Wi-Fi"][0] != "192.0.2.53" {
		t.Fatal("不应开始接管")
	}
}
