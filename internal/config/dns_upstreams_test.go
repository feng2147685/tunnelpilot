package config

import (
	"reflect"
	"testing"
)

// TestDNSUpstreamAddresses 验证旧配置回退、地址标准化和防止指向虚拟 DNS 的配置校验。
func TestDNSUpstreamAddresses(t *testing.T) {
	for _, tc := range []struct {
		name            string
		input, expected []string
		invalid         bool
	}{
		{name: "旧配置"},
		{name: "IPv4 和 IPv6", input: []string{" 192.0.2.53 ", "[2001:db8::53]:5353"}, expected: []string{"192.0.2.53:53", "[2001:db8::53]:5353"}},
		{name: "地址去重", input: []string{"192.0.2.53", "192.0.2.53:53"}, expected: []string{"192.0.2.53:53"}},
		{name: "拒绝虚拟 DNS", input: []string{"198.19.255.254"}, invalid: true},
		{name: "拒绝域名", input: []string{"resolver.example"}, invalid: true},
		{name: "拒绝零端口", input: []string{"192.0.2.53:0"}, invalid: true},
		{name: "拒绝过多上游", input: []string{"192.0.2.53", "192.0.2.54", "192.0.2.55"}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := DefaultProfile()
			profile.Options.DNSUpstreams = tc.input
			got, err := profile.DNSUpstreamAddresses(profile.FakeIPPrefixValue())
			if (err != nil) != tc.invalid || !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("上游校验结果错误: %v, %v", got, err)
			}
		})
	}
}
