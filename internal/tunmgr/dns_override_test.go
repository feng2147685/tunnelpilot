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

func TestSystemDNSAddressSelection(t *testing.T) {
	defaultPrefix := netip.MustParsePrefix("198.18.0.0/15")

	t.Run("nil profile falls back to public direct DNS", func(t *testing.T) {
		got := systemDNSAddress(nil, defaultPrefix, nil)
		if got != "223.5.5.5" {
			t.Fatalf("got %q, want 223.5.5.5", got)
		}
	})

	t.Run("default empty profile uses public DNS instead of fake-ip", func(t *testing.T) {
		profile := config.DefaultProfile()
		got := systemDNSAddress(profile, defaultPrefix, nil)
		if got != "223.5.5.5" {
			t.Fatalf("got %q, want 223.5.5.5", got)
		}
	})

	t.Run("custom public upstream on port 53 is preferred", func(t *testing.T) {
		profile := config.DefaultProfile()
		profile.Options.DNSUpstreams = []string{"1.1.1.1", "9.9.9.9:53"}
		got := systemDNSAddress(profile, defaultPrefix, nil)
		if got != "1.1.1.1" {
			t.Fatalf("got %q, want 1.1.1.1", got)
		}
	})

	t.Run("skips private, cgnat, ipv6, fakeip, non-53, and route-excluded addresses", func(t *testing.T) {
		customPrefix := netip.MustParsePrefix("198.20.0.0/16")
		profile := config.DefaultProfile()
		profile.FakeIPPrefix = customPrefix.String()
		profile.Options.DNSUpstreams = []string{
			"192.168.1.1:53",
			"1.1.1.1:5353",
		}
		excluded := []netip.Prefix{netip.MustParsePrefix("223.5.5.5/32")}
		got := systemDNSAddress(profile, customPrefix, excluded)
		if got != "119.29.29.29" {
			t.Fatalf("got %q, want 119.29.29.29 when primary excluded", got)
		}

		profile.Options.DNSUpstreams = []string{"100.64.0.1", "2001:4860:4860::8888"}
		got = systemDNSAddress(profile, customPrefix, nil)
		if got != "223.5.5.5" {
			t.Fatalf("got %q, want 223.5.5.5", got)
		}

		profile.Options.DNSUpstreams = []string{"198.20.0.5:53"}
		got = systemDNSAddress(profile, customPrefix, nil)
		if got != "223.5.5.5" {
			t.Fatalf("got %q, want 223.5.5.5 when custom fakeip overlaps", got)
		}
	})
}

func TestResumeLockedOverridesWithPublicDNS(t *testing.T) {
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
	if gotDNS != "119.29.29.29" {
		t.Fatalf("overrideDNS received %q, want 119.29.29.29", gotDNS)
	}

	if err := m.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	m.profile = nil
	m.options.Inet4RouteExcludeAddress = nil
	if err := m.Start(); err != nil {
		t.Fatalf("Start with nil profile: %v", err)
	}
	if gotDNS != "223.5.5.5" {
		t.Fatalf("overrideDNS with nil profile received %q, want 223.5.5.5", gotDNS)
	}
}
