package tunmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"

	"tunnelpilot/internal/config"
	"tunnelpilot/internal/logx"
	"tunnelpilot/internal/netfix"
	"tunnelpilot/internal/proxy"
	"tunnelpilot/internal/tunengine"
)

// Manager 负责 utun 的创建与销毁，支持反复启停。
// launchd 常驻时 daemon 进程一直在，启停指的是「是否接管系统流量」。
type Manager struct {
	mu      sync.Mutex
	profile func() *config.Profile
	handler *tunengine.Handler
	dialer  *proxy.Dialer
	logger  *logx.Logger

	stack         tun.Stack
	device        tun.Tun
	cleanup       func() error
	cancel        context.CancelFunc
	restoreDNS    func([]netfix.DNSBackup) error
	overrideDNS   func(string) ([]netfix.DNSBackup, error)
	routes        *routeSet
	options       tun.Options
	compatibility bool
	running       bool
	ifName        string
	lastError     string
	dnsBackups    []netfix.DNSBackup
}

// New 组装 TUN 生命周期管理，依赖配置快照、转发器、拨号器及日志。
// param profileFn/handler/dialer/logger 为所需服务；返回管理器，此时不修改网络。
func New(profileFn func() *config.Profile, handler *tunengine.Handler, dialer *proxy.Dialer, logger *logx.Logger) *Manager {
	return &Manager{
		profile:     profileFn,
		handler:     handler,
		dialer:      dialer,
		logger:      logger,
		restoreDNS:  netfix.RestoreDNS,
		overrideDNS: netfix.OverrideDNS,
	}
}

// Running 查询是否正在接管；param 无；返回加锁读取的运行状态。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// InterfaceName 查询接管网卡；param 无；返回网卡名，未运行时为空。
func (m *Manager) InterfaceName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ifName
}

// LastError 读取最近启停错误；param 无；返回错误文本，正常状态为空。
func (m *Manager) LastError() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastError
}

// Start 创建 utun 并接管全局流量。
// param 无；返回初始化或 DNS 接管错误，失败时回滚，DNS 恢复失败时保留网卡供重试。
func (m *Manager) Start() (startErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() {
		if startErr != nil {
			m.lastError = startErr.Error()
		}
	}()
	if m.running {
		if m.lastError != "" {
			return fmt.Errorf("接管仍在运行，但需要先处理清理失败: %s", m.lastError)
		}
		return nil
	}

	if m.compatibility {
		return m.resumeLocked()
	}
	if len(m.dnsBackups) > 0 || netfix.HasDNSBackup() {
		return fmt.Errorf("存在未恢复的 DNS 配置，请先停止接管或执行 sudo tunnelpilot restore")
	}
	closeOnFailure := func(name string, closeFn func() error) {
		if err := closeFn(); err != nil {
			m.logger.Warn(name, " 清理失败: ", err)
		}
	}
	profile := m.profile()
	prefix := profile.FakeIPPrefixValue()
	if err := m.configureDNS(profile, prefix); err != nil {
		return err
	}

	interfaceFinder := control.NewDefaultInterfaceFinder()
	if err := interfaceFinder.Update(); err != nil {
		m.logger.Warn("网卡信息初始化失败: ", err)
	}
	networkMonitor, err := tun.NewNetworkUpdateMonitor(m.logger)
	if err != nil {
		return fmt.Errorf("创建网络变化监听失败: %w", err)
	}
	if err = networkMonitor.Start(); err != nil {
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("启动网络变化监听失败: %w", err)
	}
	interfaceMonitor, err := tun.NewDefaultInterfaceMonitor(networkMonitor, m.logger, tun.DefaultInterfaceMonitorOptions{
		InterfaceFinder: interfaceFinder,
	})
	if err != nil {
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("创建默认网卡监听失败: %w", err)
	}
	if err = interfaceMonitor.Start(); err != nil {
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("启动默认网卡监听失败: %w", err)
	}

	// 关键：出站流量绑定物理网卡，否则包会被全局路由引回 utun 形成环路。
	// 回环地址例外（本地代理监听在 127.0.0.1），由 Dialer 内部控制。
	ifName := ""
	if iface := interfaceMonitor.DefaultInterface(); iface != nil {
		ifName = iface.Name
	} else {
		ifName = detectPhysicalInterface()
	}
	if ifName != "" {
		if err := m.dialer.SetBindInterface(ifName); err != nil {
			closeOnFailure("默认网卡监听", interfaceMonitor.Close)
			closeOnFailure("网络变化监听", networkMonitor.Close)
			return err
		}
		m.logger.Info("出站流量已绑定物理网卡: ", ifName)
	} else {
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("未能识别出站网卡，已取消接管以避免路由环路")
	}

	options := tun.Options{
		Name:                    profile.TUNName,
		MTU:                     1500,
		Inet4Address:            []netip.Prefix{prefix},
		AutoRoute:               true,
		StrictRoute:             true,
		EXP_MultiPendingPackets: true,
		InterfaceFinder:         interfaceFinder,
		InterfaceMonitor:        interfaceMonitor,
		Logger:                  m.logger,
	}

	for _, s := range profile.ProxyServers {
		if addr, err := netip.ParseAddr(s.Address); err == nil && !addr.IsLoopback() {
			options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, addr)
			continue
		}
		if ips, err := net.LookupIP(s.Address); err == nil {
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip); ok && !a.IsLoopback() {
					options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, a.Unmap())
				}
			}
		}
	}

	// 直连解析所用的上游 DNS 同样必须排除在 TUN 路由之外。
	// 出站 socket 绑定物理网卡（IP_BOUND_IF），但路由查找仍受主路由表影响；
	// 若这些地址被 0.0.0.0/1、128.0.0.0/1 覆盖而指向 utun，查询会超时，
	// 表现为「直连域名解析失败」而走代理的站点却正常。
	for _, server := range proxy.DirectDNSServers() {
		if endpoint, err := netip.ParseAddrPort(server); err == nil {
			ip := endpoint.Addr().Unmap()
			if !ip.IsLoopback() {
				options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, ip)
			}
		}
	}
	if configured, err := profile.DNSUpstreamAddresses(prefix); err == nil {
		for _, server := range configured {
			if endpoint, err := netip.ParseAddrPort(server); err == nil {
				ip := endpoint.Addr().Unmap()
				if !ip.IsLoopback() && !prefix.Contains(ip) {
					options.Inet4RouteExcludeAddress = appendExclude(options.Inet4RouteExcludeAddress, ip)
				}
			}
		}
	}

	device, err := tun.New(options)
	if err != nil {
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		m.lastError = err.Error()
		return friendlyTunError("创建虚拟网卡", err)
	}
	if err = device.Start(); err != nil {
		closeOnFailure("虚拟网卡", device.Close)
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		m.lastError = err.Error()
		return friendlyTunError("启动虚拟网卡", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:         ctx,
		Tun:             device,
		TunOptions:      options,
		UDPTimeout:      3 * time.Minute,
		ICMPTimeout:     30 * time.Second,
		Handler:         m.handler,
		Logger:          m.logger,
		InterfaceFinder: interfaceFinder,
	})
	if err != nil {
		cancel()
		closeOnFailure("虚拟网卡", device.Close)
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		m.lastError = err.Error()
		return fmt.Errorf("创建网络栈失败: %w", err)
	}
	if err = stack.Start(); err != nil {
		cancel()
		closeOnFailure("协议栈", stack.Close)
		closeOnFailure("虚拟网卡", device.Close)
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		m.lastError = err.Error()
		return fmt.Errorf("启动网络栈失败: %w", err)
	}

	name, err := device.Name()
	if err != nil {
		cancel()
		closeOnFailure("协议栈", stack.Close)
		closeOnFailure("虚拟网卡", device.Close)
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("读取虚拟网卡名称失败: %w", err)
	}
	routes, err := newRouteSet(options)
	if err == nil {
		// sing-tun v0.9.6 的 UpdateRouteOptions 先覆盖旧参数再删路由，不能用于切换范围。
		// 仅关闭库的自动清理，原路由范围由本实例精确跟踪；不调用库的范围切换。
		external := options
		external.EXP_ExternalConfiguration = true
		err = device.UpdateRouteOptions(external)
	}
	if err != nil {
		cancel()
		closeOnFailure("协议栈", stack.Close)
		closeOnFailure("虚拟网卡", device.Close)
		closeOnFailure("默认网卡监听", interfaceMonitor.Close)
		closeOnFailure("网络变化监听", networkMonitor.Close)
		return fmt.Errorf("初始化路由生命周期失败: %w", err)
	}
	m.routes, m.options = routes, options
	m.cancel = cancel
	m.stack = stack
	m.device = device
	// 监听默认出口切换，已经建立的 socket 维持原绑定，新连接随当前网卡走。
	// 接管网卡或暂时无默认路由时保留最近一次绑定，避免出站重新进入 TUN。
	var bindingMu sync.Mutex
	refreshBinding := func(*control.Interface, int) {
		bindingMu.Lock()
		defer bindingMu.Unlock()
		iface := interfaceMonitor.DefaultInterface()
		if ctx.Err() != nil || iface == nil || iface.Name == name || iface.Name == "lo0" {
			return
		}
		if err := m.dialer.SetBindInterface(iface.Name); err != nil {
			m.logger.Warn("切换出站网卡失败: ", err)
		}
	}
	bindingCallback := interfaceMonitor.RegisterCallback(refreshBinding)
	refreshBinding(nil, 0)
	m.cleanup = func() error {
		interfaceMonitor.UnregisterCallback(bindingCallback)
		// 等待已派发的旧回调完成，避免它覆盖下一轮启动设置的网卡。
		bindingMu.Lock()
		bindingMu.Unlock()
		return errors.Join(interfaceMonitor.Close(), networkMonitor.Close())
	}
	m.running = true
	m.ifName = name
	m.lastError = ""

	m.logger.Info("全局流量已接管，虚拟网卡: ", name)

	// 接管系统 DNS 时写入真实可达的公网 :53 DNS，避免 macOS 绑定物理网卡的
	// Scoped 查询因虚拟地址不可达而超时触发 Wi-Fi DNSFailureRecovery 断连；
	// 普通查询仍经 utun 自动路由按目标端口 53 劫持并返回 Fake-IP。
	dnsAddr := systemDNSAddress(profile, prefix, options.Inet4RouteExcludeAddress)
	if backups, dnsErr := m.overrideDNS(dnsAddr); dnsErr != nil {
		m.dnsBackups = backups
		m.lastError = dnsErr.Error()
		if stopErr := m.shutdownLocked(); stopErr != nil {
			return fmt.Errorf("DNS 接管失败: %w；清理失败: %v", dnsErr, stopErr)
		}
		return fmt.Errorf("DNS 接管失败，已取消接管: %w", dnsErr)
	} else {
		m.dnsBackups = backups
		m.logger.Info("系统 DNS 已接管 → ", dnsAddr)
	}

	return nil
}

// defaultSystemDNS 在配置和内置上游均不可作为系统 DNS 时兜底使用。
const defaultSystemDNS = "223.5.5.5"

var nonPublicIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // 本网络未指定地址
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT 共享地址空间
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF 协议保留
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // 基准测试 / 默认 Fake-IP 网段
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // 保留地址
}

// systemDNSAddress 选择写入物理网卡系统 DNS 的公网 IPv4 地址。
//
// 仅在物理网卡不可达的 Fake-IP 地址（如 198.19.255.254）会令 macOS 绑定物理网卡的
// Scoped 查询持续超时并触发 Wi-Fi 断线重连；选取公网 :53 DNS 后，普通查询继续进入
// utun 被 :53 劫持返回 Fake-IP，Scoped 查询则直达公网 DNS 毫秒级返回。
// param profile 为当前规则配置，prefix 为 Fake-IP 网段，excluded 为被全局路由排除的网段。
// 返回可写入 networksetup -setdnsservers 的公网 IPv4 字符串。
// appendExclude 追加一条 /32 排除路由，已存在则跳过
func appendExclude(list []netip.Prefix, addr netip.Addr) []netip.Prefix {
	candidate := netip.PrefixFrom(addr, addr.BitLen())
	for _, existing := range list {
		if existing == candidate {
			return list
		}
	}
	return append(list, candidate)
}

func systemDNSAddress(profile *config.Profile, prefix netip.Prefix, excluded []netip.Prefix) string {
	var candidates []string
	if profile != nil {
		if configured, err := profile.DNSUpstreamAddresses(prefix); err == nil {
			candidates = append(candidates, configured...)
		}
	}
	candidates = append(candidates, proxy.DirectDNSServers()...)
	for _, server := range candidates {
		endpoint, err := netip.ParseAddrPort(server)
		if err != nil || endpoint.Port() != 53 {
			continue
		}
		ip := endpoint.Addr().Unmap()
		if !isPublicRoutableIPv4(ip) || prefix.Contains(ip) || prefixContainsAddr(excluded, ip) {
			continue
		}
		return ip.String()
	}
	return defaultSystemDNS
}

func isPublicRoutableIPv4(ip netip.Addr) bool {
	if !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range nonPublicIPv4Prefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func prefixContainsAddr(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Stop 停止接管并恢复系统路由。
// param 无；返回 DNS 或路由切换错误，成功后保留专用网段处理应用缓存的假地址。
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	if m.routes == nil {
		return m.shutdownLocked()
	}
	if len(m.dnsBackups) > 0 {
		if err := m.restoreDNS(m.dnsBackups); err != nil {
			m.lastError = err.Error()
			return err
		}
		m.dnsBackups = nil
	}
	// 已有映射不能随网卡消失。后续命中假地址的连接只直连，不再应用代理/阻断规则。
	m.handler.SetBypass(true)
	if err := m.routes.pause(); err != nil {
		m.handler.SetBypass(false)
		m.lastError = err.Error()
		return err
	}
	m.running = false
	m.compatibility = true
	m.lastError = ""
	m.logger.Info("已停止全局接管，系统 DNS 已恢复；保留 Fake-IP 缓存直连兼容")
	return nil
}

// shutdownLocked 在持锁状态下彻底释放网卡与兼容路由，仅用于退出或启动回滚。
// param 无；返回清理错误，错误状态会保存供诊断。
func (m *Manager) shutdownLocked() error {
	if m.device == nil && !m.running {
		return nil
	}

	var errs []string

	// 先恢复 DNS，再拆网卡，避免中间态导致系统无法解析域名
	if len(m.dnsBackups) > 0 {
		if err := m.restoreDNS(m.dnsBackups); err != nil {
			m.lastError = fmt.Sprintf("恢复 DNS 失败，保留 TUN 和备份以便重试: %v", err)
			return fmt.Errorf("%s", m.lastError)
		}
		m.dnsBackups = nil
		m.logger.Info("系统 DNS 已恢复")
	}

	// DNS 已恢复后取消所有活跃流，避免停用后仍有拨号和转发挂起。
	if m.cancel != nil {
		m.cancel()
	}
	if m.routes != nil {
		if err := m.routes.close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if m.stack != nil {
		if err := m.stack.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if m.device != nil {
		if err := m.device.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if m.cleanup != nil {
		if err := m.cleanup(); err != nil {
			errs = append(errs, err.Error())
		}
	}

	m.cancel = nil
	m.stack = nil
	m.device = nil
	m.cleanup = nil
	m.running = false
	m.compatibility = false
	if m.handler != nil {
		m.handler.SetBypass(false)
	}
	m.routes = nil
	m.ifName = ""

	if len(errs) > 0 {
		m.lastError = strings.Join(errs, "; ")
		return fmt.Errorf("停止接管时出错: %s", m.lastError)
	}
	m.lastError = ""
	m.logger.Info("已停止接管，系统路由已恢复")
	return nil
}

// friendlyTunError 把底层 errno 翻译成用户能看懂的说明。
// param action/err 为失败操作和底层原因；返回可操作的错误说明。
func friendlyTunError(action string, err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "operation not permitted"), strings.Contains(msg, "Permission denied"):
		return fmt.Errorf("%s失败：需要 root 权限，请用 sudo 运行，或先执行 sudo tunnelpilot install", action)
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "Device busy"), strings.Contains(msg, "in use"):
		return fmt.Errorf("%s失败：虚拟网卡名称 %s 已被占用，请修改配置中的 tun_name 后重试", action, "")
	case strings.Contains(msg, "no such file"):
		return fmt.Errorf("%s失败：系统未加载 utun 内核模块，请确认系统版本不低于 macOS 13", action)
	default:
		return fmt.Errorf("%s失败: %w", action, err)
	}
}

// detectPhysicalInterface 兜底识别物理网卡。
// param 无；返回启用且有 IPv4 的 en 网卡，无法确认时为空。
func detectPhysicalInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !strings.HasPrefix(iface.Name, "en") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				return iface.Name
			}
		}
	}
	return ""
}

// Compatibility 查询是否仅为应用缓存的 Fake-IP 保留直连通道。
// param 无；返回兼容状态，此时系统 DNS 与全局路由均不再接管。
func (m *Manager) Compatibility() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.compatibility }

// Close 供守护进程退出时彻底释放资源；普通停止应使用 Stop 保留缓存兼容。
// param 无；返回 DNS 或清理错误，DNS 恢复失败时保留网卡及备份。
func (m *Manager) Close() error { m.mu.Lock(); defer m.mu.Unlock(); return m.shutdownLocked() }

// resumeLocked 从缓存兼容状态恢复全局路由及 DNS，复用同一映射表和网络栈。
// param 无；返回恢复错误，失败退回缓存直连模式，保留所有必要的恢复信息。
func (m *Manager) resumeLocked() error {
	if len(m.dnsBackups) > 0 {
		return fmt.Errorf("DNS 回滚尚未完成，请先退出并恢复网络")
	}
	var profile *config.Profile
	if m.profile != nil {
		profile = m.profile()
		if err := m.configureDNS(profile, m.options.Inet4Address[0]); err != nil {
			return err
		}
	}
	if err := m.routes.resume(); err != nil {
		rollback := m.routes.pause()
		return errors.Join(err, rollback)
	}
	m.handler.SetBypass(false)
	backups, err := m.overrideDNS(systemDNSAddress(profile, m.options.Inet4Address[0], m.options.Inet4RouteExcludeAddress))
	m.dnsBackups = backups
	if err != nil {
		if len(backups) > 0 {
			// 仍有服务可能指向虚拟 DNS。保留全局路由与 DNS 处理，允许 Stop 重试恢复。
			m.compatibility = false
			m.running = true
			return err
		}
		m.handler.SetBypass(true)
		return errors.Join(err, m.routes.pause())
	}
	m.compatibility = false
	m.running = true
	m.lastError = ""
	return nil
}

// configureDNS 校验并装载此次接管的独立 DNS 上游。
// @param profile 为规则配置，prefix 是实际使用的 Fake-IP 网段。
// @return 无效配置返回错误，调用方在修改系统 DNS 与路由前退出。
func (m *Manager) configureDNS(profile *config.Profile, prefix netip.Prefix) error {
	servers, err := profile.DNSUpstreamAddresses(prefix)
	if err != nil {
		return err
	}
	m.dialer.SetDNSUpstreams(servers)
	return nil
}
