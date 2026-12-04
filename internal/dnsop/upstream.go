package dnsop

import (
	"context"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件实现 DNS 上游的读取与在线设置（D4 配置）。
//
// 设置通道（按优先级）：
//  1. NetworkManager：`nmcli connection modify <conn> ipv4.dns <列表>` + `nmcli connection up <conn>`
//     （连接名与 DNS 列表走受控 Tail，运行期可传）；
//  2. systemd-resolved：`resolvectl dns <iface> <servers...>`（内核 ≥ 含 kore 5877c2e 的追加形状，
//     iface 与 servers 走受控 Tail；运行期生效，重启/链路重置后可能丢失）。
//
// DHCP 场景：NetworkManager 可能继续下发 DNS；`ipv4.ignore-auto-dns` 尚未进入受控形状，
// 插件只做诊断并给出精确手工命令，不伪造“已关闭”。

// ifaceNameRE 是 Linux 网卡名形状（IFNAMSIZ 15 字节）。
var ifaceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$`)

// maxUpstreamServers 是单次设置的 DNS 服务器上限。
const maxUpstreamServers = 8

// UpstreamLink 是 `resolvectl status` 的一个链路段。
type UpstreamLink struct {
	// Iface 是链路（网卡）名。
	Iface string `json:"iface"`
	// DefaultRoute 表示该链路是默认路由。
	DefaultRoute bool `json:"default_route"`
	// CurrentServer 是当前使用的 DNS 服务器。
	CurrentServer string `json:"current_server,omitempty"`
	// Servers 是该链路配置的 DNS 上游。
	Servers []string `json:"servers"`
}

// NmConnection 是一条 NetworkManager 连接（名称 ↔ 设备 + IPv4 方式）。
type NmConnection struct {
	// Name 是连接名（nmcli connection 的唯一标识）。
	Name string `json:"name"`
	// Device 是绑定的网卡名；未激活时可能为空。
	Device string `json:"device"`
	// Method 是 ipv4.method（auto=DHCP，manual=静态，其他值原样透传）。
	Method string `json:"method,omitempty"`
	// IgnoreAutoDNS 表示 ipv4.ignore-auto-dns=yes（已关闭 DHCP 自动下发 DNS）。
	IgnoreAutoDNS bool `json:"ignore_auto_dns"`
	// DHCP 表示该连接使用 DHCP（ipv4.method=auto）。
	DHCP bool `json:"dhcp"`
}

// UpstreamGetResult 是 dns.upstream.get 的结果。
type UpstreamGetResult struct {
	// Engine 是当前主引擎。
	Engine string `json:"engine"`
	// Upstreams 是主引擎的上游（与 dns.status 同口径）。
	Upstreams []string `json:"upstreams"`
	// ResolvNameservers 是 /etc/resolv.conf 里生效的 nameserver。
	ResolvNameservers []string `json:"resolv_nameservers"`
	// Links 是 resolvectl 报告的逐链路 DNS（非 resolved 时为空）。
	Links []UpstreamLink `json:"links"`
	// Connections 是 NetworkManager 连接（无 NM 时为空）。
	Connections []NmConnection `json:"connections"`
	// CanSet 表示当前宿主具备在线设置上游的后端（nmcli 或 resolvectl）。
	CanSet bool `json:"can_set"`
	// Backend 是设置后端：nmcli / resolvectl / none。
	Backend string `json:"backend"`
	// Hint 是设置方式与限制说明。
	Hint string `json:"hint,omitempty"`
}

// UpstreamSetResult 是 dns.upstream.set 的结果。
type UpstreamSetResult struct {
	// Iface 是目标链路。
	Iface string `json:"iface"`
	// Connection 是实际修改的 NetworkManager 连接名。
	Connection string `json:"connection"`
	// Servers 是本次设置的 DNS 服务器（去重后）。
	Servers []string `json:"servers"`
	// Applied 表示回读确认已生效。
	Applied bool `json:"applied"`
	// Backend 是设置后端：nmcli / resolvectl。
	Backend string `json:"backend"`
	// VerifiedBy 是校验方式。
	VerifiedBy string `json:"verified_by"`
	// DHCP 表示目标连接使用 DHCP（DHCP 可能继续下发 DNS）。
	DHCP bool `json:"dhcp"`
	// IgnoreAutoDNS 表示目标连接已关闭自动 DNS。
	IgnoreAutoDNS bool `json:"ignore_auto_dns"`
	// ManualCommands 是当前内核形状无法代执行、需用户手工执行的命令。
	ManualCommands []string `json:"manual_commands,omitempty"`
	// Note / Hint 是限制与下一步说明。
	Note string `json:"note,omitempty"`
	Hint string `json:"hint,omitempty"`
}

// UpstreamGet 读取主引擎上游、逐链路 DNS 与 NetworkManager 连接。
func (d Detector) UpstreamGet(ctx context.Context, engine string) UpstreamGetResult {
	status := d.Status(ctx, d.engineOrDefault(engine))
	result := UpstreamGetResult{
		Engine:            status.Engine,
		Upstreams:         status.Upstreams,
		ResolvNameservers: status.ResolvNameservers,
		Links:             []UpstreamLink{},
		Connections:       []NmConnection{},
	}
	if out, err := d.Host.Run(ctx, "resolvectl", "status"); err == nil {
		result.Links = parseResolvectlLinks(out)
	}
	result.Connections = d.nmConnections(ctx)
	switch {
	case len(result.Connections) > 0:
		result.CanSet = true
		result.Backend = "nmcli"
		result.Hint = "设置上游会修改对应 NetworkManager 连接并重新激活它。"
		if names := dhcpConnectionsWithoutIgnore(result.Connections); len(names) > 0 {
			result.Hint += " 连接 " + strings.Join(names, "、") +
				" 使用 DHCP 且未关闭自动 DNS（ipv4.ignore-auto-dns），DHCP 可能继续下发 DNS 覆盖设置。"
		}
	case status.Engine == EngineSystemdResolved:
		result.CanSet = true
		result.Backend = "resolvectl"
		result.Hint = "未发现 NetworkManager 连接：可经内核提权通道执行 resolvectl dns <iface> <server...>；" +
			"该设置运行期生效，重启或链路重置后可能丢失。"
	default:
		result.Backend = "none"
		result.Hint = "当前引擎不支持在线设置上游（插件不写宿主配置文件）；" +
			"可手工执行 sudo resolvectl dns <iface> <server...>，或用发行版网络管理工具修改。"
	}
	if status.ErrorCode != "" {
		result.Hint = strings.TrimSpace(result.Hint + " " + status.Hint)
	}
	return result
}

// UpstreamSet 经 NetworkManager 设置指定链路的 DNS 上游。
func (d Detector) UpstreamSet(ctx context.Context, iface string, servers []string, confirm bool) (UpstreamSetResult, *pluginapi.Error) {
	iface = strings.TrimSpace(iface)
	if !ifaceNameRE.MatchString(iface) {
		return UpstreamSetResult{}, invalidParam("iface 不合法：需要 Linux 网卡名（1–15 位字母数字或 _.:@-），例如 eth0；请用 dns.upstream.get 查看 links")
	}
	normalized, perr := normalizeUpstreamServers(servers)
	if perr != nil {
		return UpstreamSetResult{}, perr
	}
	if !confirm {
		return UpstreamSetResult{}, invalidParam("设置上游会修改 NetworkManager 连接并重新激活链路，需要二次确认：请传 confirm=true 后重试")
	}
	connections := d.nmConnections(ctx)
	if connection, ok := matchConnection(connections, iface); ok {
		return d.setViaNmcli(ctx, connection, iface, normalized)
	}
	if d.Status(ctx, "").Engine == EngineSystemdResolved {
		return d.setViaResolvectl(ctx, iface, normalized)
	}
	command := "resolvectl dns " + iface + " " + strings.Join(normalized, " ")
	return UpstreamSetResult{}, &pluginapi.Error{
		Code:    CodeUnsupported,
		Message: "E_UNSUPPORTED: 未发现可修改的 NetworkManager 连接，且当前主引擎不是 systemd-resolved",
		Detail: encodeDetail(map[string]string{
			"iface":          iface,
			"servers":        strings.Join(normalized, ","),
			"command":        "sudo " + command,
			"blocked_reason": "engine_not_resolved_and_no_nm",
			"hint": "插件不写宿主配置文件。当前可用发行版工具修改上游（如 dnsmasq/bind9 的配置 + reload），" +
				"或安装并启用 NetworkManager 后重试；若已启用 systemd-resolved，可用 sudo " + command + " 临时设置。",
		}),
	}
}

// dhcpConnectionsWithoutIgnore 返回「使用 DHCP 且未关闭自动 DNS」的连接名。
func dhcpConnectionsWithoutIgnore(connections []NmConnection) []string {
	names := make([]string, 0, len(connections))
	for _, connection := range connections {
		if connection.DHCP && !connection.IgnoreAutoDNS {
			names = append(names, connection.Name)
		}
	}
	return names
}

// setViaNmcli 经 NetworkManager 修改连接 DNS 并重新激活；DHCP 场景给出 ignore-auto-dns 手工命令。
func (d Detector) setViaNmcli(ctx context.Context, connection NmConnection, iface string, servers []string) (UpstreamSetResult, *pluginapi.Error) {
	command := "nmcli connection modify " + connection.Name + " ipv4.dns " + strings.Join(servers, ",")
	if d.Root == nil {
		return UpstreamSetResult{}, rootChannelUnavailableFor(RootActionNmcliModify, command)
	}
	out, err := d.Root.RunRootAction(ctx, RootActionNmcliModify, []string{connection.Name, "ipv4.dns", strings.Join(servers, ",")})
	if err != nil {
		return UpstreamSetResult{}, rootActionFailedFor(out, err, RootActionNmcliModify, command)
	}
	if out.ExitCode != 0 {
		return UpstreamSetResult{}, rootActionExitFailed(out, command)
	}
	upCommand := "nmcli connection up " + connection.Name
	upOut, err := d.Root.RunRootAction(ctx, RootActionNmcliUp, []string{connection.Name})
	if err != nil {
		return UpstreamSetResult{}, rootActionFailedFor(upOut, err, RootActionNmcliUp, upCommand)
	}
	if upOut.ExitCode != 0 {
		return UpstreamSetResult{}, rootActionExitFailed(upOut, upCommand)
	}
	result := UpstreamSetResult{
		Iface:         iface,
		Connection:    connection.Name,
		Servers:       servers,
		Backend:       "nmcli",
		VerifiedBy:    "nmcli-device-show",
		Applied:       d.deviceDNSApplied(ctx, iface, servers),
		DHCP:          connection.DHCP,
		IgnoreAutoDNS: connection.IgnoreAutoDNS,
	}
	if connection.DHCP && !connection.IgnoreAutoDNS {
		result.ManualCommands = []string{
			"sudo nmcli connection modify " + connection.Name + " ipv4.ignore-auto-dns yes",
			"sudo nmcli connection up " + connection.Name,
		}
		result.Note = "该连接使用 DHCP 且未关闭自动 DNS：DHCP 仍可能下发 DNS 覆盖本次设置。" +
			"ipv4.ignore-auto-dns 尚未进入内核受控形状，插件不能代执行；请按 manual_commands 手工关闭后重试。"
	}
	if result.Applied {
		result.Hint = "已修改并重新激活连接，设备 DNS 回读一致。"
	} else {
		result.Hint = "修改已提交，但设备 DNS 回读未包含全部新服务器：检查 DHCP 是否覆盖、是否还有其他 DNS 来源。"
	}
	return result, nil
}

// setViaResolvectl 经内核提权通道执行 resolvectl dns <iface> <servers...>（新追加形状）。
func (d Detector) setViaResolvectl(ctx context.Context, iface string, servers []string) (UpstreamSetResult, *pluginapi.Error) {
	command := "resolvectl dns " + iface + " " + strings.Join(servers, " ")
	if d.Root == nil {
		return UpstreamSetResult{}, rootChannelUnavailableFor(RootActionResolvectlDNS, command)
	}
	args := append([]string{iface}, servers...)
	out, err := d.Root.RunRootAction(ctx, RootActionResolvectlDNS, args)
	if err != nil {
		return UpstreamSetResult{}, resolvectlActionFailed(out, err, command)
	}
	if out.ExitCode != 0 {
		return UpstreamSetResult{}, resolvectlActionFailed(out, nil, command)
	}
	result := UpstreamSetResult{
		Iface:      iface,
		Servers:    servers,
		Backend:    "resolvectl",
		VerifiedBy: "resolvectl-status",
		Applied:    d.linkDNSApplied(ctx, iface, servers),
		Note:       "已通过 resolvectl 设置该链路 DNS（运行期生效）；链路重置、重启或 NetworkManager 重新下发后可能丢失。",
	}
	if flushOut, flushErr := d.Root.RunRootAction(ctx, RootActionResolvedFlush, nil); flushErr != nil || flushOut.ExitCode != 0 {
		result.Note += " 刷新解析缓存未成功，旧缓存可能短暂生效。"
	}
	if result.Applied {
		result.Hint = "resolvectl status 回读一致。"
	} else {
		result.Hint = "命令已执行，但 resolvectl status 回读未包含全部新服务器：检查链路名与 systemd-resolved 状态。"
	}
	return result, nil
}

// resolvectlActionFailed 把 resolvectl 失败映射为 E_UPSTREAM，并附精确手工命令与形状缺口说明。
func resolvectlActionFailed(out RootActionOutput, err error, command string) *pluginapi.Error {
	detail := map[string]string{
		"action":  RootActionResolvectlDNS,
		"command": "sudo " + command,
		"hint": "内核拒绝了 resolvectl dns 追加形状或执行失败。若内核较旧（不含 kore 5877c2e 的 " +
			"`resolvectl dns` + Tail [iface, servers...] 形状），请先升级内核；" +
			"当前可手工执行 sudo " + command + "（立即生效，重启或链路重置后可能被网络管理工具覆盖）。",
	}
	if err != nil {
		detail["error"] = truncate(err.Error(), 500)
	}
	if stderr := strings.TrimSpace(out.Stderr); stderr != "" {
		detail["stderr"] = truncate(stderr, 1000)
	}
	return &pluginapi.Error{
		Code:    pluginapi.E_UPSTREAM,
		Message: "E_UPSTREAM: 提权通道执行 " + command + " 失败",
		Detail:  encodeDetail(detail),
	}
}

// linkDNSApplied 用 resolvectl status 回读链路 DNS，确认新服务器已生效。
func (d Detector) linkDNSApplied(ctx context.Context, iface string, servers []string) bool {
	out, err := d.Host.Run(ctx, "resolvectl", "status")
	if err != nil {
		return false
	}
	for _, link := range parseResolvectlLinks(out) {
		if link.Iface != iface {
			continue
		}
		configured := make(map[string]bool, len(link.Servers))
		for _, server := range link.Servers {
			configured[server] = true
		}
		for _, server := range servers {
			if !configured[server] {
				return false
			}
		}
		return true
	}
	return false
}

// normalizeUpstreamServers 校验并去重上游服务器：1..8 个合法 IP。
func normalizeUpstreamServers(servers []string) ([]string, *pluginapi.Error) {
	seen := make(map[string]bool, len(servers))
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		server := strings.TrimSpace(raw)
		if server == "" {
			continue
		}
		if net.ParseIP(server) == nil {
			return nil, invalidParam("servers 含非法 IP " + server + "：只接受 IPv4 / IPv6 地址（不接受主机名），请修正后重试")
		}
		if seen[server] {
			continue
		}
		seen[server] = true
		out = append(out, server)
	}
	if len(out) == 0 {
		return nil, invalidParam("servers 不能为空：请提供至少 1 个 DNS 服务器 IP")
	}
	if len(out) > maxUpstreamServers {
		return nil, invalidParam("servers 数量超限：单次最多 " + strconv.Itoa(maxUpstreamServers) + " 个")
	}
	return out, nil
}

// nmConnections 读取 NetworkManager 连接清单（无 NM 时返回空）。
func (d Detector) nmConnections(ctx context.Context) []NmConnection {
	out, err := d.Host.Run(ctx, "nmcli", "-t", "-f", "NAME,DEVICE", "connection", "show")
	if err != nil {
		return nil
	}
	connections := make([]NmConnection, 0, 4)
	for _, raw := range strings.Split(out, "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		name, device := splitNmcliPair(raw)
		if name == "" {
			continue
		}
		connection := NmConnection{Name: name, Device: device}
		detailOut, detailErr := d.Host.Run(ctx, "nmcli", "-t", "-f", "ipv4.method,ipv4.ignore-auto-dns", "connection", "show", name)
		if detailErr == nil {
			for _, detail := range strings.Split(detailOut, "\n") {
				key, value, ok := strings.Cut(strings.TrimSpace(detail), ":")
				if !ok {
					continue
				}
				switch strings.TrimSpace(key) {
				case "ipv4.method":
					connection.Method = strings.TrimSpace(value)
				case "ipv4.ignore-auto-dns":
					connection.IgnoreAutoDNS = strings.EqualFold(strings.TrimSpace(value), "yes")
				}
			}
		}
		connection.DHCP = strings.EqualFold(connection.Method, "auto")
		connections = append(connections, connection)
	}
	return connections
}

// splitNmcliPair 按最后一个未转义的冒号拆 `NAME:DEVICE`（nmcli -t 用 \: 转义）。
func splitNmcliPair(line string) (string, string) {
	index := -1
	for pos := 0; pos < len(line); pos++ {
		if line[pos] != ':' {
			continue
		}
		if pos > 0 && line[pos-1] == '\\' {
			continue
		}
		index = pos
	}
	if index < 0 {
		return strings.ReplaceAll(line, `\:`, ":"), ""
	}
	name := strings.ReplaceAll(line[:index], `\:`, ":")
	return name, strings.TrimSpace(line[index+1:])
}

// matchConnection 先按设备名精确匹配，再按连接名匹配（连接名可能等于网卡名）。
func matchConnection(connections []NmConnection, iface string) (NmConnection, bool) {
	for _, connection := range connections {
		if connection.Device == iface {
			return connection, true
		}
	}
	for _, connection := range connections {
		if connection.Name == iface {
			return connection, true
		}
	}
	return NmConnection{}, false
}

// deviceDNSApplied 回读设备 DNS，确认设置已生效。
func (d Detector) deviceDNSApplied(ctx context.Context, iface string, servers []string) bool {
	out, err := d.Host.Run(ctx, "nmcli", "-t", "-f", "ipv4.dns", "device", "show", iface)
	if err != nil {
		return false
	}
	configured := make(map[string]bool, len(servers))
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		index := strings.Index(line, ":")
		if index < 0 {
			continue
		}
		for _, field := range strings.FieldsFunc(line[index+1:], func(r rune) bool { return r == ',' || r == ' ' }) {
			configured[field] = true
		}
	}
	for _, server := range servers {
		if !configured[server] {
			return false
		}
	}
	return true
}

// parseResolvectlLinks 解析 `resolvectl status` 的逐链路 DNS 段。
func parseResolvectlLinks(text string) []UpstreamLink {
	links := make([]UpstreamLink, 0, 4)
	current := -1
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Link ") {
			iface := resolvectlLinkIface(line)
			if iface == "" {
				current = -1
				continue
			}
			links = append(links, UpstreamLink{Iface: iface, Servers: []string{}})
			current = len(links) - 1
			continue
		}
		if current < 0 {
			continue
		}
		switch {
		case strings.HasPrefix(line, "DNS Servers:"):
			for _, field := range strings.Fields(strings.TrimPrefix(line, "DNS Servers:")) {
				links[current].Servers = append(links[current].Servers, field)
			}
		case strings.HasPrefix(line, "Current DNS Server:"):
			links[current].CurrentServer = strings.TrimSpace(strings.TrimPrefix(line, "Current DNS Server:"))
		case strings.HasPrefix(line, "Default Route:"):
			links[current].DefaultRoute = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(line, "Default Route:")), "yes")
		}
	}
	return links
}

// resolvectlLinkIface 从 `Link 2 (enp5s0)` 提取 enp5s0。
func resolvectlLinkIface(line string) string {
	open := strings.IndexByte(line, '(')
	close := strings.LastIndexByte(line, ')')
	if open < 0 || close <= open+1 {
		return ""
	}
	return strings.TrimSpace(line[open+1 : close])
}
