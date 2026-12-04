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
// 设置通道：NetworkManager 的 `nmcli connection modify <conn> ipv4.dns <列表>` +
// `nmcli connection up <conn>`（连接名与 DNS 列表走受控 Tail，运行期可传）。
// systemd-resolved 的 `resolvectl dns <iface>` 在受控形状里 iface 必须在声明 argv 中，
// 运行期 iface 无法传入；因此无 NM 时如实返回 E_UNSUPPORTED + 精确手工命令与缺口说明。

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

// NmConnection 是一条 NetworkManager 连接（名称 ↔ 设备）。
type NmConnection struct {
	// Name 是连接名（nmcli connection 的唯一标识）。
	Name string `json:"name"`
	// Device 是绑定的网卡名；未激活时可能为空。
	Device string `json:"device"`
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
	// CanSet 表示当前宿主具备在线设置上游的后端（nmcli）。
	CanSet bool `json:"can_set"`
	// Backend 是设置后端：nmcli / none。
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
	// Backend 是设置后端（固定 nmcli）。
	Backend string `json:"backend"`
	// VerifiedBy 是校验方式。
	VerifiedBy string `json:"verified_by"`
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
	if len(result.Connections) > 0 {
		result.CanSet = true
		result.Backend = "nmcli"
		result.Hint = "设置上游会修改对应 NetworkManager 连接并重新激活它；若连接是 DHCP，还需关闭自动 DNS 才能生效。"
	} else {
		result.Backend = "none"
		if status.Engine == EngineSystemdResolved {
			result.Hint = "未发现 NetworkManager 连接：systemd-resolved 的在线设置受内核受控形状限制，"
		} else {
			result.Hint = "当前引擎不支持在线设置上游（插件不写宿主配置文件）；"
		}
		result.Hint += "可手工执行 sudo resolvectl dns <iface> <server...>，或用发行版网络管理工具修改。"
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
	connection, ok := matchConnection(connections, iface)
	if !ok {
		command := "resolvectl dns " + iface + " " + strings.Join(normalized, " ")
		return UpstreamSetResult{}, &pluginapi.Error{
			Code:    CodeUnsupported,
			Message: "E_UNSUPPORTED: 未找到可修改的 NetworkManager 连接，无法在线设置上游",
			Detail: encodeDetail(map[string]string{
				"iface":          iface,
				"servers":        strings.Join(normalized, ","),
				"command":        "sudo " + command,
				"blocked_reason": "kernel_root_action_shape",
				"unblock_hint": "systemd-resolved 的 `resolvectl dns` 在受控形状里要求 iface 出现在声明 argv，运行期 iface 无法传入；" +
					"需要内核把该语句扩为 `resolvectl dns` + Tail [iface, server...] 后才能由插件直接落地。",
				"hint": "当前可手工执行 sudo " + command + "（立即生效、重启后可能被网络管理工具覆盖）；" +
					"或在 NetworkManager 里修改该连接的 ipv4.dns。",
			}),
		}
	}
	command := "nmcli connection modify " + connection.Name + " ipv4.dns " + strings.Join(normalized, ",")
	if d.Root == nil {
		return UpstreamSetResult{}, rootChannelUnavailableFor(RootActionNmcliModify, command)
	}
	out, err := d.Root.RunRootAction(ctx, RootActionNmcliModify, []string{connection.Name, "ipv4.dns", strings.Join(normalized, ",")})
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
		Iface:      iface,
		Connection: connection.Name,
		Servers:    normalized,
		Backend:    "nmcli",
		VerifiedBy: "nmcli-device-show",
		Applied:    d.deviceDNSApplied(ctx, iface, normalized),
		Note: "若该连接使用 DHCP，NetworkManager 可能继续下发 DNS；需要在连接上关闭自动 DNS" +
			"（ipv4.ignore-auto-dns=yes），该属性不在内核受控形状内。",
	}
	if result.Applied {
		result.Hint = "已修改并重新激活连接，设备 DNS 回读一致。"
	} else {
		result.Hint = "修改已提交，但设备 DNS 回读未包含全部新服务器：检查连接是否 DHCP 覆盖、是否还有其他 DNS 来源。"
	}
	return result, nil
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
		connections = append(connections, NmConnection{Name: name, Device: device})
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
