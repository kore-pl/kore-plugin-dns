package dnsop

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// nmHost 构造「systemd-resolved + NetworkManager（DHCP 且未关闭自动 DNS）」的假宿主。
func nmHost() *fakeHost {
	host := systemdHost()
	host.cmds["nmcli -t -f NAME,DEVICE connection show"] = "Wired connection 1:enp5s0\nlo:lo\n"
	host.cmds["nmcli -t -f ipv4.dns device show enp5s0"] = "IPV4.DNS:1.1.1.1,8.8.8.8\n"
	host.cmds["nmcli -t -f ipv4.method,ipv4.ignore-auto-dns connection show Wired connection 1"] = "ipv4.method:auto\nipv4.ignore-auto-dns:no\n"
	host.cmds["nmcli -t -f ipv4.method,ipv4.ignore-auto-dns connection show lo"] = "ipv4.method:manual\nipv4.ignore-auto-dns:no\n"
	return host
}

// TestParseResolvectlLinks 逐链路解析 Link / DNS Servers / Default Route。
func TestParseResolvectlLinks(t *testing.T) {
	text := `Global
         Protocols: -LLMNR
  resolv.conf mode: stub

Link 2 (enp5s0)
    Current Scopes: DNS
Current DNS Server: 1.1.1.1
       DNS Servers: 1.1.1.1 8.8.8.8
     Default Route: yes

Link 3 (wg0)
       DNS Servers: 10.0.0.53
`
	links := parseResolvectlLinks(text)
	if len(links) != 2 {
		t.Fatalf("links=%d，期望 2：%+v", len(links), links)
	}
	if links[0].Iface != "enp5s0" || !links[0].DefaultRoute || len(links[0].Servers) != 2 ||
		links[0].CurrentServer != "1.1.1.1" {
		t.Fatalf("enp5s0 解析不合格: %+v", links[0])
	}
	if links[1].Iface != "wg0" || links[1].DefaultRoute || links[1].Servers[0] != "10.0.0.53" {
		t.Fatalf("wg0 解析不合格: %+v", links[1])
	}
}

// TestSplitNmcliPair 连接名里的转义冒号不影响 NAME/DEVICE 拆分。
func TestSplitNmcliPair(t *testing.T) {
	cases := []struct {
		line, name, device string
	}{
		{"Wired connection 1:enp5s0", "Wired connection 1", "enp5s0"},
		{`Corp\:LAN:eth0`, "Corp:LAN", "eth0"},
		{"orphan", "orphan", ""},
	}
	for _, tc := range cases {
		name, device := splitNmcliPair(tc.line)
		if name != tc.name || device != tc.device {
			t.Fatalf("splitNmcliPair(%q)=(%q,%q)，期望 (%q,%q)", tc.line, name, device, tc.name, tc.device)
		}
	}
}

// TestUpstreamGetExposesLinksAndBackend 读出逐链路 DNS 与 NM 连接，标记可设置后端。
func TestUpstreamGetExposesLinksAndBackend(t *testing.T) {
	detector := Detector{Host: nmHost(), Paths: DefaultPaths()}
	result := detector.UpstreamGet(context.Background(), EngineSystemdResolved)
	if !result.CanSet || result.Backend != "nmcli" {
		t.Fatalf("应标记 nmcli 可设置: %+v", result)
	}
	if len(result.Links) != 1 || result.Links[0].Iface != "enp5s0" {
		t.Fatalf("links 不合格: %+v", result.Links)
	}
	if len(result.Connections) != 2 || result.Connections[0].Device != "enp5s0" {
		t.Fatalf("connections 不合格: %+v", result.Connections)
	}
	if !result.Connections[0].DHCP || result.Connections[0].Method != "auto" ||
		result.Connections[0].IgnoreAutoDNS {
		t.Fatalf("NM 连接 DHCP 诊断不合格: %+v", result.Connections[0])
	}
	if !strings.Contains(result.Hint, "ipv4.ignore-auto-dns") {
		t.Fatalf("Hint 未提示 DHCP 自动 DNS 风险: %s", result.Hint)
	}
}

// TestUpstreamSetWithoutNMAndResolvedUsesResolvectl 无 NM 但主引擎是 resolved 时走增补后的
// `resolvectl dns <iface> <servers...>` 形状，并在回读一致时标记 applied。
func TestUpstreamSetWithoutNMAndResolvedUsesResolvectl(t *testing.T) {
	host := systemdHost()
	host.cmds["resolvectl status"] = `Global
         Protocols: -LLMNR

Link 2 (enp5s0)
       DNS Servers: 1.1.1.1 8.8.8.8
`
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 0}}
	detector := Detector{Host: host, Paths: DefaultPaths(), Root: root}
	result, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1", "8.8.8.8"}, true)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if result.Backend != "resolvectl" || !result.Applied || result.VerifiedBy != "resolvectl-status" {
		t.Fatalf("结果不合格: %+v", result)
	}
	if len(root.calls) != 2 {
		t.Fatalf("root 调用=%d，期望 2（dns + flush）：%+v", len(root.calls), root.calls)
	}
	if root.calls[0].ActionID != RootActionResolvectlDNS {
		t.Fatalf("首个动作=%s，期望 %s", root.calls[0].ActionID, RootActionResolvectlDNS)
	}
	wantArgs := []string{"enp5s0", "1.1.1.1", "8.8.8.8"}
	if strings.Join(root.calls[0].Args, ",") != strings.Join(wantArgs, ",") {
		t.Fatalf("追加参数=%v，期望 %v", root.calls[0].Args, wantArgs)
	}
	if root.calls[1].ActionID != RootActionResolvedFlush || len(root.calls[1].Args) != 0 {
		t.Fatalf("flush 调用不合格: %+v", root.calls[1])
	}
}

// TestUpstreamSetWithoutRootNeedsRoot 无 NM + resolved 但没有提权通道时如实 E_NEED_ROOT。
func TestUpstreamSetWithoutRootNeedsRoot(t *testing.T) {
	detector := Detector{Host: systemdHost(), Paths: DefaultPaths()}
	_, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1"}, true)
	if perr == nil || perr.Code != CodeNeedRoot {
		t.Fatalf("错误=%v，期望 E_NEED_ROOT", perr)
	}
	if !strings.Contains(string(perr.Detail), "sudo resolvectl dns enp5s0 1.1.1.1") {
		t.Fatalf("detail 未给精确命令: %s", perr.Detail)
	}
}

// TestUpstreamSetWithoutNMAndNoResolvedUnsupported 既无 NM 也不是 resolved 时保持 E_UNSUPPORTED。
func TestUpstreamSetWithoutNMAndNoResolvedUnsupported(t *testing.T) {
	detector := Detector{Host: newFakeHost(), Paths: DefaultPaths()}
	_, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1"}, true)
	if perr == nil || perr.Code != CodeUnsupported {
		t.Fatalf("错误=%v，期望 E_UNSUPPORTED", perr)
	}
	if !strings.Contains(string(perr.Detail), "engine_not_resolved_and_no_nm") {
		t.Fatalf("detail 未给缺口标识: %s", perr.Detail)
	}
}

// TestUpstreamSetResolvectlShapeRejected 旧内核拒绝追加形状时返回 E_UPSTREAM + 手工命令。
func TestUpstreamSetResolvectlShapeRejected(t *testing.T) {
	root := &fakeRootRunner{
		out: RootActionOutput{ExitCode: 1, Stderr: "E_INVALID: args do not match command shape"},
		err: errors.New("kernel rejected append args"),
	}
	detector := Detector{Host: systemdHost(), Paths: DefaultPaths(), Root: root}
	_, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1"}, true)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("错误=%v，期望 E_UPSTREAM", perr)
	}
	detail := string(perr.Detail)
	if !strings.Contains(detail, "sudo resolvectl dns enp5s0 1.1.1.1") || !strings.Contains(detail, "5877c2e") {
		t.Fatalf("detail 未给手工命令或形状缺口: %s", detail)
	}
}

// TestUpstreamSetViaNmcli 经 root 通道修改连接并回读设备 DNS。
func TestUpstreamSetViaNmcli(t *testing.T) {
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 0}}
	detector := Detector{Host: nmHost(), Paths: DefaultPaths(), Root: root}
	result, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1", "8.8.8.8", "1.1.1.1"}, true)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if !result.Applied || result.Connection != "Wired connection 1" || len(result.Servers) != 2 {
		t.Fatalf("结果不合格: %+v", result)
	}
	if !result.DHCP || result.IgnoreAutoDNS {
		t.Fatalf("DHCP 诊断不合格: %+v", result)
	}
	if len(result.ManualCommands) != 2 ||
		!strings.Contains(result.ManualCommands[0], "ipv4.ignore-auto-dns yes") {
		t.Fatalf("应给出 ignore-auto-dns 手工命令: %+v", result.ManualCommands)
	}
	if len(root.calls) != 2 {
		t.Fatalf("root 调用=%d，期望 2（modify + up）：%+v", len(root.calls), root.calls)
	}
	if root.calls[0].ActionID != RootActionNmcliModify ||
		len(root.calls[0].Args) != 3 || root.calls[0].Args[1] != "ipv4.dns" ||
		root.calls[0].Args[2] != "1.1.1.1,8.8.8.8" {
		t.Fatalf("modify 参数不合格: %+v", root.calls[0])
	}
	if root.calls[1].ActionID != RootActionNmcliUp || root.calls[1].Args[0] != "Wired connection 1" {
		t.Fatalf("up 参数不合格: %+v", root.calls[1])
	}
}

// TestUpstreamSetValidation 校验 iface / servers / confirm。
func TestUpstreamSetValidation(t *testing.T) {
	detector := Detector{Host: nmHost(), Paths: DefaultPaths(), Root: &fakeRootRunner{}}
	cases := []struct {
		name    string
		iface   string
		servers []string
		confirm bool
		want    string
	}{
		{"空 iface", "", []string{"1.1.1.1"}, true, "iface 不合法"},
		{"注入形状", "eth0;reboot", []string{"1.1.1.1"}, true, "iface 不合法"},
		{"空 servers", "enp5s0", nil, true, "servers 不能为空"},
		{"主机名", "enp5s0", []string{"dns.google"}, true, "非法 IP"},
		{"缺确认", "enp5s0", []string{"1.1.1.1"}, false, "二次确认"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, perr := detector.UpstreamSet(context.Background(), tc.iface, tc.servers, tc.confirm)
			if perr == nil || perr.Code != "E_INVALID" || !strings.Contains(perr.Message, tc.want) {
				t.Fatalf("错误=%v，期望 E_INVALID 含 %q", perr, tc.want)
			}
		})
	}
}

// TestCallUpstreamSetDispatches 方法面连通：upstream.set 走完整链路。
func TestCallUpstreamSetDispatches(t *testing.T) {
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 0}}
	detector := Detector{Host: nmHost(), Paths: DefaultPaths(), Root: root}
	raw, perr := detector.Call(context.Background(), "upstream.set",
		json.RawMessage(`{"iface":"enp5s0","servers":["1.1.1.1","8.8.8.8"],"confirm":true}`), 0)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	var result UpstreamSetResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果失败: %v", err)
	}
	if !result.Applied {
		t.Fatalf("结果未 applied: %+v", result)
	}
}
