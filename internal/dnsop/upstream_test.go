package dnsop

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// nmHost 构造「systemd-resolved + NetworkManager」的假宿主。
func nmHost() *fakeHost {
	host := systemdHost()
	host.cmds["nmcli -t -f NAME,DEVICE connection show"] = "Wired connection 1:enp5s0\nlo:lo\n"
	host.cmds["nmcli -t -f ipv4.dns device show enp5s0"] = "IPV4.DNS:1.1.1.1,8.8.8.8\n"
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
}

// TestUpstreamSetWithoutNMReturnsHonestGap 无 NM 时如实 E_UNSUPPORTED，并给精确手工命令与缺口。
func TestUpstreamSetWithoutNMReturnsHonestGap(t *testing.T) {
	detector := Detector{Host: systemdHost(), Paths: DefaultPaths()}
	_, perr := detector.UpstreamSet(context.Background(), "enp5s0", []string{"1.1.1.1", "8.8.8.8"}, true)
	if perr == nil || perr.Code != CodeUnsupported {
		t.Fatalf("错误=%v，期望 E_UNSUPPORTED", perr)
	}
	detail := string(perr.Detail)
	if !strings.Contains(detail, "sudo resolvectl dns enp5s0 1.1.1.1 8.8.8.8") {
		t.Fatalf("detail 未给精确命令: %s", detail)
	}
	if !strings.Contains(detail, "kernel_root_action_shape") {
		t.Fatalf("detail 未给缺口标识: %s", detail)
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
