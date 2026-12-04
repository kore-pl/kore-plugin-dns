package dnsop

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// lifecycleHost 构造「systemd-resolved 在跑且开机自启」的假宿主。
func lifecycleHost() *fakeHost {
	host := systemdHost()
	host.cmds["systemctl is-enabled systemd-resolved"] = "enabled\n"
	host.cmds["systemctl is-active dnsmasq"] = "inactive\n"
	host.cmds["systemctl is-enabled dnsmasq"] = "disabled\n"
	return host
}

// TestStatusExposesUnitAndEnabled D1：引擎状态要给出 unit 与开机自启态，供启停/日志复用。
func TestStatusExposesUnitAndEnabled(t *testing.T) {
	result := Detector{Host: lifecycleHost(), Paths: DefaultPaths()}.Status(context.Background(), EngineAuto)
	target, ok := findEngine(result.Engines, EngineSystemdResolved)
	if !ok {
		t.Fatal("未找到 systemd-resolved")
	}
	if target.Unit != "systemd-resolved" || target.Enabled != "enabled" {
		t.Fatalf("unit/enabled 不合格: unit=%q enabled=%q", target.Unit, target.Enabled)
	}
	for _, engine := range result.Engines {
		if engine.Engine == EngineDnsmasq && (engine.Unit != "dnsmasq" || engine.Enabled != "disabled") {
			t.Fatalf("dnsmasq 探测不合格: %+v", engine)
		}
	}
}

// TestControlEngineRequiresRoot 无提权通道时 E_NEED_ROOT，不降级为进程内 sudo。
func TestControlEngineRequiresRoot(t *testing.T) {
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths()}
	_, perr := detector.ControlEngine(context.Background(), "stop", "")
	if perr == nil || perr.Code != CodeNeedRoot {
		t.Fatalf("错误=%v，期望 E_NEED_ROOT", perr)
	}
	if !strings.Contains(perr.Message, "systemctl stop systemd-resolved") {
		t.Fatalf("message 未给出具体命令: %q", perr.Message)
	}
}

// TestControlEngineUsesRootActionWithUnit D5：启停经 root-action 执行，unit 走追加参数。
func TestControlEngineUsesRootActionWithUnit(t *testing.T) {
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 0}}
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths(), Root: root}
	result, perr := detector.ControlEngine(context.Background(), "restart", EngineSystemdResolved)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if len(root.calls) != 1 {
		t.Fatalf("root 调用次数=%d，期望 1", len(root.calls))
	}
	if root.calls[0].ActionID != RootActionSystemctlRestart {
		t.Fatalf("action=%q，期望 %q", root.calls[0].ActionID, RootActionSystemctlRestart)
	}
	if len(root.calls[0].Args) != 1 || root.calls[0].Args[0] != "systemd-resolved" {
		t.Fatalf("args=%v，期望 [systemd-resolved]", root.calls[0].Args)
	}
	if !result.OK || result.Unit != "systemd-resolved" || !result.Running {
		t.Fatalf("结果不合格: %+v", result)
	}
}

// TestControlEngineRootNonZeroExit root 动作退出码非 0 → E_UPSTREAM，不冒充权限错误。
func TestControlEngineRootNonZeroExit(t *testing.T) {
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 1, Stderr: "Unit systemd-resolved.service not found."}}
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths(), Root: root}
	_, perr := detector.ControlEngine(context.Background(), "start", EngineSystemdResolved)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("错误=%v，期望 E_UPSTREAM", perr)
	}
}

// TestCallEngineStopNeedsConfirm 停/重启在方法面强制二次确认；start 不需要。
func TestCallEngineStopNeedsConfirm(t *testing.T) {
	root := &fakeRootRunner{out: RootActionOutput{ExitCode: 0}}
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths(), Root: root}
	if _, perr := detector.Call(context.Background(), "engine.stop", json.RawMessage(`{}`), 0); perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("stop 缺确认应 E_INVALID，实际 %v", perr)
	}
	if len(root.calls) != 0 {
		t.Fatalf("缺确认时不应触达提权通道: %+v", root.calls)
	}
	if _, perr := detector.Call(context.Background(), "engine.start", json.RawMessage(`{}`), 0); perr != nil {
		t.Fatalf("start 不应要求确认: %v", perr)
	}
}

// TestLogsReadsJournal 读取 journald 最近 N 行；引擎未运行时给提示。
func TestLogsReadsJournal(t *testing.T) {
	host := lifecycleHost()
	host.cmds["journalctl -u systemd-resolved -n 20 --no-pager -o short-iso"] =
		"2026-12-04T10:00:00+0800 host systemd-resolved[1]: started\n" +
			"2026-12-04T10:00:01+0800 host systemd-resolved[1]: ready\n\n"
	detector := Detector{Host: host, Paths: DefaultPaths()}
	result, perr := detector.Logs(context.Background(), EngineSystemdResolved, 20)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if result.Count != 2 || result.Lines[1] != "2026-12-04T10:00:01+0800 host systemd-resolved[1]: ready" {
		t.Fatalf("日志解析不合格: %+v", result)
	}
}

// TestLogsPermissionDenied journald 无读权限 → E_NEED_ROOT。
func TestLogsPermissionDenied(t *testing.T) {
	host := lifecycleHost()
	host.cmdErrs["journalctl -u systemd-resolved -n 100 --no-pager -o short-iso"] =
		&fs.PathError{Op: "open", Path: "/run/log/journal", Err: fs.ErrPermission}
	detector := Detector{Host: host, Paths: DefaultPaths()}
	_, perr := detector.Logs(context.Background(), EngineSystemdResolved, 100)
	if perr == nil || perr.Code != CodeNeedRoot {
		t.Fatalf("错误=%v，期望 E_NEED_ROOT", perr)
	}
}

// TestUpgradePlanIsReadOnly D10：只给计划，executed 恒为 false。
func TestUpgradePlanIsReadOnly(t *testing.T) {
	host := lifecycleHost()
	host.binaries["apt-cache"] = true
	host.binaries["apt-get"] = true
	host.cmds["apt-cache policy systemd"] = "systemd:\n  Installed: 255.4-1ubuntu8.2\n  Candidate: 255.4-1ubuntu8.6\n"
	detector := Detector{Host: host, Paths: DefaultPaths()}
	result, perr := detector.UpgradeEngine(context.Background(), EngineSystemdResolved)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if result.Executed {
		t.Fatal("升级计划不应代执行")
	}
	if result.Manager != "apt" || result.Package != "systemd" || !result.Upgradable ||
		result.Candidate != "255.4-1ubuntu8.6" {
		t.Fatalf("升级计划不合格: %+v", result)
	}
	if len(result.Commands) == 0 || !strings.Contains(result.Commands[1], "systemd") {
		t.Fatalf("命令不合格: %v", result.Commands)
	}
}

// TestUpgradeUnknownManager 无包管理器时如实说明，不臆造命令。
func TestUpgradeUnknownManager(t *testing.T) {
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths()}
	result, perr := detector.UpgradeEngine(context.Background(), EngineSystemdResolved)
	if perr != nil {
		t.Fatalf("意外错误: %v", perr)
	}
	if result.Manager != "unknown" || result.Hint == "" {
		t.Fatalf("未知包管理器降级不合格: %+v", result)
	}
}

// TestControlEngineRootChannelError root 通道返回 E_NEED_ROOT 时保留该码。
func TestControlEngineRootChannelError(t *testing.T) {
	root := &fakeRootRunner{err: errors.New("E_NEED_ROOT: 需要 root")}
	detector := Detector{Host: lifecycleHost(), Paths: DefaultPaths(), Root: root}
	_, perr := detector.ControlEngine(context.Background(), "start", "")
	if perr == nil || perr.Code != CodeNeedRoot {
		t.Fatalf("错误=%v，期望 E_NEED_ROOT", perr)
	}
}
