package dnsop

import (
	"context"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件实现 DNS 引擎生命周期（D1 版本/单元探测、D5 启停、D9 日志、D10 升级计划）。
//
// 边界不变：插件不内置 DNS 服务、不写宿主配置文件；启停与上游变更只经内核
// root-action 通道执行 info.json 声明过的固定 argv。

// engineUnits 是各引擎的默认 systemd 单元（bind9 的单元名随发行版不同，按序探测）。
var engineUnits = map[string][]string{
	EngineSystemdResolved: {"systemd-resolved"},
	EngineDnsmasq:         {"dnsmasq"},
	EngineBind9:           {"named", "bind9"},
	EngineCoreDNS:         {"coredns"},
}

// EngineControlResult 是 dns.engine.start / stop / restart 的结果。
type EngineControlResult struct {
	// Engine 是实际操作的引擎。
	Engine string `json:"engine"`
	// Unit 是实际操作的 systemd 单元。
	Unit string `json:"unit"`
	// Action 是 start / stop / restart。
	Action string `json:"action"`
	// OK 表示动作已成功提交。
	OK bool `json:"ok"`
	// Running / Enabled 是动作后回读的运行态与开机自启态。
	Running bool   `json:"running"`
	Enabled string `json:"enabled"`
	// Version 是回读到的引擎版本。
	Version string `json:"version,omitempty"`
	// Hint 是可操作提示。
	Hint string `json:"hint,omitempty"`
}

// EngineLogsResult 是 dns.logs 的结果。
type EngineLogsResult struct {
	// Engine / Unit 是日志来源。
	Engine string `json:"engine"`
	Unit   string `json:"unit"`
	// Lines 是最近 N 行日志（原样，UTF-8 边界安全截断）。
	Lines []string `json:"lines"`
	// Count 是返回行数。
	Count int `json:"count"`
	// Truncated 表示因单行上限被截断。
	Truncated bool `json:"truncated"`
	// Hint 是降级说明。
	Hint string `json:"hint,omitempty"`
	// ErrorCode 是机器可读状态码（成功时为空）。
	ErrorCode string `json:"error_code,omitempty"`
}

// EngineUpgradeResult 是 dns.engine.upgrade 的结果：只给计划，不代执行。
type EngineUpgradeResult struct {
	Engine string `json:"engine"`
	// Manager / Package 是包管理器与包名。
	Manager string `json:"manager"`
	Package string `json:"package"`
	// Installed / Candidate 是包管理器报告的本机/候选版本。
	Installed string `json:"installed"`
	Candidate string `json:"candidate"`
	// Upgradable 表示存在候选升级。
	Upgradable bool `json:"upgradable"`
	// Commands 是可直接复制的升级命令。
	Commands []string `json:"commands"`
	// Executed 恒为 false：插件不代执行包管理器（形状表无该命令）。
	Executed bool `json:"executed"`
	// Hint 是执行方式与风险说明。
	Hint string `json:"hint"`
}

// resolveStatus 返回指定引擎的状态；未检测到时给出 E_NO_ENGINE（附可操作 hint）。
func (d Detector) resolveStatus(ctx context.Context, engine string) (StatusResult, EngineStatus, *pluginapi.Error) {
	status := d.Status(ctx, d.engineOrDefault(engine))
	if !status.Available {
		return status, EngineStatus{}, &pluginapi.Error{
			Code:    CodeNoEngine,
			Message: "E_NO_ENGINE: 未检测到可操作的 DNS 引擎",
			Detail: encodeDetail(map[string]string{
				"hint":   status.Hint,
				"engine": status.Engine,
			}),
		}
	}
	target, _ := findEngine(status.Engines, status.Engine)
	return status, target, nil
}

// engineUnit 返回引擎的 systemd 单元：优先探测结果，其次默认映射。
func engineUnit(engine string, probe EngineStatus) string {
	if probe.Unit != "" {
		return probe.Unit
	}
	if units := engineUnits[engine]; len(units) > 0 {
		return units[0]
	}
	return ""
}

// ControlEngine 经内核提权通道启停 DNS 引擎单元（D5）。
func (d Detector) ControlEngine(ctx context.Context, action, engine string) (EngineControlResult, *pluginapi.Error) {
	status, probe, perr := d.resolveStatus(ctx, engine)
	if perr != nil {
		return EngineControlResult{}, perr
	}
	unit := engineUnit(status.Engine, probe)
	if unit == "" {
		return EngineControlResult{}, &pluginapi.Error{
			Code:    CodeUnsupported,
			Message: "E_UNSUPPORTED: 引擎 " + status.Engine + " 没有可用的 systemd 单元，无法启停",
			Detail: encodeDetail(map[string]string{
				"hint": "该引擎可能由容器/自定义进程托管；请用其自身的编排方式启停。",
			}),
		}
	}
	actionID := ""
	switch action {
	case "start":
		actionID = RootActionSystemctlStart
	case "stop":
		actionID = RootActionSystemctlStop
	case "restart":
		actionID = RootActionSystemctlRestart
	default:
		return EngineControlResult{}, invalidParam("未知引擎动作 " + action + "：只允许 start / stop / restart")
	}
	command := "systemctl " + action + " " + unit
	if d.Root == nil {
		return EngineControlResult{}, rootChannelUnavailableFor(actionID, command)
	}
	out, err := d.Root.RunRootAction(ctx, actionID, []string{unit})
	if err != nil {
		return EngineControlResult{}, rootActionFailedFor(out, err, actionID, command)
	}
	if out.ExitCode != 0 {
		return EngineControlResult{}, rootActionExitFailed(out, command)
	}
	after := d.Status(ctx, status.Engine)
	afterEngine, _ := findEngine(after.Engines, status.Engine)
	return EngineControlResult{
		Engine:  status.Engine,
		Unit:    unit,
		Action:  action,
		OK:      true,
		Running: afterEngine.Running,
		Enabled: afterEngine.Enabled,
		Version: afterEngine.Version,
		Hint:    "动作已提交；回读状态以这里为准。" + unitHint(unit),
	}, nil
}

// unitHint 给单元动作补一句定位说明（不夸大插件能力）。
func unitHint(unit string) string {
	switch unit {
	case "systemd-resolved":
		return "systemd-resolved 由 systemd 托管，restart 会短暂中断本机解析。"
	case "dnsmasq":
		return "若 dnsmasq 由 libvirt 等外部程序直起（无 unit），systemctl 会失败，请改用其上级管理方式。"
	default:
		return ""
	}
}

// Logs 读取引擎的 journald 日志（D9）。
func (d Detector) Logs(ctx context.Context, engine string, lines int) (EngineLogsResult, *pluginapi.Error) {
	status, probe, perr := d.resolveStatus(ctx, engine)
	if perr != nil {
		return EngineLogsResult{}, perr
	}
	unit := engineUnit(status.Engine, probe)
	if unit == "" {
		return EngineLogsResult{}, &pluginapi.Error{
			Code:    CodeUnsupported,
			Message: "E_UNSUPPORTED: 引擎 " + status.Engine + " 没有可用的 systemd 单元，无法读取 journald 日志",
			Detail:  encodeDetail(map[string]string{"hint": "该引擎可能由容器托管；请查看其容器日志。"}),
		}
	}
	out, err := d.Host.Run(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines),
		"--no-pager", "-o", "short-iso")
	if err != nil {
		if errorsIsPermission(err) {
			return EngineLogsResult{}, &pluginapi.Error{
				Code:    CodeNeedRoot,
				Message: "E_NEED_ROOT: 读取 " + unit + " 的 journald 日志被拒绝",
				Detail: encodeDetail(map[string]string{
					"hint": "journald 日志通常只对 root / adm / systemd-journal 组可读；" +
						"请用 sudo 启动 kored，或把插件运行用户加入可读组后重试。",
					"error": truncate(err.Error(), 500),
				}),
			}
		}
		return EngineLogsResult{}, &pluginapi.Error{
			Code:    pluginapi.E_UPSTREAM,
			Message: "读取引擎日志失败",
			Detail:  encodeDetail(map[string]string{"error": truncate(err.Error(), 500)}),
		}
	}
	collected := make([]string, 0, lines)
	truncated := false
	for _, raw := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if raw == "" {
			continue
		}
		if len(raw) > 8192 {
			raw = truncate(raw, 8192)
			truncated = true
		}
		collected = append(collected, raw)
	}
	result := EngineLogsResult{Engine: status.Engine, Unit: unit, Lines: collected, Count: len(collected), Truncated: truncated}
	if !probe.Running {
		result.Hint = "引擎当前未在运行，日志可能只是历史记录；可先调用 dns.engine.start。"
	}
	return result, nil
}

// UpgradeEngine 给出发动机升级计划（D10）：只读查询，不代执行。
func (d Detector) UpgradeEngine(ctx context.Context, engine string) (EngineUpgradeResult, *pluginapi.Error) {
	status, probe, perr := d.resolveStatus(ctx, engine)
	if perr != nil {
		return EngineUpgradeResult{}, perr
	}
	result := EngineUpgradeResult{Engine: status.Engine, Installed: probe.Version, Executed: false}
	unit := engineUnit(status.Engine, probe)
	restart := "sudo systemctl restart " + unit

	if status.Engine == EngineCoreDNS {
		result.Manager = "unknown"
		result.Hint = "CoreDNS 通常以独立二进制或容器分发，不由发行版包管理器管理；" +
			"请按上游 release 替换二进制或更新镜像后重启进程。"
		result.Commands = []string{"# 按 CoreDNS 上游 release 升级", "sudo systemctl restart coredns"}
		return result, nil
	}

	switch {
	case d.hostHas("apt-cache") && d.hostHas("apt-get"):
		result.Manager = "apt"
		result.Package = enginePackage(status.Engine, "apt")
		if result.Package != "" {
			if policy, ok := d.aptPolicy(ctx, result.Package); ok {
				if policy.Installed != "" {
					result.Installed = policy.Installed
				}
				result.Candidate = policy.Candidate
				result.Upgradable = policy.Candidate != "" && policy.Installed != "" &&
					policy.Installed != "(none)" && policy.Candidate != policy.Installed
			}
			result.Commands = []string{
				"sudo apt-get update",
				"sudo apt-get install -y --only-upgrade " + result.Package,
				restart,
			}
		}
	case d.hostHas("dnf"):
		result.Manager = "dnf"
		result.Package = enginePackage(status.Engine, "dnf")
		if result.Package != "" {
			if candidate := d.dnfCandidate(ctx, result.Package); candidate != "" {
				result.Candidate = candidate
				result.Upgradable = result.Installed != "" && candidate != result.Installed
			}
			result.Commands = []string{"sudo dnf upgrade -y " + result.Package, restart}
		}
	default:
		result.Manager = "unknown"
		result.Hint = "未发现 apt / dnf：请用发行版自带的包管理器升级 " + status.Engine + "，再重启其 systemd 单元。"
		result.Commands = []string{restart}
	}
	if result.Hint == "" {
		result.Hint = "升级只给计划与可复制命令，插件不代执行：ADR-0022 形状表没有包管理器。" +
			"升级会重启 DNS 引擎，本机解析会短暂中断；生产环境请先确认上游与配置已备份。"
	}
	return result, nil
}

// hostHas 判断宿主是否有某个命令（LookPath）。
func (d Detector) hostHas(name string) bool {
	_, err := d.Host.LookPath(name)
	return err == nil
}

// enginePackage 返回引擎在指定包管理器下的包名。
func enginePackage(engine, manager string) string {
	switch engine {
	case EngineSystemdResolved:
		return "systemd"
	case EngineDnsmasq:
		return "dnsmasq"
	case EngineBind9:
		if manager == "dnf" {
			return "bind"
		}
		return "bind9"
	default:
		return ""
	}
}

// aptPolicyEntry 是 `apt-cache policy <pkg>` 的一条结果。
type aptPolicyEntry struct {
	Package   string
	Installed string
	Candidate string
}

// aptPolicy 读取单个包的本机/候选版本（只读）。
func (d Detector) aptPolicy(ctx context.Context, pkg string) (aptPolicyEntry, bool) {
	out, err := d.Host.Run(ctx, "apt-cache", "policy", pkg)
	if err != nil {
		return aptPolicyEntry{}, false
	}
	entry := aptPolicyEntry{Package: pkg}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Installed:"):
			entry.Installed = strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
		case strings.HasPrefix(trimmed, "Candidate:"):
			entry.Candidate = strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
		}
	}
	return entry, true
}

// dnfCandidate 读取 dnf 的可升级版本（只读，失败返回空串）。
func (d Detector) dnfCandidate(ctx context.Context, pkg string) string {
	out, err := d.Host.Run(ctx, "dnf", "-q", "list", "--available", pkg)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == pkg {
			return fields[1]
		}
	}
	return ""
}
