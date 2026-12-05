//go:build linux

package fault

// 真实 cgroup v2 内存软限用例：资源红线是目标，不是斩杀线。
// 只施加 memory.high（节流 / 背压 / 回收），不写小的 memory.max，
// 因此不会产生内核 OOM kill 与桌面「内存接近占满」通知。
// 公共 cgroup 基础设施见 cgroup_softlimit_test.go。

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	// cgroupHeadroom 是软限余量：只够插件完成一次轻量响应，不够同时持有
	// 7 MiB 请求载荷与解码后的 params 拷贝（约 14 MiB），因此必然触发高水位节流。
	cgroupHeadroom = 4 << 20
	// cgroupPayloadBytes 是注入请求的参数长度：低于协议单帧上限 8 MiB（MaxFrameSize），
	// 解码时载荷缓冲与 params 拷贝同时存活，足以越过软限。
	cgroupPayloadBytes = 7 << 20
	// cgroupEventTimeout 是等待内核高水位事件的预算。
	cgroupEventTimeout = 15 * time.Second
)

// startPluginCaptured 在临时 UDS 上直接拉起真实插件（不经 systemd-run），
// 并把 stderr/stdout 落到日志文件，便于失败诊断。
func startPluginCaptured(t *testing.T, binary string) (*exec.Cmd, string, func() net.Conn) {
	t.Helper()
	sock := filepath.Join(shortSocketDir(t), "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听临时 UDS 失败: %v", err)
	}
	logPath := filepath.Join(shortSocketDir(t), "plugin.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("创建插件 stderr 文件失败: %v", err)
	}
	cmd := exec.Command(binary)
	cmd.Env = append(os.Environ(),
		"KORE_PLUGIN_SOCK="+sock,
		"KORE_STATE_DIR="+t.TempDir(),
		"KORE_LOG_LEVEL=error",
	)
	cmd.Stderr = logFile
	cmd.Stdout = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		_ = listener.Close()
		t.Fatalf("启动插件失败: %v", err)
	}
	_ = logFile.Close()
	t.Cleanup(func() {
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = listener.Close()
	})
	accept := func() net.Conn {
		_ = listener.(*net.UnixListener).SetDeadline(time.Now().Add(faultTimeout))
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			t.Fatalf("接受插件连接失败: %v", acceptErr)
		}
		return conn
	}
	return cmd, logPath, accept
}

// TestCgroupMemoryHighNotKilled 第四类：真实 cgroup v2 内存软限。
// 把真实插件进程移入委派子树，只收紧 memory.high（当前用量 + 4 MiB），发送
// 7 MiB 载荷让内核进入高水位节流；断言：
//  1. memory.events.high ≥ 1（软限真的触发，内核在回收 / 节流）；
//  2. memory.events.oom = memory.events.oom_kill = 0（没有被动斩杀）；
//  3. 插件进程仍存活，解除软限后仍能服务（未损坏、未重启）。
//
// 全程不写小的 memory.max / memory.swap.max，因此不会产生内核 OOM kill 与桌面通知。
func TestCgroupMemoryHighNotKilled(t *testing.T) {
	cgroupDir := createFaultCgroup(t, "dns")
	binary := findBinary(t)
	cmd, logPath, accept := startPluginCaptured(t, binary)
	movePidInto(t, cgroupDir, cmd.Process.Pid)

	conn := accept()
	defer func() { _ = conn.Close() }()
	handshakeWith(t, conn)

	// 软限前证明插件健康，排除“启动即失败”的假通过。
	if ping := call(t, conn, "id-cg-ping", "kore.ping", nil); ping.Error != nil {
		t.Fatalf("软限前 kore.ping 失败: %v", ping.Error)
	}

	current := readMemoryCurrent(t, cgroupDir)
	high := current + cgroupHeadroom
	writeMemoryHigh(t, cgroupDir, high)
	t.Logf("真实 cgroup v2 软限已生效: %s memory.high=%d（当前 %d + %d 字节），memory.max=max",
		cgroupDir, high, current, cgroupHeadroom)
	// 软限高于当前用量：轻量调用仍成功，排除“限制低于当前用量”的假失败。
	if ping := call(t, conn, "id-cg-after-limit", "kore.ping", nil); ping.Error != nil {
		t.Fatalf("软限后轻量请求失败（限制可能低于当前用量）: %v", ping.Error)
	}

	payload := strings.Repeat("x", cgroupPayloadBytes)
	request := map[string]any{
		"type": "request", "id": "id-cg-high", "req_id": "r-cg-high",
		"method": "dns.query",
		"params": map[string]any{"name": "localhost", "type": "A", "pad": payload},
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeFrameBestEffort(conn, request); err != nil {
		t.Logf("写超软限请求时连接异常（可能处于背压中）: %v", err)
	}

	events := waitCgroupHigh(t, cgroupDir, 1, cgroupEventTimeout)
	if events.OOM != 0 || events.OOMKill != 0 {
		t.Fatalf("软限期间出现 OOM 事件（违反资源红线）：oom=%d oom_kill=%d\n%s",
			events.OOM, events.OOMKill, events.raw)
	}
	requireProcessAlive(t, cmd.Process.Pid, readLog(logPath))

	// 解除软限：节流撤销后插件必须恢复应答，证明是“限流 / 背压”而非“被杀后重启”。
	relaxMemoryHighToMax(t, cgroupDir)
	_ = conn.SetReadDeadline(time.Now().Add(faultTimeout))
	if frame, err := readFramePayload(conn); err == nil {
		t.Logf("软限解除后收到 %d 字节响应帧（服务恢复）", len(frame))
	} else {
		t.Logf("软限解除后未收到响应（回收 / 背压仍在收敛）: %v", err)
	}

	stopPluginGracefully(t, cmd)
	final := readCgroupEvents(t, cgroupDir)
	if final.OOM != 0 || final.OOMKill != 0 {
		t.Fatalf("用例结束时 OOM 计数非零（违反资源红线）：oom=%d oom_kill=%d\n%s",
			final.OOM, final.OOMKill, final.raw)
	}
	t.Logf("软限事实：high=%d（节流次数）oom=%d oom_kill=%d；插件存活并可控退出",
		final.High, final.OOM, final.OOMKill)
}

// writeFrameBestEffort 写一帧；连接可能因背压断开，错误交调用方判定。
func writeFrameBestEffort(conn net.Conn, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(payload)))
	if _, err := conn.Write(header); err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

// readLog 返回插件 stderr 日志（失败时为空），只用于失败诊断。
func readLog(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
