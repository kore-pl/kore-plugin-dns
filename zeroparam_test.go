package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// zeroParamFakeHost 是 dnsop.Host 的进程内替身，与本仓 internal/dnsop/fakehost_test.go、
// tests/boundary/helper_test.go 同款：命令输出、文件与套接字全部由用例注入。
// 本用例只走内存应答：不执行命令、不读宿主文件、不联网、不调用提权通道、不需要 root（G-29）。
type zeroParamFakeHost struct {
	cmds  map[string]string
	calls []string
}

var _ dnsop.Host = (*zeroParamFakeHost)(nil)

func (h *zeroParamFakeHost) Run(_ context.Context, name string, args ...string) (string, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	h.calls = append(h.calls, key)
	if out, ok := h.cmds[key]; ok {
		return out, nil
	}
	return "", errors.New("fake host: 命令不可用: " + key)
}

func (h *zeroParamFakeHost) RunInput(_ context.Context, _ string, _ []string, _ string) (string, error) {
	return "", errors.New("fake host: 零参数 reload 不应写 stdin")
}

func (h *zeroParamFakeHost) ReadFile(string) ([]byte, error) { return nil, dnsop.ErrNotExist }

func (h *zeroParamFakeHost) ListDir(string) ([]string, error) { return nil, dnsop.ErrNotExist }

func (h *zeroParamFakeHost) LookPath(string) (string, error) {
	return "", errors.New("fake host: 不在 PATH")
}

func (h *zeroParamFakeHost) Sockets(context.Context, int) ([]dnsop.Listening, error) {
	return nil, nil
}

func (h *zeroParamFakeHost) count(key string) int {
	total := 0
	for _, call := range h.calls {
		if call == key {
			total++
		}
	}
	return total
}

// TestReloadZeroParamWriteIsNotInvalid 是 G-33 判据 A1（写操作零参数不得返回 E_INVALID）
// 的 in-process 回归证明。
//
// 为什么选 dns.reload：
//   - info.json.method_capabilities 把它声明为 system:admin（info_caps_test.go 也把它列在
//     写方法集合里），它是真的会改变服务状态的操作，不是 ping / list 之类读路径；
//   - reloadParams 只有 zone 一个可选字段（call.go 的 decodeReloadParams 明确「未声明字段
//     fail-closed」），没有任何必填目标：省略 zone 表示重载整个引擎，是契约上最诚实的
//     最小输入，不需要替用户猜一个区域；
//   - 本仓其它 system:admin 方法（record.* / upstream.set / engine.*）都要不可约的目标或
//     二次确认，空对象本该 E_INVALID，不能拿来证明 A1。
//
// 为什么走 dnsop.Detector.Call：它是 methods.go 的 dispatch() 对业务方法的同一入口
// （dispatch 调 cfg.detector().Call）；但 dispatch() 固定装配 OSHost，会真的执行命令并读
// /etc 下的宿主文件。为守住「不读宿主文件 / 不联网 / 不提权 / 不需要 root」，本用例在
// in-process 用 dnsop.Host 内存替身装配 Detector，直接进入同一个方法分派 switch。
//
// 断言三层：①执行面真的调用了 rndc reload（若被参数校验挡回，计数为 0，防止假成功）；
// ②明确排除 E_INVALID（A1 本体，允许的环境性结局只记原文不掩盖）；③结果如实反映
// 成功态（engine=bind9 / command=rndc reload / reloaded=true）。
func TestReloadZeroParamWriteIsNotInvalid(t *testing.T) {
	// 方法确实是 info.json 声明的 system:admin 写方法（与内核安装期同一份清单）。
	var declared struct {
		MethodCapabilities map[string]string `json:"method_capabilities"`
	}
	rawInfo, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读 info.json: %v", err)
	}
	if err := json.Unmarshal(rawInfo, &declared); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	if capability := declared.MethodCapabilities["dns.reload"]; capability != "system:admin" {
		t.Fatalf("dns.reload 的 capability=%q，期望 system:admin", capability)
	}

	// 两种「零可选参数」形态：空对象与完全缺省；都不带 zone，也不猜引擎。
	forms := []struct {
		name   string
		params json.RawMessage
	}{
		{"empty-object", json.RawMessage(`{}`)},
		{"absent-params", nil},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			// 只有 bind9 被探测到：rndc reload 是本次写入的执行面。
			host := &zeroParamFakeHost{cmds: map[string]string{
				"systemctl is-active bind9": "active\n",
				"named -v":                  "BIND 9.20.0 (Extended Support Version)\n",
				"rndc reload":               "",
			}}
			detector := dnsop.Detector{Host: host}

			// 与 serve → dispatch → cfg.detector().Call 同一个业务方法分派入口。
			result, perr := detector.Call(context.Background(), "reload", form.params, time.Second)

			// A1 本体：明确排除 E_INVALID。
			if perr != nil && perr.Code == pluginapi.E_INVALID {
				t.Fatalf("零可选参数写操作返回 E_INVALID（违反 G-33 A1）: %s", perr.Message)
			}

			// ① 执行面命中：只有真正走到 reload 分派才会下发 rndc reload。
			if got := host.count("rndc reload"); got != 1 {
				t.Fatalf("执行面收到 rndc reload %d 次，期望 1 次；调用序列=%v，perr=%v", got, host.calls, perr)
			}

			// ② 允许的环境性结局如实记录原文，不掩盖成成功；其余错误一律失败。
			if perr != nil {
				switch perr.Code {
				case pluginapi.E_NEED_ROOT, "E_UNAVAILABLE", "E_CONFIRM_REQUIRED":
					t.Logf("零参数写返回允许的环境性结局: code=%s message=%s original=%s", perr.Code, perr.Message, perr.Error())
					return
				default:
					t.Fatalf("零参数写返回不允许的错误: code=%s message=%s", perr.Code, perr.Message)
				}
			}

			// ③ 成功态如实结构化，不是参数校验挡回后的假成功。
			var reloaded struct {
				Engine   string `json:"engine"`
				Reloaded bool   `json:"reloaded"`
				Command  string `json:"command"`
			}
			if err := json.Unmarshal(result, &reloaded); err != nil {
				t.Fatalf("解析零参数 reload 结果失败: %v (%s)", err, result)
			}
			if reloaded.Engine != dnsop.EngineBind9 || !reloaded.Reloaded || reloaded.Command != "rndc reload" {
				t.Fatalf("零参数 reload 结果异常: %+v", reloaded)
			}
		})
	}
}
