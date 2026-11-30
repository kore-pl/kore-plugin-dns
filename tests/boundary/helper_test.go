package boundary

// 边界测试公共设施：内存假宿主 + Detector 组装 + 断言助手。
//
// 这里刻意不碰真实文件系统、真实 DNS 服务与真实命令：boundary 测试必须能在
// 任意 CI 容器里稳定复现「通过/拒绝」的精确期望，不能依赖宿主装没装 bind9。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// fakeHost 是 dnsop.Host 的内存实现：文件、目录、命令与监听套接字都由用例注入。
type fakeHost struct {
	mu sync.Mutex

	files  map[string][]byte
	perm   map[string]bool
	dirs   map[string][]string
	cmds   map[string]bool
	socks  []dnsop.Listening
	runOut map[string]string
	runErr map[string]error

	runCalls    int
	runNames    []string
	inputCalls  int
	inputStdin  []string
	lookupCalls int
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		files:  map[string][]byte{},
		perm:   map[string]bool{},
		dirs:   map[string][]string{},
		cmds:   map[string]bool{},
		runOut: map[string]string{},
		runErr: map[string]error{},
	}
}

func (h *fakeHost) Run(_ context.Context, name string, args ...string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.runCalls++
	h.runNames = append(h.runNames, name)
	if err, ok := h.runErr[name]; ok {
		return h.runOut[name], err
	}
	if out, ok := h.runOut[name]; ok {
		return out, nil
	}
	return "", fmt.Errorf("fakeHost: 未注入命令 %s 的输出", name)
}

func (h *fakeHost) RunInput(_ context.Context, name string, _ []string, stdin string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.inputCalls++
	h.inputStdin = append(h.inputStdin, stdin)
	if err, ok := h.runErr[name]; ok {
		return h.runOut[name], err
	}
	return h.runOut[name], nil
}

func (h *fakeHost) ReadFile(path string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perm[path] {
		return nil, fmt.Errorf("fakeHost: 读取 %s: %w", path, dnsop.ErrPermission)
	}
	if body, ok := h.files[path]; ok {
		out := make([]byte, len(body))
		copy(out, body)
		return out, nil
	}
	return nil, fmt.Errorf("fakeHost: 读取 %s: %w", path, dnsop.ErrNotExist)
}

func (h *fakeHost) ListDir(path string) ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if entries, ok := h.dirs[path]; ok {
		return entries, nil
	}
	return nil, fmt.Errorf("fakeHost: 列目录 %s: %w", path, dnsop.ErrNotExist)
}

func (h *fakeHost) LookPath(name string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lookupCalls++
	if h.cmds[name] {
		return "/usr/bin/" + name, nil
	}
	return "", fmt.Errorf("fakeHost: 路径中没有 %s", name)
}

func (h *fakeHost) Sockets(_ context.Context, _ int) ([]dnsop.Listening, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]dnsop.Listening, len(h.socks))
	copy(out, h.socks)
	return out, nil
}

// snapshot 返回命令调用计数，供「未触达宿主」类断言使用。
func (h *fakeHost) snapshot() (runs, inputs, lookups int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.runCalls, h.inputCalls, h.lookupCalls
}

// 固定夹具：一个 bind9 声明 + 对应区域文件（全部落在只读白名单内）。
const (
	fixtureBindConf  = "/etc/bind/named.conf.local"
	fixtureZoneFile  = "/var/lib/bind/db.example.com"
	fixtureZoneName  = "example.com"
	fixtureConfBody  = "zone \"" + fixtureZoneName + "\" {\n  type master;\n  file \"" + fixtureZoneFile + "\";\n};\n"
	fixtureZoneBody  = "$TTL 3600\n@ IN SOA ns1.example.com. hostmaster.example.com. ( 2024010101 7200 3600 1209600 3600 )\n@ IN NS ns1.example.com.\nwww IN A 192.0.2.10\n"
	fixtureNamedConf = fixtureConfBody
)

// newDetector 组装一个只读通道已注入、写通道未装配的 Detector。
func newDetector(host *fakeHost) dnsop.Detector {
	return dnsop.Detector{Host: host, Paths: dnsop.DefaultPaths()}
}

// withZone 注入标准 bind9 区域夹具（named.conf.local + 区域文件）。
func withZone(host *fakeHost) {
	host.files[fixtureBindConf] = []byte(fixtureConfBody)
	host.files[fixtureZoneFile] = []byte(fixtureZoneBody)
}

// callDNS 调用 Detector.Call；返回值与错误都原样交给调用方。
func callDNS(det dnsop.Detector, method string, params string) (json.RawMessage, *pluginapi.Error) {
	var raw json.RawMessage
	if params != "" {
		raw = json.RawMessage(params)
	}
	return det.Call(context.Background(), method, raw, 2*time.Second)
}

// callDNSErr 断言返回精确错误码。
func callDNSErr(t *testing.T, det dnsop.Detector, method, params, code string) *pluginapi.Error {
	t.Helper()
	out, perr := callDNS(det, method, params)
	if perr == nil {
		t.Fatalf("期望 %s 返回 %s，实际成功：%s", method, code, string(out))
	}
	if perr.Code != code {
		t.Fatalf("期望 %s 返回 %s，实际 %s：%s", method, code, perr.Code, perr.Message)
	}
	return perr
}

// decodeInto 把成功结果解到目标结构。
func decodeInto[T any](t *testing.T, method, params string, det dnsop.Detector) T {
	t.Helper()
	out, perr := callDNS(det, method, params)
	if perr != nil {
		t.Fatalf("%s 期望成功，实际 %s：%s", method, perr.Code, perr.Message)
	}
	var value T
	if err := json.Unmarshal(out, &value); err != nil {
		t.Fatalf("%s 结果解析失败：%v（原文 %s）", method, err, string(out))
	}
	return value
}

// mustJSONString 把字符串编码成 JSON 字面量，避免手写转义出错。
func mustJSONString(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("JSON 编码失败：%v", err)
	}
	return string(encoded)
}

// labelChain 构造 total 字节、各标签合法的域名（用于长度边界）。
func labelChain(total int) string {
	labels := make([]string, 0, 4)
	remaining := total
	for remaining > 0 {
		size := 63
		if remaining < size {
			size = remaining
		}
		if size > 1 && remaining-size == 1 {
			// 避免留下 1 字节的尾标签（单字符标签本身合法，但这里保持各段长度明确）。
			size--
		}
		labels = append(labels, strings.Repeat("a", size))
		remaining -= size
		if remaining > 0 {
			remaining-- // 点号占 1 字节
		}
	}
	return strings.Join(labels, ".")
}

// decodeJSON 把成功结果 JSON 解到目标结构（并发用例里不直接 Fatal）。
func decodeJSON(out json.RawMessage, dst any) error {
	return json.Unmarshal(out, dst)
}
