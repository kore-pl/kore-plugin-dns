package boundary

// 异常输入边界（非法参数 / malformed input）——本文件覆盖 dns 插件的输入面：
// 方法名域、params 形状、查询名/记录类型的 RFC 长度与字符集、区域名、写入参数
// 的类型/TTL/值格式，以及 reload 的未知字段 fail-closed。
//
// 所有拒绝断言都要求精确错误码，并且「参数校验先于宿主访问」——
// 非法输入不得触达任何命令或文件读取。

import (
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestInvalidInputMethodDomain 覆盖方法名域：只接受无前缀的精确方法名。
func TestInvalidInputMethodDomain(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	det := newDetector(host)

	for _, method := range []string{"", "DNS.QUERY", "dns.query", "query ", "record.Add", "unknown"} {
		callDNSErr(t, det, method, `{}`, pluginapi.E_NOTFOUND)
	}
	if runs, inputs, lookups := host.snapshot(); runs != 0 || inputs != 0 || lookups != 0 {
		t.Fatalf("未知方法不应触达宿主：runs=%d inputs=%d lookups=%d", runs, inputs, lookups)
	}
}

// TestInvalidInputParamsShape 覆盖 params 非对象与字段类型不符。
func TestInvalidInputParamsShape(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	det := newDetector(host)

	cases := []struct{ method, params, code string }{
		{"query", `[]`, pluginapi.E_INVALID},
		{"query", `"dns"`, pluginapi.E_INVALID},
		{"query", `{"name":123}`, pluginapi.E_INVALID},
		{"query", `null`, pluginapi.E_INVALID}, // name 必填：null 视为空对象 → 缺 name
		{"records", `{"zone":7}`, pluginapi.E_INVALID},
		{"status", `{"engine":"bind9x"}`, pluginapi.E_INVALID},
	}
	for _, c := range cases {
		callDNSErr(t, det, c.method, c.params, c.code)
	}
	if runs, _, _ := host.snapshot(); runs != 0 {
		t.Fatalf("非法 params 不应触达宿主命令，实际 runs=%d", runs)
	}
}

// TestInvalidInputQueryName 覆盖查询名 253 长度、63 标签上限与字符集（异常输入）。
func TestInvalidInputQueryName(t *testing.T) {
	t.Parallel()

	// 内侧：253 字节与 63 字节标签都必须接受，并归一为小写、去尾点。
	valid := []string{
		labelChain(253),
		strings.Repeat("a", 63) + ".com",
		"Example.COM.",
		"a_b.example.com",
		"xn--fiqs8s.example",
	}
	for _, name := range valid {
		normalized, perr := dnsop.ValidateQueryName(name)
		if perr != nil {
			t.Fatalf("%q 应接受，实际 %s：%s", name, perr.Code, perr.Message)
		}
		if normalized != strings.ToLower(strings.TrimSuffix(name, ".")) {
			t.Fatalf("%q 归一结果异常：%q", name, normalized)
		}
	}

	// 外侧：255 字节、64 字节标签、空标签、非法字符与控制字符全部拒绝。
	invalid := []string{
		labelChain(255),
		strings.Repeat("a", 64) + ".com",
		"a..b",
		".example.com",
		"-bad.example",
		"bad-.example",
		"exa mple.com",
		"example.com/../etc/passwd",
		"example.com\x00",
		".",
		"  ",
	}
	for _, name := range invalid {
		if _, perr := dnsop.ValidateQueryName(name); perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("%q 应被 E_INVALID 拒绝，实际 %v", name, perr)
		}
	}
}

// TestInvalidInputQueryType 覆盖记录类型白名单与大小写归一。
func TestInvalidInputQueryType(t *testing.T) {
	t.Parallel()

	for input, want := range map[string]string{
		"":      "A",
		"  ":    "A",
		"a":     "A",
		" mx ":  "MX",
		"AAAA":  "AAAA",
		"TXT":   "TXT",
		"CAA":   "CAA",
		"ptr":   "PTR",
		"SRV":   "SRV",
		"cname": "CNAME",
		"NS":    "NS",
		"SOA":   "SOA",
	} {
		got, perr := dnsop.ValidateQueryType(input)
		if perr != nil {
			t.Fatalf("%q 应接受，实际 %s：%s", input, perr.Code, perr.Message)
		}
		if got != want {
			t.Fatalf("%q 归一为 %q，期望 %q", input, got, want)
		}
	}
	for _, input := range []string{"HTTPS", "AXFR", "ANY", "A1", "A B", "MX\x00"} {
		if _, perr := dnsop.ValidateQueryType(input); perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("%q 应被 E_INVALID 拒绝，实际 %v", input, perr)
		}
	}
}

// TestInvalidInputRecordsZone 覆盖 dns.records 的区域名边界（与查询名同源校验）。
func TestInvalidInputRecordsZone(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	det := newDetector(host)

	for _, zone := range []string{"", "exa mple.com", "-bad.example", "a..b", "example.com/x"} {
		callDNSErr(t, det, "records", `{"zone":`+mustJSONString(t, zone)+`}`, pluginapi.E_INVALID)
	}
	// 空白名字段在归一后为空 → 缺少必填字段。
	callDNSErr(t, det, "records", `{"zone":"   "}`, pluginapi.E_INVALID)
}

// TestInvalidInputRecordWriteParams 覆盖记录写入的参数校验（异常输入）。
func TestInvalidInputRecordWriteParams(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	det := newDetector(host)

	cases := []struct{ name, params string }{
		{"缺 zone", `{"name":"www.example.com","type":"A","value":"192.0.2.1"}`},
		{"name 不在 zone 内", `{"zone":"example.com","name":"www.other.test","type":"A","value":"192.0.2.1"}`},
		{"缺 type", `{"zone":"example.com","name":"www.example.com","value":"192.0.2.1"}`},
		{"type 不可写 NS", `{"zone":"example.com","name":"example.com","type":"NS","value":"ns1.example.com"}`},
		{"ttl 负数", `{"zone":"example.com","name":"www.example.com","type":"A","value":"192.0.2.1","ttl":-1}`},
		{"ttl 超上限", `{"zone":"example.com","name":"www.example.com","type":"A","value":"192.0.2.1","ttl":86401}`},
		{"A 值非法", `{"zone":"example.com","name":"www.example.com","type":"A","value":"192.0.2.999"}`},
		{"AAAA 值非法", `{"zone":"example.com","name":"www.example.com","type":"AAAA","value":"192.0.2.1"}`},
		{"CNAME 值非法", `{"zone":"example.com","name":"alias.example.com","type":"CNAME","value":"bad value"}`},
		{"MX 缺优先级", `{"zone":"example.com","name":"example.com","type":"MX","value":"mail.example.com"}`},
		{"TXT 超 255 字节", `{"zone":"example.com","name":"txt.example.com","type":"TXT","value":"` + strings.Repeat("x", 256) + `"}`},
		{"值含换行", `{"zone":"example.com","name":"www.example.com","type":"TXT","value":"a\nb"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			callDNSErr(t, det, "record.add", c.params, pluginapi.E_INVALID)
		})
	}
	if inputs, _, _ := host.snapshot(); inputs != 0 {
		t.Fatalf("非法写入参数不应触达 nsupdate，实际 %d 次", inputs)
	}
}

// TestInvalidInputReloadFailClosed 覆盖 dns.reload 的未声明字段 fail-closed。
//
// 历史缺陷：reload 曾复用 statusParams，把 {"engine":"bind9"} 当 zone 传给 rndc。
func TestInvalidInputReloadFailClosed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	det := newDetector(host)

	// 未声明字段必须精确拒绝，并给出 field 明细。
	perr := callDNSErr(t, det, "reload", `{"engine":"bind9"}`, pluginapi.E_INVALID)
	if !strings.Contains(perr.Message, "engine") {
		t.Fatalf("拒绝消息应点名未声明字段 engine，实际：%s", perr.Message)
	}
	callDNSErr(t, det, "reload", `{"zone":1}`, pluginapi.E_INVALID)
	callDNSErr(t, det, "reload", `{"zones":"example.com"}`, pluginapi.E_INVALID)
	if runs, _, _ := host.snapshot(); runs != 0 {
		t.Fatalf("reload 参数非法时不应执行 rndc，实际 %d 次", runs)
	}
}
