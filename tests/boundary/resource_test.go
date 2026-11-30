package boundary

// 资源耗尽边界（上限 / 配额 / 截断）——本文件覆盖 dns 插件的资源上限：
// 单区域记录返回上限 500（超出按截断返回而不是撑爆响应）、扫描路径上限 50、
// 显式 TTL 上限 86400、TXT 单条 255 字节，以及超限输入的精确拒绝。

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
)

// bigZoneBody 生成 records 条 A 记录的合法区域文件。
func bigZoneBody(records int) string {
	var b strings.Builder
	b.WriteString("$TTL 3600\n")
	b.WriteString("@ IN SOA ns1.example.com. hostmaster.example.com. ( 2024010101 7200 3600 1209600 3600 )\n")
	b.WriteString("@ IN NS ns1.example.com.\n")
	for i := 0; i < records; i++ {
		fmt.Fprintf(&b, "r%d IN A 192.0.2.%d\n", i, i%254+1)
	}
	return b.String()
}

// TestResourceRecordCeiling 覆盖单区域记录上限 500：520 条必须截断到 500 并标记 Truncated。
func TestResourceRecordCeiling(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.files[fixtureBindConf] = []byte(fixtureConfBody)
	host.files[fixtureZoneFile] = []byte(bigZoneBody(520))
	det := newDetector(host)

	result := decodeInto[dnsop.RecordsResult](t, "records", `{"zone":"example.com"}`, det)
	if result.Count != dnsop.MaxRecords {
		t.Fatalf("期望截断到 %d 条，实际 %d 条（total=%d）", dnsop.MaxRecords, result.Count, result.Total)
	}
	if !result.Truncated {
		t.Fatalf("超出上限必须标记 Truncated，实际 false（total=%d）", result.Total)
	}
	if result.Total < 520 {
		t.Fatalf("原始记录数统计异常：%d", result.Total)
	}
	if len(result.Records) != dnsop.MaxRecords {
		t.Fatalf("Records 与 Count 不一致：%d vs %d", len(result.Records), result.Count)
	}
}

// TestResourceScannedPathCeiling 覆盖扫描路径上限 50：声明 60 个区域时 Scanned 截断到 50。
func TestResourceScannedPathCeiling(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	names := make([]string, 0, 60)
	for i := 0; i < 60; i++ {
		name := fmt.Sprintf("%02d-fragment.conf", i)
		names = append(names, name)
		host.files["/etc/dnsmasq.d/"+name] = []byte(fmt.Sprintf("address=/z%d.test/192.0.2.1\n", i))
	}
	host.dirs["/etc/dnsmasq.d"] = names
	det := newDetector(host)

	result := decodeInto[dnsop.ZonesResult](t, "zones", `{}`, det)
	if len(result.Scanned) != 50 {
		t.Fatalf("扫描路径应截断到 50，实际 %d", len(result.Scanned))
	}
	if result.Count != 60 {
		t.Fatalf("区域声明数应为 60（路径截断不影响声明统计），实际 %d", result.Count)
	}
}

// TestResourceTTLCeiling 覆盖显式 TTL 上限 86400：上限值放行、上限 +1 拒绝。
func TestResourceTTLCeiling(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	det := newDetector(host)

	// 86400 通过参数校验，随后因「写通道未装配」（无 journal）返回 E_UNSUPPORTED。
	perr := callDNSErr(t, det, "record.add",
		`{"zone":"example.com","name":"www.example.com","type":"A","value":"192.0.2.1","ttl":86400}`,
		"E_UNSUPPORTED")
	if !strings.Contains(perr.Message, "写通道未装配") {
		t.Fatalf("86400 应通过 TTL 校验进入写通道检查，实际：%s", perr.Message)
	}
	// 上限 +1 在参数校验阶段拒绝。
	callDNSErr(t, det, "record.add",
		`{"zone":"example.com","name":"www.example.com","type":"A","value":"192.0.2.1","ttl":86401}`,
		"E_INVALID")
}

// TestResourceTXTByteCeiling 覆盖 TXT 单条 255 字节上限：255 放行、256 拒绝。
func TestResourceTXTByteCeiling(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	det := newDetector(host)

	exact := strings.Repeat("x", 255)
	perr := callDNSErr(t, det, "record.add",
		`{"zone":"example.com","name":"txt.example.com","type":"TXT","value":`+mustJSONString(t, exact)+`}`,
		"E_UNSUPPORTED")
	if !strings.Contains(perr.Message, "写通道未装配") {
		t.Fatalf("255 字节 TXT 应通过值校验，实际：%s", perr.Message)
	}
	callDNSErr(t, det, "record.add",
		`{"zone":"example.com","name":"txt.example.com","type":"TXT","value":`+mustJSONString(t, exact+"x")+`}`,
		"E_INVALID")
}

// TestResourceNameCeiling 覆盖区域名 253 字符上限（超限拒绝、上限内进入扫描）。
func TestResourceNameCeiling(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	det := newDetector(host)

	long := labelChain(253)
	// 上限内：区域不存在 → E_NOTFOUND（说明长度校验过了，进入扫描）。
	callDNSErr(t, det, "records", `{"zone":`+mustJSONString(t, long)+`}`, "E_NOTFOUND")
	// 超限：直接 E_INVALID，不进入扫描。
	callDNSErr(t, det, "records", `{"zone":`+mustJSONString(t, long+"a")+`}`, "E_INVALID")
}
