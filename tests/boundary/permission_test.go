package boundary

// 权限边界（permission / unauthorized / 只读）——本文件覆盖 dns 的两道权限闸门：
// 1) 只读路径白名单：插件只能读 /etc/bind、/etc/dnsmasq.d、/var/lib/bind、
//    /etc/dnsmasq.conf、/var/lib/kore 这五个位置，逃逸与上级跳转一律拒绝；
// 2) 读取被宿主拒绝时穿 E_NEED_ROOT（带可操作 hint），而不是伪装成「没有区域」。

import (
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestPermissionReadPathWhitelist 覆盖只读路径白名单的内外侧与逃逸。
func TestPermissionReadPathWhitelist(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"/etc/bind",
		"/etc/bind/named.conf.local",
		"/etc/dnsmasq.conf",
		"/etc/dnsmasq.d/10-upstream.conf",
		"/var/lib/bind/db.example.com",
		"/var/lib/kore/dns/zone.db",
		"/etc/bind/", // 尾斜杠归一后仍在白名单内
	}
	for _, path := range allowed {
		cleaned, perr := dnsop.ValidateReadPath("path", path)
		if perr != nil {
			t.Fatalf("%q 应放行，实际 %s：%s", path, perr.Code, perr.Message)
		}
		if !strings.HasPrefix(cleaned, "/") {
			t.Fatalf("%q 归一后不是绝对路径：%q", path, cleaned)
		}
		if !dnsop.WithinReadRoots(cleaned) {
			t.Fatalf("%q 归一后 %q 不在白名单内", path, cleaned)
		}
	}

	denied := []string{
		"",                       // 必填
		"relative/path.conf",     // 非绝对路径
		"/etc/shadow",            // 白名单外
		"/root/.ssh/id_ed25519",  // 白名单外
		"/etc/bind/../shadow",    // 上级跳转逃逸
		"/etc/bindx/named.conf",  // 前缀伪装
		"/var/lib/kore/../bind",  // 白名单内互相跳转
		"/var/lib/bindx/db.test", // 前缀伪装
	}
	for _, path := range denied {
		if _, perr := dnsop.ValidateReadPath("path", path); perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("%q 应被 E_INVALID 拒绝，实际 %v", path, perr)
		}
	}
}

// TestPermissionWriteKeyPathWhitelist 覆盖 TSIG 密钥路径白名单。
func TestPermissionWriteKeyPathWhitelist(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"/etc/bind/kore-update.key",
		"/var/lib/kore/dns/kore-update.key",
		"/etc/bind",
	} {
		if _, perr := dnsop.ValidateWriteKeyPath(path); perr != nil {
			t.Fatalf("%q 应放行，实际 %s：%s", path, perr.Code, perr.Message)
		}
	}
	for _, path := range []string{
		"",
		"kore-update.key",
		"/root/kore-update.key",
		"/etc/shadow",
		"/etc/bind/../shadow",
		"/tmp/kore-update.key",
	} {
		if _, perr := dnsop.ValidateWriteKeyPath(path); perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("%q 应被 E_INVALID 拒绝，实际 %v", path, perr)
		}
	}
}

// TestPermissionDeniedZoneScanNeedsRoot 覆盖「配置存在但读不到」：
// Zones 不返回空列表冒充没区域，而是带 E_NEED_ROOT 码与自助 hint。
func TestPermissionDeniedZoneScanNeedsRoot(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.perm[fixtureBindConf] = true
	det := newDetector(host)

	result := decodeInto[dnsop.ZonesResult](t, "zones", `{}`, det)
	if result.ErrorCode != dnsop.CodeNeedRoot {
		t.Fatalf("读不到配置应返回 %s，实际 %q（hint=%s）", dnsop.CodeNeedRoot, result.ErrorCode, result.Hint)
	}
	if result.Count != 0 {
		t.Fatalf("被权限拦截时不应返回区域，实际 %d 个", result.Count)
	}
	if !strings.Contains(result.Hint, "区域文件存在但当前用户读不到") {
		t.Fatalf("hint 应说明权限问题，实际：%s", result.Hint)
	}
}

// TestPermissionDeniedZoneFileNeedsRoot 覆盖区域声明可读、区域数据文件被拒：
// dns.records 必须穿 E_NEED_ROOT 并带上文件路径，而不是 E_NOTFOUND。
func TestPermissionDeniedZoneFileNeedsRoot(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	host.perm[fixtureZoneFile] = true
	det := newDetector(host)

	perr := callDNSErr(t, det, "records", `{"zone":"`+fixtureZoneName+`"}`, dnsop.CodeNeedRoot)
	if !strings.Contains(perr.Message, fixtureZoneFile) {
		t.Fatalf("E_NEED_ROOT 消息应包含区域文件路径，实际：%s", perr.Message)
	}
	if !strings.Contains(string(perr.Detail), fixtureZoneFile) {
		t.Fatalf("E_NEED_ROOT detail 应包含 path，实际：%s", string(perr.Detail))
	}
}
