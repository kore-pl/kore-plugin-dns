package boundary

// 并发边界（concurrency）——本文件覆盖 dns 插件在**同一 Detector 与假宿主被多 goroutine
// 并发调用**时的行为：只读扫描结果一致、非法输入恒被拒绝、参数校验无共享状态串号。
//
// 并发证据面：t.Parallel、go func、sync.WaitGroup 同时出现；-race 下必须零报告。

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/pengtang1024/kore-plugin-dns/internal/dnsop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestConcurrencyReadsOnSharedDetector 并发读同一区域，断言每个 goroutine 拿到一致结果。
func TestConcurrencyReadsOnSharedDetector(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	withZone(host)
	det := newDetector(host)

	const workers = 12
	var wg sync.WaitGroup
	mu := sync.Mutex{}
	counts := make([]int, 0, workers)
	errs := make(chan string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			out, perr := callDNS(det, "records", `{"zone":"example.com"}`)
			if perr != nil {
				errs <- fmt.Sprintf("worker %d: %s %s", n, perr.Code, perr.Message)
				return
			}
			var result dnsop.RecordsResult
			if err := decodeJSON(out, &result); err != nil {
				errs <- fmt.Sprintf("worker %d 解析失败：%v", n, err)
				return
			}
			mu.Lock()
			counts = append(counts, result.Count)
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	if len(counts) != workers {
		t.Fatalf("成功的并发读取应 %d 次，实际 %d 次", workers, len(counts))
	}
	for _, count := range counts {
		if count != counts[0] || count == 0 {
			t.Fatalf("并发读取结果不一致：%v", counts)
		}
	}
}

// TestConcurrencyInvalidInputsRejected 并发提交非法查询名，断言全部 E_INVALID 且不触达宿主。
func TestConcurrencyInvalidInputsRejected(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	det := newDetector(host)

	const workers = 24
	bad := []string{
		labelChain(255),
		strings.Repeat("a", 64) + ".com",
		"a..b",
		"-bad.example",
		"exa mple.com",
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	denied := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			name := bad[n%len(bad)]
			_, perr := callDNS(det, "query", `{"name":`+mustJSONString(t, name)+`}`)
			mu.Lock()
			defer mu.Unlock()
			if perr != nil && perr.Code == pluginapi.E_INVALID {
				denied++
			}
		}(i)
	}
	wg.Wait()
	if denied != workers {
		t.Fatalf("并发非法输入应全部被 E_INVALID 拒绝，实际 %d/%d", denied, workers)
	}
	if runs, inputs, lookups := host.snapshot(); runs != 0 || inputs != 0 || lookups != 0 {
		t.Fatalf("非法输入不应触达宿主：runs=%d inputs=%d lookups=%d", runs, inputs, lookups)
	}
}

// TestConcurrencyParallelSubtests 用 t.Parallel 子用例并发压不同边界路径。
func TestConcurrencyParallelSubtests(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		check func() error
	}{
		{"read-path-whitelist", func() error {
			if _, perr := dnsop.ValidateReadPath("path", "/etc/shadow"); perr == nil {
				return fmt.Errorf("/etc/shadow 未被拒绝")
			}
			if _, perr := dnsop.ValidateReadPath("path", "/etc/bind/named.conf.local"); perr != nil {
				return fmt.Errorf("白名单路径被误拒：%s", perr.Message)
			}
			return nil
		}},
		{"type-whitelist", func() error {
			if _, perr := dnsop.ValidateQueryType("HTTPS"); perr == nil {
				return fmt.Errorf("HTTPS 未被拒绝")
			}
			if got, perr := dnsop.ValidateQueryType("mx"); perr != nil || got != "MX" {
				return fmt.Errorf("mx 归一失败：%q %v", got, perr)
			}
			return nil
		}},
		{"name-length", func() error {
			if _, perr := dnsop.ValidateQueryName(labelChain(253)); perr != nil {
				return fmt.Errorf("253 字节被误拒：%s", perr.Message)
			}
			if _, perr := dnsop.ValidateQueryName(labelChain(255)); perr == nil {
				return fmt.Errorf("255 字节未被拒绝")
			}
			return nil
		}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if err := c.check(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
