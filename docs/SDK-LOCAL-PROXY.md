# 本地 SDK 代理（pluginapi v0.6.1）

本仓 `go.mod` 依赖 `github.com/pengtang1024/kore/pkg/pluginapi v0.6.1`。该版本**尚未发布到公开 proxy**
（公开 `go list -m -versions` 只到 `v0.4.0`），因为它需要 kore 侧 commit `5877c2e` 才有的
`resolvectl dns` + `[iface, servers...]` 受控形状。本文记录本地代理的路径、生成方式与消费方式，
保证换机器或干净克隆时能复现，而不是依赖某个人的 `go env`。

> 约束：**禁止**在 `go.mod` 写跨仓 `replace`（G-17）。本地开发只能走模块代理；kore 正式发版后应改回公开版本并删除本文档的临时说明。

## 1. 代理路径与布局

```
/tmp/kore-local-proxy/github.com/pengtang1024/kore/pkg/pluginapi/@v/
├── list
├── v0.5.0.{info,mod,zip}
├── v0.6.0.{info,mod,zip}
└── v0.6.1.{info,mod,zip}
```

`v0.6.1` 由 kore commit `5877c2e`（`pkg/pluginapi` 子树）打包而来；`v0.5.0` / `v0.6.0` 为既有本地版本。

## 2. 从 kore 源码重建 v0.6.1

前提：本机有 kore 仓（`/path/to/kore`）且包含 commit `5877c2e`。以下命令**只读** kore，不改其工作区。

```sh
set -e
SRC=/path/to/kore
PROXY=/tmp/kore-local-proxy/github.com/pengtang1024/kore/pkg/pluginapi/@v
mkdir -p "$PROXY"

STAGE=$(mktemp -d)
git -C "$SRC" archive 5877c2e pkg/pluginapi | tar -x -C "$STAGE"
mkdir -p "$STAGE/github.com/pengtang1024/kore/pkg"
mv "$STAGE/pkg/pluginapi" "$STAGE/github.com/pengtang1024/kore/pkg/pluginapi@v0.6.1"

# 关键：-D 不写目录条目。带目录条目的 zip 会让 go mod verify 报 "dir has been modified"。
(cd "$STAGE" && zip -qrD "$PROXY/v0.6.1.zip" 'github.com/pengtang1024/kore/pkg/pluginapi@v0.6.1')

cp "$STAGE/github.com/pengtang1024/kore/pkg/pluginapi@v0.6.1/go.mod" "$PROXY/v0.6.1.mod"
printf '{"Version":"v0.6.1","Time":"2026-12-04T00:00:00Z"}\n' > "$PROXY/v0.6.1.info"
printf 'v0.6.1\n' >> "$PROXY/list" && sort -Vu -o "$PROXY/list" "$PROXY/list"
rm -rf "$STAGE"
```

## 3. 在本仓消费

```sh
GOPROXY=file:///tmp/kore-local-proxy,https://goproxy.cn,direct \
GOSUMDB=off GOFLAGS=-mod=mod \
  go get github.com/pengtang1024/kore/pkg/pluginapi@v0.6.1

GOPROXY=file:///tmp/kore-local-proxy,https://goproxy.cn,direct GOSUMDB=off \
  go mod tidy

go mod verify
```

验收：

- `grep pluginapi go.mod` 为 `v0.6.1`；
- `go mod verify` 输出 `all modules verified`；
- `go test ./... -run TestRootActionsMatchCode -v` 通过（`resolvectl-dns` 声明被 v0.6.1 形状表接受）。

如果 `go.sum` 里已有旧的 `v0.6.1` 校验和而 zip 被重建过，会报 `checksum mismatch`。此时删除 `go.sum` 中
`pluginapi v0.6.1` 两行、清掉模块缓存中的该版本，再重跑第 3 节即可；不要保留两套哈希。

## 4. 换机器 / 干净克隆的风险

- `/tmp/kore-local-proxy` 不会随仓库分发；新机器必须按第 2 节重建，否则 `go mod download` 会去公开 proxy
  找不到 `v0.6.1`（`unknown revision pkg/pluginapi/v0.6.1`）。
- 重建必须使用**同一个 commit** `5877c2e`，否则 zip 内容与 `go.sum` 不一致。
- 临时目录会被系统清理；CI 若未预置代理，应在流水线里执行第 2 节，或等 kore 正式发布 `v0.6.1` 后改回公开依赖。
- 本仓不提交 `go.work`；本地联调可用 `go.work`（`use .` + `use ../kore/pkg/pluginapi`），但**不得**把
  `replace` 写进 `go.mod`。
