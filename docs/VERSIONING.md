# Versioning

Mebsuta 的版本号**恒为 `v0.1.<patch>-<rev>`**（2026-11-08 起，世系重置）。

## Module

Go module path: `github.com/iuboy/mebsuta`

## 版本格式

```text
v0.1.<patch>-<rev>
```

- **只有 patch（`0.1.x` 的 x）与 rev（`-0` 的数字）两位会递增**；major/minor
  （`0.1`）不再演进——包括破坏性变更在内的一切变更都只走 patch/rev 节奏。
- **默认进行破坏性变更，无兼容要求**：除非维护者在变更指令中显式要求保持
  兼容，API 的破坏性调整不需升 minor、不需兼容别名、不需迁移期——调用方
  随版本更新同步修正。破坏性内容仍在 CHANGELOG「破坏性变更」小节逐条列出
  （知情记录，而非兼容承诺）。
- 同一 patch 内的修正递增 rev（`v0.1.2-0` → `v0.1.2-1`）；新变更发布递增
  patch 并将 rev 复位 0。
- 目标版本号已被占用（打标/推送时发现重复）即视为冲突：rev 向后延续至下一
  个未占用值（`v0.1.2-x` → `v0.1.2-x+1` …），已发布版本号永不重用或覆盖。

## 发版流程

分支模型（2027-01-01 起）：`dev` 是唯一开发分支，push 即全量 CI 检查线；
`main` 是发布快照线，仅从 dev 快进（`--ff-only`），无独立开发；`dev` 完整
保留，永不删除/重置。NEVER 直接向 `main` 提交开发内容。

1. dev push 的 CI 全绿后，CHANGELOG 定版（新变更 patch 递增、rev 复位 0；
   同 patch 热修递增 rev）——定版 commit 在 dev 上。
2. 在该定版 commit 打 `v0.1.x-<rev>` 标签推送 → release.yml 在标签上重跑
   全量检查（test/vet/gofmt/staticcheck/govulncheck），CHANGELOG 定版节
   缺失即失败——Release 说明即取自定版节。
3. Release 出齐后，`main` 快进到该定版 commit：
   `git checkout main && git merge --ff-only dev && git push mebsuta main`。
   热修走同一流程（dev 上修复、rev 递增），不设独立 hotfix 分支。

## 可安装版本

**可 `go get` 的版本 = git 标签存在的版本**，以
`go list -m -versions github.com/iuboy/mebsuta` 为准。CHANGELOG 的小节
是完整开发历史：部分 rev（0.1.0-2…22、0.1.0-32…39）只有定版小节、
从未打标——其变更内容随后续已打标版本进入模块代理，这些版本号本身
不可安装（0.1.0-44 声明；README 同步对齐）。不回溯补打历史标签：
那会让模块代理对旧 commit 树出具"已发布"的承诺。

## Legacy Tags（已移除）

旧世系标签 `v0.1.0`–`v0.8.0` 及 `latest` 已从仓库（本地与远程）移除，
其变更条目保留在 CHANGELOG 末尾仅作历史记录。旧世系（含 monorepo 拆分前
`go/` 子目录 import path 时代）与现行版本无兼容关系。
