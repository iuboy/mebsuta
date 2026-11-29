# 安全策略

## 报告漏洞

请不要以公开 issue 报告安全漏洞。通过 GitHub 私有安全公告
（Security → Report a vulnerability）私下披露，或联系维护者邮箱
（见仓库主页）。我们会在 7 天内确认收到，并在修复发布前与报告者
协调披露节奏。

请附上：受影响版本（`go list -m -versions` 的输出）、复现步骤或
概念验证、影响评估。若涉及合规场景（等保 2.0 / 密评部署），请注明——
审计字段（`event_type`/`actor`/`success`）的完整性问题按最高优先级处理。

## 支持的版本

世系重置（2026-11-08）后，仅最新 `v0.1.<patch>-<rev>` 修订版接收安全
修复——本项目默认进行破坏性变更、无兼容承诺，安全修复随最新修订发布，
旧修订不回移。发版节奏见 [docs/VERSIONING.md](docs/VERSIONING.md)。

## 安全设计要点

与安全审查相关的行为契约（详见 [docs/SPEC.md](docs/SPEC.md)）：

- **注入面**：数据库表名白名单 + 参数化查询；syslog SD-PARAM 转义与
  MSG 行终止清洗（含 U+2028/2029/NEL）；RFC5424 MSG 起始 `[` 的 BOM
  防伪造；文件路径经 `os.Root` 约束（不跟随中间/最终组件符号链接）。
- **凭据面**：DSN/Token/Headers 在 `String`/`GoString`/`Sanitize`/
  `MarshalJSON` 全部渲染路径脱敏；`IntegritySigner` 不经 JSON 序列化；
  `InsecureSkipVerify` 有构造期告警（telemetry 对非 https 端点直接
  拒绝）；认证头随明文端点发送被 `Validate` 拒绝。
- **权限面**：日志文件 0600、目录 0700，已有文件权限过宽时收窄。
- **审计信任锚**：审计契约字段（`event_type`/`actor`/`success`）仅从
  审计波段（`level >= LevelAudit`）的记录提升——普通日志站点不能借
  键冲突伪造。注意：`LevelAudit` 是进程内常量，**同进程恶意代码**
  可以直接以审计级别记录；本机制防误用与越权注入，不防同进程攻击者。
  跨信任边界的审计归因需要进程外的签名链（`database.IntegritySigner`
  + 外部锚点）配合。
- **供应链**：`go.mod` 的 replace 钉住 iuboy 世系防代理缓存倒退；
  CI 每次运行 govulncheck + staticcheck + gosec + gitleaks（全历史），
  每周定时扫一轮（`.github/workflows/security-scan.yml`）。
