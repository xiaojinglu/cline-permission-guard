# Security Policy

## 这个项目是什么（以及不是什么）

`cline-permission-guard` 是 **Cline 的策略层守卫**：在工具调用真正执行**之前**，
按 `path + command + user` 决定 `allow / ask / deny`，并读取"要执行的脚本/构建文件"的内容
来判断有没有藏起来的危险操作。

它**不是**内核级沙箱。所有判断都发生在用户态、基于静态分析，因此：

- ✅ 能挡：规则命中的路径/命令、脚本内容里的写删 API、跨进程调用链、混淆手法、无法静态分析的执行形态
- ❌ 挡不住（原理性，已文档化）：纯计算拼出的路径、编译产物/远程模块内部逻辑、
  超出传递闭包上限（2 层 / 16 文件 / 256KB）的链、来自 stdin/网络的路径

需要**强制保证**时，请叠加 OS 层手段：macOS `sandbox-exec`/`chflags uchg`、Linux `bwrap`/Landlock、
或把 Cline 跑在只挂载白名单目录的容器里。

## 已知结构性风险

1. **策略文件默认可写**：模型（或被提示注入的模型）可以改写 `~/.cline/permission-policy.json`
   关掉守卫。缓解：纳入版本控制并 review diff；或改用双层策略（`*.locked.json` 只读上层）。
2. **白名单即信任**：`deep_command_allowlist`、`uninspectable_allowlist`、`scan_ignore` 里
   每增加一项，就少一份检查。不要把目录写进 `scan_ignore`。
3. **审计不是防篡改的**：`~/.cline/permission-audit.jsonl` 是普通 JSONL，本机 root 或同用户可改。

## 报告漏洞

如果你发现了绕过（bypass），请在 GitHub 上开 **private security advisory**：
`https://github.com/xiaojinglu/cline-permission-guard/security/advisories/new`

请尽量附上：

- 触发的完整工具调用（`toolName` + `input`，或等价的 shell 命令）
- 当前 `~/.cline/permission-policy.json` 的相关片段
- 期望判定 vs 实际判定（`allow/ask/deny`）
- 版本：`git rev-parse --short HEAD`

我会优先处理"能绕过 deny 规则、在无审批的情况下产生文件写入/删除/执行"的问题。
纯误报（false positive）同样欢迎，但请标注为 `false-positive`。

## 支持范围

只维护 `main` 分支。这个项目**不处理**任何用户数据、不上传遥测、不联网
（除了你自己配置的 Cline 模型调用）。
