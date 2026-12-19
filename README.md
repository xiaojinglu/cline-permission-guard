# cline-permission-guard

<p>
  <a href="./LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="tests" src="https://img.shields.io/badge/tests-109%20passing-brightgreen">
  <img alt="dependencies" src="https://img.shields.io/badge/dependencies-0-success">
  <img alt="runtime" src="https://img.shields.io/badge/runtime-Bun%20%7C%20Node-black">
</p>

基于 **path + command + user → allow / ask / deny** 的 Cline 权限管控插件。

> 📖 **想先看"怎么用、怎么配"→ [GUIDE.md](./GUIDE.md) / 网页版 [GUIDE.html](./GUIDE.html)**（通俗手册：7 道门、全部配置项、109 个测试用例、18 条实战拦截记录、配方、排障）。
> 网页版由 `bun scripts/build-doc.ts` 从 `GUIDE.md` 生成（单文件、内嵌样式、自动目录），改完 md 重新跑一次即可。
> 本文（README）偏设计与实现细节：源码引用、取舍分析、Layer 1/2/3 分层、已知绕过。
> 🔐 安全模型与漏洞报告 → [SECURITY.md](./SECURITY.md)（含"它不是沙箱"的边界说明）。

## 60 秒看懂（真实会话记录）

**① 配一条策略** —— `~/.cline/permission-policy.json`

```jsonc
{
  "id": "private-key",
  "path": "~/.ssh/id_rsa",
  "shell_commands": [                                  // shell 命令 → 权限
    { "match": ["cat", "head", "stat"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件：可读，不可改/删/移" }
  ],
  "cline_tools": [                                     // Cline 工具 → 权限（各管各的）
    { "match": ["read_files"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件：可读，不可改/删/移" }
  ]
}
```

**② 模型干活时，会发生什么**

| 模型尝试 | 结果 |
|---|---|
| `cat ~/.ssh/id_rsa` | ✅ 放行（只读命令） |
| `rm -f ~/.ssh/id_rsa` | ❌ `[permission-guard private-key[1]] denied …` |
| `python3 -c 'import os;os.remove("…/.ssh/id_rsa")'` | ❌ `script-scan`：**内联代码**被扫 |
| 先写 `evil.py`（内含 `os.remove`）再 `python3 evil.py` | ❌ `script-scan`：**读脚本内容**才发现载荷 |
| 两段式：`evil.py` 里再 `subprocess.run(["java","Kill.java"])` | ❌ `script-scan`：**传递闭包**追到链尾 `Kill.java` |
| `bash <<'EOF'` + `rm -f ~/.ssh/id_rsa` + `EOF` | ❌ `script-scan`：**heredoc 正文**当代码扫 |
| `find . -exec rm {} +` / `echo x \| xargs rm` | ❌ `uninspectable` |
| `make release` / `npm run build` / `./tool`（编译产物） | ❌ `deep-command` / `unscanned-binary` |
| 写 `.git/hooks/pre-commit` 埋代码 | ❌ `git-hooks` 规则 |

**③ 全程有审计**

```bash
tail -f ~/.cline/permission-audit.jsonl
# {"ts":"…","tool":"run_commands","decision":"deny","rule":"script-scan",
#  "reason":"脚本 …/KillKey.java:11 引用了受保护路径 … 且包含写/删操作"}
```

全部逻辑在一个 0 依赖的 TypeScript 包里，同一套策略引擎同时服务于两个入口：

| 入口 | 适用产品 | 机制 |
| --- | --- | --- |
| `src/plugin.ts` → `beforeTool` | Cline SDK / CLI / Kanban | 进程内插件钩子，可 `skip`(deny) 或覆盖 `policy.autoApprove`(ask/allow) |
| `src/hook.ts` → stdin/stdout | VS Code / JetBrains 扩展 | 文件型 `PreToolUse` 钩子脚本，输出 `{cancel, errorMessage}` |

---

## 0. 先看清楚 Cline 到底提供了哪些“拦截点”

设计权限系统前必须先知道宿主能做什么，否则会设计出做不到的语义。以下都来自本仓库源码（`~/cline`）：

**1) 插件只对 SDK / CLI / Kanban 生效**

`docs/customization/plugins.mdx` 开头明确写着：

> This feature currently only applies to Cline SDK, CLI, and Kanban.
> This feature is not applicable on VSCode and JetBrains Extension for now.

所以如果你的目标是 VS Code 里的 Cline，**必须**走文件型 hook（`~/.cline/hooks/PreToolUse.ts`），这正是本仓库 `src/hook.ts` 存在的原因。

**2) `beforeTool` 能返回三种效果，正好对应 allow / ask / deny**

`sdk/packages/shared/src/agent.ts:300`

```ts
export interface AgentBeforeToolResult {
  skip?: boolean;      // 硬阻断：工具不执行，reason 回给模型
  stop?: boolean;      // 终止整个任务
  reason?: string;
  input?: unknown;     // 改写工具入参
  policy?: ToolPolicy; // { enabled?: boolean; autoApprove?: boolean }
}
```

`sdk/packages/agents/src/agent-runtime.ts:1216-1262` 的执行顺序是：

```ts
for (const hook of this.hooks.beforeTool) { ...收集 policyOverride...; if (result?.skip) { skipReason = ...; break; } }
const policy = { ...resolveToolPolicy(toolCall.toolName, this.config.toolPolicies), ...policyOverride };
if (policy.enabled === false) skipReason = 'disabled by policy';
else if (policy.autoApprove === false) await this.requestToolApproval(...); // 弹审批
```

即：

| 目标 | 返回值 | 效果 |
| --- | --- | --- |
| deny | `{ skip: true, reason }` | 工具被拒绝执行，模型看到 reason，可以换方案 |
| ask | `{ policy: { enabled: true, autoApprove: false } }` | 走宿主审批 UI（CLI 交互式弹窗、IDE 弹窗） |
| allow | `{ policy: { enabled: true, autoApprove: true } }` | 跳过审批直接执行 |

**3) CLI 默认是 autoApprove=true，所以 "ask" 是真正意义上的降级**

`apps/cli/src/main.ts:848`：`const defaultToolAutoApprove = true;`
→ 插件把某些 path/command 从默认的“静默放行”抬成“必须人审”，这就是权限管控的价值所在。若你的宿主默认不自动批准（VS Code 默认），`ask` 只是保持原行为。

**4) `user` 维度从哪来**

- 插件：`setup(api, ctx)` 的 `ctx.user`（`sdk/packages/shared/src/extensions/context.ts:41`）含 `distinctId / email / organizationId`。
- 文件 hook：payload 里的 `userId`（VS Code 用 `getDistinctId()` 填充）。
- 另外还有 `process.env.USER`（OS 账号）：模型无法伪造，但同机多人共用一个账号时区分不了。

关键结论：**user 的判定值由宿主注入，模型无法影响**，因此它是可信的；反过来，如果宿主没提供 email，就只能按 userId/OS 用户匹配。

**5) 子 agent 也受管控**

`sdk/packages/core/src/runtime/host/local/spawn-tool.ts:165` 与 `.../team/delegated-agent.ts:124` 在创建子 agent 时透传 `config.extensions`，子 agent 的 `beforeTool` 同样会跑本插件。

具体细节（在已发布包的 `@cline/agents` dist 里核对过，`test/subagent.test.ts` 锁住行为）：

| 事实 | 对 guard 的影响 |
| --- | --- |
| `snapshot` 带 `agentId / agentRole / parentAgentId / conversationId / runId` | 审计里能分清"哪个 agent 干的"（`session.parentAgentId` / `session.agentRole`） |
| 子 agent 有独立 runtime，初始化时**会再调一次插件 `setup()`** | 子 agent 的 ctx 可能没有 `workspaceInfo` / `user`；插件只允许"更全的上下文补进来"，**不会被更稀薄的覆盖**（否则 workspaceRoot 会退化成 `process.cwd()`、`user:` 规则会对子 agent 失效） |
| `spawn_agent` 入参只有 `{ systemPrompt, task }` | 子 agent 的 workspace 与父 agent 相同，相对路径解析一致；prompt 里的路径文本**不会**被当成路径主体（`PATH_INPUT_KEYS` 不含 `task`/`systemPrompt`），所以"任务描述里提到 `~/.ssh/id_rsa`"不会把 spawn 本身拦掉 |
| 子 agent 的工具调用与父 agent 共用同一份策略文件 | 策略热加载对所有 agent 生效；子 agent 无法用不同 workspace 绕过（它没有 cwd 覆盖入口） |

**已知边界**：策略目前**不能按 agent 区分**（没有 `rules[].agentRole` 这类维度），所以写不出"子 agent 不许删文件"。审计字段已经就位，需要的话可以作为下一步。

**6) agent team（teammate / `team_*`）同样受管控**

team runtime 在创建 delegated agent 时把 `extensions`（= 本插件）透传下去，所以 **teammate 的每个工具调用也走 `beforeTool`**；delegated agent 的连接配置回落到 **lead session 的 cwd/workspaceRoot**，没有独立的 workspace 覆盖入口。审计里 `session.agentId` / `parentAgentId` 能区分是哪个 teammate（`agentRole` 由宿主填，可能为空）。

`team_*` 全是**编排工具**（spawn teammate / run task / mailbox / mission log / outcome …），入参只有 id、标题、正文，没有路径或命令主体，所以它们不会被 `extract` 抽成 subject —— 判定落 `defaults.decision`。这意味着：

- 默认 `ask` 的策略下，**每次 team 操作都会弹审批**（不是被拦，是要你点同意）；
- 想让它们静默，在顶层 `rules` 放行即可（`examples/permission-policy.machine.json` 已经这么配）：

```jsonc
{ "id": "meta-tools-allow",
  "tools": ["ask_question", "spawn_agent", "team_*", "ux_verifier"],
  "decision": "allow",
  "reason": "无路径主体的元工具" }
```

> 放行 `team_*` 只放行"编排动作"，**不放行 teammate 实际干的活**：teammate 的 `read_files` / `run_commands` / `editor` 仍然逐个过策略（`test/agent-team.test.ts` 里已验证：teammate 读受管路径 → deny、相对路径按 lead workspace 解析、`user:` 规则照旧生效、两个 teammate 交替调用无状态串扰）。

**已知边界**：teammate 若被宿主放到独立进程运行，就是"各自 `setup()` + 各自读同一份策略文件"，结论一致但不共享进程内状态；跨进程的 cwd 由那个 session 自己的 `cwd` 决定。

---

## 1. 架构

```
                      ┌─────────────────────────────┐
 tool call  ─────────▶│  extract.ts  取 subject 集合 │
 (toolName + input)   │  path / command / tool      │
                      └──────────────┬──────────────┘
                                     ▼
                      ┌─────────────────────────────┐
                      │  paths.ts  规范化/realpath   │  ← 静态近似（Layer 1）
                      │  shell.ts  shell 词法+语义   │  ← 命令可解析性（Layer 2）
                      └──────────────┬──────────────┘
                                     ▼
                      ┌─────────────────────────────┐
                      │  decide.ts  规则匹配+合并    │
                      │  逐 subject 首匹配 → 取最严  │
                      └──────────────┬──────────────┘
                                     ▼
              ┌──────────────────────┴──────────────────────┐
              ▼                                             ▼
    plugin.ts (skip / policy)                     hook.ts ({cancel, errorMessage})
    + audit.ts → ~/.cline/permission-audit.jsonl
```

| 文件 | 作用 |
| --- | --- |
| `src/types.ts` | 规则/策略/subject 类型，`allow<ask<deny` 的“取最严”合并 |
| `src/config.ts` | 读 `~/.cline/permission-policy.json` + `<workspace>/.cline/permission-policy.json`，模式规范化、优先级排序、解析失败 fail-closed |
| `src/glob.ts` | `*` `**` `?` `[a-z]` 匹配，`/a/**` 也匹配 `/a` 自身 |
| `src/paths.ts` | `~`/`$VAR` 展开、相对路径、`..`、realpath 最长存在前缀、NFC |
| `src/shell-tokenizer.ts` | 无依赖 shell 词法器（引号/转义/变量/`$()`/重定向/管道） |
| `src/shell.ts` | 解析成 simple command，**跟踪 `cd`**，解包 `sudo/env/nohup`，识别 `sh -c`、`$(...)`、opaque 程序 |
| `src/extract.ts` | 按工具抽路径/命令：`read_files`/`editor`/`apply_patch`/`run_commands`/未知&MCP 工具 |
| `src/decide.ts` | 规则匹配（user/tools/path/command 四维 AND）、逐 subject 判定、最严合并 |
| `src/guard.ts` | 有缓存（mtime+size）的门面，插件与 hook 共用 |
| `src/audit.ts` | JSONL 审计，写失败不影响判定 |
| `src/plugin.ts` | SDK 插件入口 |
| `src/hook.ts` | 文件 hook 入口（`PreToolUse.ts`） |

---

## 2. 配置：一个 JSON 决定一切

查找顺序（同时存在时**两处都会加载**，项目级规则排前面）：

1. `$CLINE_PERMISSION_GUARD_CONFIG`（显式指定单个文件，便于测试）
2. `~/.cline/permission-policy.json`（全局）
3. `<workspace>/.cline/permission-policy.json`（项目级，优先）

完整示例见 `examples/permission-policy.json`（**逐键注释版**：注释键统一以 `"// ▸ "` 开头，紧贴在它所解释的键**上方**，一眼能和真正的键区分；引擎会忽略它们，文件开头的「图例」也写了这条约定）。**真机在用的配置**见 `examples/permission-policy.machine.json`（macOS 本机布局：`~/.cline` 只读、指定家目录可写、其它一律只读，外加一条 `rules[]` 让无路径主体的元工具不弹窗）。

**当前在用的配置**（形状 = `examples/permission-policy.machine.json`；`levels` 不写 → 用内置四档）：

```jsonc
{
  "version": 4,
  "defaults": { "decision": "ask", "unanalyzable": "ask", "case_insensitive": "auto" },
  "allow_auto_approve": true,
  "on_config_error": "deny_all",
  "audit": { "enabled": true, "path": "~/.cline/permission-audit.jsonl" },
  "scan_scripts": true,
  "on_unreadable_script": "deny",
  "deny_uninspectable": true,                    // 生产建议开：python -c / xargs / find -exec
  "uninspectable_allowlist": ["python", "python3"],
  "deny_destructive_scripts": true,
  "deny_unscanned_execution": true,
  "deny_deep_commands": true,
  "deep_command_allowlist": ["git", "bun", "npm", "npx", "make", "python3"],  // 按本机工具链补
  "rules": [                                     // ← 唯一能管「纯工具调用」的地方
    { "id": "meta-tools-allow",
      "tools": ["ask_question", "ask_followup_question", "search_codebase",
                "spawn_agent", "ux_verifier", "team_*"],
      "decision": "allow" }
  ],
  "paths": [                                     // 顺序 = 优先级（先命中先赢）
    { "id": "policy-file", "path": "~/.cline/permission-policy.json", "level": "read_only" },
    { "id": "credentials", "path": ["~/.aws/**", "~/.config/gcloud/**",
                                    "**/.env", "**/*.pem", "**/id_rsa"], "level": "no_read" },
    { "id": "git-hooks",   "path": "**/.git/hooks/**", "level": "no_read" },
    { "id": "repo",        "path": ["~/code/my-app", "~/code/my-app/**"], "level": "delete" },
    { "id": "workspace",   "path": ["~/work/", "~/work/**"], "level": "delete" },
    { "id": "bg-jobs",     "path": "~/.cline/data/plugins/background-shell/jobs/**", "level": "write_no_delete" },
    { "id": "machine-readonly", "path": "*", "level": "read_only" }   // ← 兜底组：必须有
  ]
}
```

> 三条容易踩的点：
> 1. **`path: "*"` 兜底组必须有**：没有它时，命令自己不带路径就"没有档位进 play"，脚本内容不会按 `apis` 白名单判；
> 2. **`rules[]` 不能省**：`spawn_agent` / `team_*` / `ask_question` 这类没有 path/command 主体的工具，只有顶层 `rules` 能管（v4 档位生成的规则命中不了裸 tool 主体）——不写就是 `defaults.decision: ask`，每次弹审批；
> 3. **`levels` 不要抄**：内置四档已经覆盖常见命令，只在要**覆盖**某档白名单时才写（覆盖=整体替换）。

### v4 档位制（推荐）

`path` 只写档位名；命令/工具/API 清单**内置在代码里**（`src/levels.ts`），只有要覆盖某档时才写 `levels`：

```jsonc
"paths": [                                     // 顺序 = 优先级（先命中先赢）
  { "id": "test-key",    "path": "~/.ssh/id_rsa",  "description": "测试私钥：只读",       "level": "read_only" },
  { "id": "ssh-dir",     "path": "~/.ssh/**",      "description": "凭据目录：不可读",     "level": "no_read" },
  { "id": "policy-file", "path": "~/.cline/permission-policy.json", "level": "write_no_delete",
    "description": "策略文件：可写不可删；删/移弹审批（ask_approve）", "ask_approve": true },
  { "id": "my-app",      "path": "~/work/**",      "description": "自己的项目：可删",     "level": "delete" },
  { "id": "prod",        "path": "**/prod/**",     "level": "custom",      // 整组一律 ask 的老写法；单组降级更推荐 ask_approve
    "shell_commands": [{ "match": "*", "decision": "ask" }] },
  { "id": "machine",     "path": "*",              "description": "兜底组（必须有）",     "level": "read_only" }
]
```

**`paths[]` 组字段**（v4 档位组用；`level: "custom"` 组还要自己写 `shell_commands`/`cline_tools`）：

| 字段 | 类型 | 必填 | 含义 |
| --- | --- | --- | --- |
| `id` | `string` | 否 | 组名（默认 `path#<序号>`）。写审计、报错、ruleId 用：`<id>.shell[0\|1]`（shell 允许/拒绝 规则）、`<id>.tool[0\|1]`（文件工具允许/拒绝 规则） |
| `path` | `string \| string[]` | 是 | 路径或 glob（`~` 展开、相对路径按工作区解析）；数组 = 任一命中；`"*"` = 不限路径（兜底组） |
| `description` | `string` | 否 | 写给人看的说明/备注，不参与判定 |
| `level` | `string` | 是 | `no_read` / `read_only` / `write_no_delete` / `delete` / `custom`；前四个是内置档位（语义见上表），`custom` 走内联 `shell_commands` / `cline_tools`；与内联规则互斥（同时写 → 配置报错） |
| `ask_approve` | `bool` | 否 | **默认 `false`（不写 = deny，行为不变）**。写 `true`：**该组**的 deny 改成 `ask`（Cline 弹审批）。非布尔 → 配置报错。细则见下 |
| `user` | `string \| string[]` | 否 | 限定这条规则对谁生效（email / distinctId / 组织 id / OS 用户，`"*"` = 任何人） |
| `reason` | `string` | 否 | 该组规则拒绝时出现在 deny 提示里的原因文案 |

四条不变量：**四档默认只产出 allow/deny**（ask 会让"只读"变"可写"；唯一口子见下面的 `ask_approve`，默认关）、
**档位全覆盖**（未列入即拒）、**档位内 `unanalyzable` 强制 deny**、**`write_no_delete` 不含 delete**（旧名 `write` 是别名）。

> `write_no_delete` 的「删」只指**文件消失**（`rm`/`mv`/`unlink`/`rmdir`/`rename`/`os.remove`/`fs.unlinkSync`…）。
> **让内容消失不算删**：`truncate -s 0`、`dd of=`、覆盖写、`echo x > f`、`os.truncate`、`fs.truncateSync` 都归「写」→ 放行。

**`ask_approve`（按需把 deny 降级为 ask）**：某个 path 组写 `"ask_approve": true` 后，**该组**产生的
deny 改成 ask —— Cline 弹审批，你点了才放行（权限升级的口子）。**不写 = 默认 deny**，行为和以前完全一样。

```jsonc
{ "id": "work-wn", "path": "~/work/**", "level": "write_no_delete", "ask_approve": true }
// 读/写 → allow（照旧）；rm / mv / apply_patch Delete / 脚本 os.remove → ask（以前是 deny）
```

| 情形（组开了 `ask_approve: true`） | 以前 | 现在 |
| --- | --- | --- |
| `read_only` 组里 `python local.py`、写文件 | deny | **ask** |
| `write_no_delete` 组里 `rm` / `mv` / `apply_patch Delete/Move` / 脚本 `os.remove` | deny | **ask** |
| `python -c` 等 opaque（档位内 I3 强制 deny） | deny | **ask**（该组开的口子） |
| 全局开关（`deny_deep_commands`、`<level>.api`、`<level>.redirect`…）在该组内触发 | deny | **ask** |
| 组内本来允许的操作（读/写…） | allow | allow（不变） |
| **同时**碰到没开 `ask_approve` 的组（或它的规则拒绝） | deny | **仍 deny**（ask 不能穿透别的组，`deny > ask > allow`） |
| `ask_approve` 写了非布尔值（如 `"yes"`） | — | 配置报错（`on_config_error: deny_all` 时整体 fail-closed） |

> 实现：`ask_approve` 挂在展开出的每条规则 / 违规上（`askApprove`，`<id>.shell[1]`、`<id>.tool[1]`、
> `<level>.api` 等）；`decide()` 里把带标记的 `deny → ask` 后再按 `deny > ask > allow` 合并。
> 仅对 `paths[]` 组生效；`levels` 里的档位定义本身仍然**不许写 `decision`/`ask`**；`level: "custom"` 的组也支持 `ask_approve`。

**确认方式（`ask_approve` 的 ask 不依赖宿主审批面板）**：`decide()` 给这类结果打 `askApprove: true` 标记，
plugin / hook 据此由 **guard 自己弹原生系统确认框**（macOS `osascript`、Windows PowerShell MessageBox、
Linux `zenity` / `kdialog`）——不再走宿主的 `policy.autoApprove=false` 审批流（该流在部分环境不出面板、
会把会话长时间挂住）：

| 确认框结果 | 行为 |
| --- | --- |
| 点「允许」/「Yes」 | 放行**本次**调用（`autoApprove: true`）；下次相同操作还会再问（guard 不记批准） |
| 点「拒绝」/ 关窗 / 超时 | **skip**（工具不执行，模型看到拒绝原因）——默认超时 300 秒 |
| 弹不出框（无 GUI / 缺命令） | plugin 回退宿主审批（`autoApprove: false`）；文件 hook 通道 fail-closed → cancel |

- `CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT=<秒>`：确认框超时（默认 `300`；`0` = 不超时）。
- `CLINE_PERMISSION_GUARD_CONFIRM=host`：不弹原生框，回退宿主审批（旧行为）。
- 普通 `ask`（`defaults.decision: ask` / `custom` 里的 ask）**不带** `askApprove` 标记 → 仍走宿主审批，不变。
- 确认框默认按钮是「拒绝」（回车/关窗不会误放行）。

**`make` 的 Makefile 也按档位检查（防绕过）**：`make clean` 的载荷在 Makefile 的 recipe 里（`rm -rf …`）——
`make` / `gmake` 会把 Makefile 当构建输入扫**被请求 target 的 recipe**（含 prerequisites 递归）：

- 定位 Makefile：`-C/--directory`（可多个，改目录）、`-f/--file/--makefile`（显式文件；`-f -` 除外）、
  否则按 GNU make 顺序取第一个存在的 `GNUmakefile` → `makefile` → `Makefile`。
- recipe 里的 `rm -rf <write_no_delete 路径>` → deny（该组开了 `ask_approve` → **ask**）；`delete` 档目标 → allow；
  `truncate -s 0` 归「写」→ write_no_delete 放行。
- **只扫被请求 target**：`make build` 不会因别的 target（`clean:`）里的 `rm` 被误伤；`make -n/--dry-run/-q` 只看不跑，不查。
- Makefile 的 `$(VAR)` / `${VAR}` 是 make 变量引用（先抹成占位符再扫，不当作 shell 的 `$(命令)`）；
  `$(shell …)` / `$(eval …)` 是真执行 → 保留并按 opaque/删除判。
- recipe 里的路径一律同口径归因（`rm -rf /abs/x` 没引号也认）；静态归因不到具体路径（如 `rm -rf $(BUILD_DIR)`）
  → 按命令主体命中的档位（`make -C dir` 就是 `dir` 的组）判，不再掉 `read_only` 兜底。
- 已知边界：`include` 进来的其它 makefile、`$(eval)` 动态生成的 recipe 不展开；请求的 target 在 Makefile 文本里
  找不到时回退**整份 Makefile 全扫**（fail-closed）。

档位可覆盖（`levels.read_only.shell_commands.allow` / `levels.read_only.apis.allowKinds`），

档位可覆盖（`levels.read_only.shell_commands.allow` / `levels.read_only.apis.allowKinds`），
但**不许写 `decision`/`ask`**。Phase 2 起，脚本内容按档位的 `apis` 白名单判（`read`/`write`/`delete` 类别），
`exec`/`eval`/`base64`/命令替换这类看不透的构造任何档位都拒。
完整示例：`examples/permission-policy.json`（v4）；本机实配：`examples/permission-policy.machine.json`；迁移：`bun scripts/migrate-policy.ts <file> --levels`。
详见 `GUIDE.md` §4.0。

### 适配 background-terminal 插件（`start_/get_/delete_background_command`）

官方插件 `background-terminal` 会绕过 `run_commands` 直接起子进程，所以 `src/extract.ts` 单独接了这三个工具：

| 工具 | 归类 | guard 怎么判 |
| --- | --- | --- |
| `start_background_command` | **通道**（和 `run_commands` 同权） | `command` 走完整 shell 解析（分隔符 / 包装器 / 重定向 / 脚本扫描）；**按入参 `cwd` 解析相对路径**（插件是 `spawn(shell, ["-lc", cmd], { cwd })`）；`shell` 不是已知 shell（`sh`/`bash`/`zsh`/`dash`/`ksh`/`fish`）→ 判为不可分析 |
| `get_background_command` | 读 | `jobId` 还原成 `$CLINE_DATA_DIR/plugins/background-shell/jobs/<jobId>` 交给路径规则；`jobId` 里的 `..` 会被解掉（穿越到 `~/.ssh` 照样 deny） |
| `delete_background_command` | 写 | 同上；`deleteLogs: true` 会 `rm -rf` job 目录，**需要「可删」档位**（`background-delete-needs-delete-level`） |

三个工具都**没有**、也不该写进 `cline_tools`（`start` 是通道；另两个的路径由 `jobId` 动态生成）。想让清理 job 在只读机器上也能用，加一条精确的宽泛组（放在 `path: "*"` 之前）：

```jsonc
{ "id": "bg-jobs", "path": "~/.cline/data/plugins/background-shell/jobs/**", "level": "write_no_delete" }
```

> 注意：命令是 `detached` 起的，守卫只在**启动那一刻**判一次；之后它在后台写什么，静态策略看不到（要兜住这层得靠沙箱/容器）。

### path 优先的写法（v3，仍支持）

先 `path`，再把两个维度各自的权限列出来；每个数组从上往下读就是优先级：

```jsonc
"paths": [
  {
    "path": "~/.ssh/test_rsa",                          // ① 先写 path（"*" = 不限路径）
    "description": "测试私钥：只读",
    "shell_commands": [                                  // ② shell 命令（run_commands）→ 权限
      { "match": ["cat","head","stat"], "decision": "allow" },
      { "match": "*", "decision": "deny", "reason": "只读文件" }
    ],
    "cline_tools": [                                     // ③ Cline 工具（read_files/editor/…）→ 权限
      { "match": ["read_files"], "decision": "allow" },
      { "match": "*", "decision": "deny", "reason": "只读文件" }
    ]
  },
  {
    "path": "~/.ssh/**",                                 // ④ 同一目录的其它文件
    "shell_commands": [{ "match": "*", "decision": "deny" }],
    "cline_tools":    [{ "match": "*", "decision": "deny" }]
  },
  {
    "path": "*",                                         // ⑤ 不限路径，只按命令匹配
    "shell_commands": [{ "match": ["sudo"], "decision": "deny" }]
  }
]
```

| 写法 | 含义 |
| --- | --- |
| `"path": "~/.ssh/**"` / `"path": "*"` | 路径（glob 可用）；`"*"` = 不限路径 |
| `"shell_commands": [{ "match": … }]` | 匹配 shell 命令（program / argv 前缀 / `/regex/`）；`"match": "*"` = 任意命令 |
| `"cline_tools": [{ "match": … }]` | 匹配 Cline 工具名（`read_files`/`editor`/`apply_patch`/`mcp_*`）；`"match": "*"` = 任意工具 |
| 两组各一条 `"match": "*"` | 该 path 下的**任何**操作 |
| 只写其中一组 | 另一维度不受这条规则约束 |
| 数组顺序 | **就是优先级**：每个数组内从上往下第一个命中的生效 |
| `reason` / `description` | 出现在 deny 提示与审计日志里 |

> **为什么是两个数组**：一条规则只能落在一种主体上 —— `read_files` 产生“文件主体”，
> `run_commands` 产生“命令主体”。旧写法把两个维度塞进同一条 entry 共用一个 `decision`，
> 两个都写具体列表时就是**死规则**（文件主体走不到 command 分支，命令主体的工具名又永远不是
> `read_files`），命中不了任何调用且不报错。现在各管各的，写错在加载期就报错。
>
> 旧写法继续兼容（`commands` + `shell_command` / `cline_tools` / `command` / `tools`）；
> 迁移：`bun scripts/migrate-policy.ts`。
> `user` 同样可以写在条目里：`{ "match": ["rm"], "user": ["alice@corp.com"], "decision": "allow" }`。

### 字段

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `defaults.decision` | `allow\|ask\|deny` | 没有规则命中时的兜底（默认 `ask`） |
| `defaults.unanalyzable` | `allow\|ask\|deny` | 输入无法静态解析时（`python -c`、`find -exec`、`xargs`…）叠加的判定（默认 `ask`） |
| `defaults.case_insensitive` | `bool\|"auto"` | `auto` = macOS/Windows 上大小写不敏感 |
| `allow_auto_approve` | `bool` | `allow` 是否顺便设置 `autoApprove: true`（默认 `true`；设 `false` 则 allow 只表示"不额外拦"） |
| `on_config_error` | `deny_all\|defaults` | 配置解析失败怎么办，默认 `deny_all`（fail-closed） |
| `rewrite_paths` | `bool` | 把 `editor` 的 `path` 改写成 realpath，保证“检查的就是执行的” |
| `scan_scripts` | `bool` | **执行前读取脚本内容做扫描**（默认 `true`） |
| `on_unreadable_script` | `deny\|ask\|allow` | 要执行的脚本读不到时怎么办（默认 `deny`，fail-closed） |
| `deny_destructive_scripts` | `bool` | 脚本里有"写/删 API + 动态拼路径"就拒，即使没提到受保护路径（默认 `false`） |
| `deny_uninspectable` | `bool` | `python -c` / `xargs` / `find -exec` / `eval` / 动态 `sh -c` 一律拒（默认 `false`） |
| `uninspectable_allowlist` | `string[]` | 从上面那条里豁免的程序（如 `["python","python3"]`）；被豁免程序的**内联代码照样按内容扫描** |
| `deny_deep_commands` | `bool` | `make` / `npm run` / `docker` / 二进制 一律拒（默认 `false`） |
| `deny_unscanned_execution` | `bool` | 直接按路径执行二进制/编译产物 → 拒（文本脚本改为扫描内容） |
| `scan_ignore` | `string[]` | 不参与内容扫描的文件（如自带危险字符串的测试脚本）**——每一项都是一个洞，尽量只列具体文件** |
| `deny_unlisted_scripts` | `bool` | 只允许 `script_allowlist` 里的脚本执行（默认关闭；模型能往可写目录里放脚本，所以它对"主动规避"几乎没有防护价值） |
| `script_allowlist` | `string[]` | 上一条的白名单（路径 glob）；`deny_unlisted_scripts=false` 时不生效 |
| `paths[].id` | `string` | 组名（默认 `path#<序号>`）；审计 / ruleId 前缀（`<id>.shell[0\|1]`、`<id>.tool[0\|1]`） |
| `paths[].path` | `string\|string[]` | 路径或 glob（`~` 展开）；数组 = 任一命中；`"*"` = 不限路径 |
| `paths[].description` | `string` | 给人看的备注，不参与判定 |
| `paths[].level` | `string` | 内置档位名（`no_read`/`read_only`/`write_no_delete`/`delete`）或 `custom`；与内联 `shell_commands`/`cline_tools` 互斥 |
| `paths[].ask_approve` | `bool` | 默认 `false`（不写 = deny，行为不变）。写 `true`：**该组**的 deny 改成 **ask**（Cline 弹审批；碰到没开的组仍 deny；非布尔 → 配置报错）。细则见上面「v4 档位制」 |
| `paths[].user` / `.reason` | | `user` 限定这条规则对谁生效（email / distinctId / 组织 / OS 用户，`"*"`=任何人）；`reason` 出现在 deny 提示里 |
| `levels` | `object` | **覆盖**内置四档的白名单（整体替换，不是合并）；缺的维度继承内置；**不许写 `decision`/`ask`** |
| `audit.enabled/path/max_field_length` | | JSONL 审计，默认 `~/.cline/permission-audit.jsonl` |

> 下面这组是**顶层 `rules[]`**。它现在不是"历史遗留"：**只有它能表达「纯工具规则」** ——
> `paths[].cline_tools` 生成的是「路径 × 工具」规则（`subjectKind: "path"`），命中不了没有
> path / command 主体的工具调用（`ask_question` / `spawn_agent` / `team_*` / `mcp_*`）。
> 管文件/命令主体仍然建议写 `paths`；纯工具调用只能写这里。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `rules[].decision` | 必填 | `allow\|ask\|deny` |
| `rules[].path` | `string[]` | 绝对/`~` 开头的 glob；静态前缀会被 realpath 规范化 |
| `rules[].command` | `string[]` | shell 命令匹配，三种写法见下（配置里写在 `shell_commands[].match`） |
| `rules[].tools` | `string[]` | 工具名 glob，支持 `mcp_*`（配置里写在 `cline_tools[].match`） |
| `rules[].subjectKind` | `"path" \| "command"` | 由分组决定：`shell_commands` 生成的规则只作用于命令主体，`cline_tools` 的只作用于文件主体 |
| `rules[].user` | `string[]` | 匹配 email / distinctId / organizationId / OS 用户；`*` = 任何人 |
| `rules[].priority` | `number` | 大者先匹配（默认 0；同优先级项目级优先，再按书写顺序） |
| `rules[].reason` | `string` | deny 时回给模型的说明（会出现在 `skip.reason`） |

`shell_command` 三种写法（旧名 `command`）：

```jsonc
"command": ["git status"]        // argv 前缀匹配（也匹配 raw 字符串包含）
"command": ["git"]               // program(basename) 匹配，任意参数
"command": ["/^git (push|pull)/"] // 对重建出来的整条命令行做正则
```

### 判定语义（重要）

1. **先把一次工具调用拆成 subject 集合**，例如 `read_files({files:[a,b]})` → `[path(a), path(b)]`，
   `run_commands("cd /etc && cat passwd")` → `[command(cat, cwd=/etc, paths=[/etc/passwd])]`。
2. **每个 subject 独立求值**：按 `priority desc → source(project>global) → 书写顺序` 找到第一条全维度（user+tools+path+command）都命中的规则；都不命中则用 `defaults.decision`。
3. **跨 subject 取最严**（`deny > ask > allow`）。这一步保证“一个允许的文件不能给另一个禁止的文件背书”。
4. 若存在 `unanalyzable` 片段，再与 `defaults.unanalyzable` 取最严。
5. 无配置文件时插件**完全静默**（不改变任何默认行为），避免装上就炸。

### 判定粒度：`path - 档位 - command` 是**配对**的

一个大原则：**判定的单位是「某个路径 × 某个操作」**，不是「整次调用套一个档位」。四处落地：

| 场景 | 行为 |
|---|---|
| 一条命令带多个不同档位的路径 | 按路径拆开逐个配对再取最严。`rm ro/x dl/y`（只读 + 可删）→ **deny**（不再被 delete 组整条放行）；`cp dl/a wn/b`（读 dl + 写 wn）→ allow。**没命中任何规则的路径按中性**（不会把已命中的命令拖到 defaults） |
| 一个脚本同时碰多个档位的路径 | 按**行**判：该行的路径字面量 / 唯一赋值的变量（`p = "…"; os.remove(p)`）决定这一行用哪个档位（多个字面量取交集）；该行没有任何可解析路径时回退「整份文件的最严档位」。所以「wn 路径写 + dl 路径删」→ allow，「wn 路径删 + dl 路径写」→ deny |
| import 别名 | `import os as o` / `import os.path as p` / `import * as f from "node:fs"` / `const f = require("fs")` 先归一化成 `os.` / `fs.` 再匹配 API 词表（`o.remove(p)`、`f.unlinkSync(p)` 都能认） |
| **命令没有任何路径参数** | 用 **cwd** 兜底当路径主体（`origin: "cwd"`）。这是「可删目录当 workspace / sandbox」能跑 `python3 x.py`、`bun test x`、`npm install` 的原因；在 `no_read` 目录里 `ls` 也会因此被拒 |

> 近似说明：按行推断是静态启发式 —— 变量多次赋值 / 从 argv、env 读路径时不据此放宽（回退最严档位）；别名后来被重新赋值为别的对象可能误判（宁可多判）。

### 把「可删目录」当 sandbox（`delete` ≠ 任意命令）

先用 `delete` 档到底能跑什么（= 内置 `DELETE_SHELL` 白名单 + 三类 API，**不是任意命令**）：

| 能做 | 仍然拒绝（即使 `delete` 档也一样） |
|---|---|
| `cat/ls/grep/find` 读；`cp/mkdir/tee/sed -i/chmod/tar/unzip/curl -o` 写；`rm/mv/unlink/rmdir/truncate/find -delete/git rm/reset --hard` 删 | **opaque / 看不透**：`python -c`、`sh -c`、`xargs`、`find -exec`、`eval`、`base64` 解码、`$(...)`、脚本里的 `exec/subprocess`…（I1–I3：任何档位都拒） |
| 解释器跑**脚本文件**：`python x.py`、`node x.js`、`bun`、`ruby`、`java`、`go`…（脚本**内容**再按 `apis` 白名单判） | **不在白名单的命令**：`curl`（不带 `-o`）、`ssh`、`nc`、`awk`、`docker`… |
| `git add/commit/merge/checkout/stash`（不含 `push`）；`npm/bun/pip install`（不含 uninstall/remove） | **deep commands** 没进 `deep_command_allowlist` 时：`make`、`npm run`、`docker`… |
| 文件工具：`read_files` / `editor` / `apply_patch`（删文件需 delete 档，见 `ruleAllowsDelete`） | **沙盒外的路径**：命令里提到沙盒外路径时，那一份按沙盒外的组判（通常是 `read_only`/`no_read` 的兜底组） |

所以一份典型的「sandbox = 工作区」策略（沙盒内零弹窗，沙盒外默认 ask）：

```jsonc
{
  "version": 4,
  "defaults": { "decision": "ask", "unanalyzable": "ask" },
  "allow_auto_approve": true,
  "paths": [
    { "id": "secret",  "path": ["~/.ssh/**", "**/.env", "**/*.pem"], "level": "no_read" },
    { "id": "sandbox", "path": ["~/Documents/cline_policy", "~/Documents/cline_policy/**"], "level": "delete" },
    { "id": "machine", "path": "*", "level": "read_only" }   // 沙盒外：只读兜底（或改成 no_read 更严）
  ]
}
```

这样 `ls/cat/rm/mv/cp/mkdir/chmod/tar/python x.py/node x.mjs/sh s.sh/bun test/npm install/git add` 全部 **allow**（`test/level-semantics.test.ts` ⑥ 逐条锁住），而 `cat ~/.ssh/id_rsa`、`python3 -c`、`curl https://…`、`cp a.txt ~/x` 仍 **deny**。

> 想让「沙盒内**任意**命令」放行（连 `curl`/`awk`/`ssh` 也放）：定义一个自定义档位。注意 **`"*"` 在档位白名单里表示"不限/空清单"，不是通配符**（会被归一化成空 allow），要「任意」得用 `"/^/"`（shell 正则）或 `"**"`（真 glob，两边都认）：
>
> ```jsonc
> "levels": {
>   "sandbox": {
>     "shell_commands": { "allow": ["/^/"] },          // 任意命令（正则匹配整条命令行；"**" 也行）
>     "cline_tools":    { "allow": ["**"] },           // 任意工具（注意不是 "*"，那会变空）
>     "apis":           { "allowKinds": ["read", "write", "delete"] }
>   }
> }
> // paths: [{ "id": "sandbox", "path": ["~/Documents/cline_policy", "…/**"], "level": "sandbox" }]
> ```
>
> **但** `python -c` / `sh -c` / `xargs` / `find -exec` / 脚本里的 `exec`·`subprocess` 仍是硬拒（档位不变量，防止动态拼路径逃出沙盒）；命令里带沙盒外路径的那一份仍按外部组判。真正的「完全自由」只能上 OS 层沙箱（容器/seatbelt）。

四个维度之间是 AND；数组内部是 OR（任一 pattern 命中即可）。同一规则里写 `path` + `command` 表示“**这条命令**碰到了**这些路径**”才命中，例如：

```json
{ "decision": "deny", "command": ["rm", "mv"], "path": ["/etc/**", "/usr/**"] }
```

只会拦 `rm -rf /etc/nginx`，不会拦 `rm -rf ./dist`。

v3 分组写法里，`shell_commands` 生成的规则带 `subjectKind: "command"`、`cline_tools` 生成的带 `"path"`，
所以 `match: "*"` 只在自己的维度里表示“任意”，不会串到另一维度去（否则 shell 侧的 catch-all 会把
`read_files` 一起 deny 掉 —— 这个 bug 就是被 `test/config-format.test.ts` 抓出来的）。

### 配方：把单个文件设为只读

**推荐写法（v4 档位）——只要 3 条 `paths`：**

```jsonc
"paths": [                                              // 顺序 = 优先级（先命中先赢）
  { "id": "private-key", "path": "~/.ssh/id_rsa", "level": "read_only" },  // 读放行；改/删/移/复制全拒
  { "id": "ssh-dir",     "path": "~/.ssh/**",     "level": "no_read"   },  // 同目录其它文件仍不可读
  { "id": "machine",     "path": "*",             "level": "read_only" }   // 兜底组（必须有）
]
```

为什么不用再列白名单：

1. `read_only` 档的 shell 清单里**只有读命令**（`cat/head/tail/less/grep/stat/ls/wc/file/…`），
   `rm/mv/cp/ln/tee/truncate/chmod/sed -i` 都不在档内 → 直接落到该档的兜底 deny；
2. `read_files` 在 `read_only` 的工具清单里，`editor`/`apply_patch` 不在 → 工具维度同理；
3. `echo x > 目标` 这种**纯重定向写入**由 guard 层按档位判（`read_only.redirect`）→ deny。

> 想放行某个**不在档内**的动作（例如 `awk`），才需要覆盖
> `levels.read_only.shell_commands.allow`，或者对这一组用 `level: "custom"` 写内联规则。

**旧写法（v3 内联，等价，仍支持）** —— 一条 path 组、两个维度各写一份白名单，最后各自兜底 deny：

```jsonc
{ "id": "test-key", "path": "~/.ssh/test_rsa",
  "shell_commands": [
    { "match": ["cat","head","tail","less","grep","stat","ls","wc","file"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件，禁止修改/删除" }   // 命令兜底
  ],
  "cline_tools": [
    { "match": ["read_files"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件，禁止修改/删除" }   // 工具兜底
  ] }
```

三个设计要点（两种写法都适用）：

1. 兜底条目只写 `match: "*"`，所以它覆盖**该维度的所有**动作；漏在 allow 名单外的动作一律落到 deny（fail-safe），不需要穷举 `rm/mv/truncate/sed -i/tee/…`。
2. `cp` / `ln` 也会被拒 —— 把只读文件复制/硬链到别处等于外泄，安全侧这么处理更合理；确实要放行再往 allow 白名单里加。
3. 同目录的其它文件由后面的 `~/.ssh/**` 组整体拒绝（先命中先赢）。

回归测试：`test/readonly-path.test.ts` —— **v3 与 v4 两种写法各跑一遍**（读放行 / 编辑拦截 / 删除拦截 / 重定向拦截 / 同目录其它文件仍全禁）。

### 弹窗策略：`allow_auto_approve`

想让「只有 ask 弹窗」，把它设为 `true`：

| 配置 | 决策 | 宿主实际行为 |
| --- | --- | --- |
| `true` | `allow` | `{policy:{autoApprove:true}}` → **不弹窗，直接执行** |
| | `ask` | `{policy:{autoApprove:false}}` → 弹窗 |
| | `deny` | `{skip:true, reason}` → **不弹窗，直接拒绝** |
| `false` | `allow` | 返回 `undefined`，不干预 → 走 Cline 自己的审批设置（可能弹窗） |

注意 `true` 的副作用：**没有命中任何规则的调用也会被自动批准**（它们落到 `defaults.decision: allow`）。
也就是说装了这个开关后，Desktop 只在 `ask` 时会打扰你 —— 这正是「deny/allow 不弹窗」的必然结果，但请确保你的 `deny` 规则覆盖得够全。


---

## 3. path 为什么难：三层解法

你的判断是对的——**"实际绝对路径"不可能只靠读模型给的字符串得到**。但难点不在"分析模型写出来的代码"，而在两件事：

1. **工具参数 → 绝对路径**（可静态解决 95%）
2. **命令真正打开的文件**（静态永远无法保证，需要内核）

### Layer 1：静态规范化（`src/paths.ts`，已实现）

`canonicalize()` 做的顺序：

1. 去掉 shell 引号 → `~` / `~/x` 展开成 `$HOME`；
2. 展开**已知**变量 `$HOME $PWD $OLDPWD $USER $LOGNAME $TMPDIR`；遇到未知变量或 `$(...)`/反引号 → 标记 `resolvable=false`（不猜！）；
3. 相对路径用「命令实际 cwd」而不是进程 cwd 解析（见 Layer 2 的 `cd` 追踪）；
4. `path.resolve` 归一化 `.`/`..`，Unicode NFC 归一化；
5. **realpath 最长存在前缀**：从整条路径往上找到第一个存在的祖先做 `realpathSync`，再把不存在的尾部拼回去。

   这一步解决了三件容易被忽略的事：
   - macOS 的 `/tmp` ↔ `/private/tmp`、`/var` ↔ `/private/var`；
   - `~/link/../../etc/passwd` 这种先穿软链再 `..` 的写法；
   - 创建**尚不存在**的文件（`editor` 新建文件）也能得到正确的父目录真值。
6. 规则里的 pattern 走**同一套**函数（`canonicalizePattern` 只规范化静态前缀），保证比较双方同构；
7. `case_insensitive: "auto"` 在 macOS/Windows 上折叠大小写（APFS 默认不区分大小写）。

### Layer 2：命令可解析性（`src/shell.ts`，已实现）

`run_commands` 的输入可能是 `string`、`string[]`，也可能是结构化的 `{command, args}`（`sdk/packages/core/src/extensions/tools/schemas.ts` 里 `RunCommandsInputUnionSchema` 十种形态）。所以先判断形态，再对字符串做词法/语义分析：

| 处理的东西 | 做法 |
| --- | --- |
| 引号/转义/注释 | 自己实现词法器，`'...'` 内不展开、`"..."` 内展开变量 |
| 变量 | 已知变量直接代值（`$HOME/x` → `/Users/x/x`），未知变量 → `dynamic`，不参与路径判定 |
| `cd` | **按顺序跟踪**，后续命令用新 cwd 解析（`cd /etc && cat passwd` → `/etc/passwd`）；`cd -`、`cd $VAR` → opaque |
| 重定向 | `>` `>>` `<` `2>` `&>` 的目标都是 path subject（`echo x > ~/.ssh/authorized_keys` 能拦住） |
| `sh -c "..."` | 递归解析内层脚本，内层命令才是真正的 subject |
| `$(...)` / 反引号 | 递归解析内部命令（`echo $(cat /etc/passwd)` 也会判定 `cat /etc/passwd`） |
| `sudo` / `env FOO=1` / `nohup` / `time` | 解包，取真正的 program（`sudo rm /etc/x` 里 program = `rm`） |
| glob（`*` `?`） | **自己展开**（有上限 5000 次遍历 / 512 结果），再逐个判定，避免 `rm -rf *` 在敏感目录里蒙混过关 |
| 裸词（不带 `/`） | 只有「该 program 是文件类程序（`cat/cp/rm/...`）」或「cwd 已在 workspace 之外」时才当作路径，减少 `git commit -m fix` 的误报 |
| 无法解析 | `python -c` / `node -e` / `awk 'system()'` / `find -exec` / `xargs` / `eval` / `source` / `pushd` → 进 `opaque[]`，按 `defaults.unanalyzable` 处理 |

### Layer 3：内核真值（未实现，但这是唯一“动态”正确答案）

上面两层都是**近似**。这些绕过在原理上无法靠静态分析封死：

| 绕过手法 | 例子 | 静态能否发现 |
| --- | --- | --- |
| 解释器内联代码 | `python -c "open('/etc/passwd')"` | ❌（只能标 opaque） |
| 构建/脚本执行 | `make`、`npm run build`、`./script.sh` | ❌（脚本内容不在 argv 里） |
| 软链竞态 (TOCTOU) | 判完 `a.txt` 后把它换成指向 `~/.ssh/id_rsa` 的软链 | ❌ |
| 硬链接 | `ln ~/.ssh/id_rsa /workspace/x` 后读 `/workspace/x` | ❌（路径完全合法） |
| `/proc/self/root`、`/dev/fd` | 借内核视图穿越 | 部分（可把 `/proc/**` 直接 deny） |
| 挂载点 | 在 workspace 里 mount 别处 | ❌ |

所以真正想"动态"管控，必须让**内核**在 open 的那一刻检查真实路径：

- macOS：`sandbox-exec -p '(version 1)(deny default)(allow file-read* (subpath "/ws"))'`（SBPL 用同样的 rules 生成，软链会被内核解析，天然抗 TOCTOU）；
- Linux：`bwrap --ro-bind / / --bind /ws /ws` 或 Landlock（`landlock-restrict`）；
- 通用：把 Cline 跑在容器/Dev Container 里，只挂载允许的目录。

建议的落地顺序：**Layer 1+2 做“日常摩擦与审计”**（本仓库已实现），**对高危仓库再套 Layer 3 沙箱**。如果要做 Layer 3，实现位置不是在插件里改执行器，而是在宿主侧包一层 `run_commands` 执行器（或直接给容器加挂载白名单）——插件无法替换内置执行器，这一点要有心理预期。

### Layer 2.5：脚本内容扫描（`src/scan.ts`）

命令行里没有路径时，路径就藏在**要执行的文件**里。所以拿到"这条命令会执行哪些文件"之后，插件会把它们读出来扫一遍：

1. `src/extract.ts` 收集 `scriptPaths`：`python x.py` / `node a.js` / `sh deploy.sh` / `bash run` 里的脚本文件（顺带支持 `TARGET=/path python x.py` 这种把路径塞进环境变量的写法）；
2. `src/decide.ts#deriveNeedles` 从所有 `deny`/`ask` 的 path 规则里抽出字面片段，例如
   `/Users/x/.ssh/test_rsa` → `["/Users/x/.ssh/test_rsa", ".ssh/test_rsa", "test_rsa"]`，`**/.env` → `[".env"]`；
3. 扫描每个文件（≤256KB，跟随 1–2 层本地 import / 裸模块名 / 子进程引用）：
   - 命中受保护片段 **且** 含写/删或代码执行 API（`os.remove`、`shutil.*`、`tarfile`/`zipfile`、`*Sync`、`open(...,"w")`、`exec(`/`eval(`、`rm -rf`…）→ **deny**；
   - 命中片段 **且** 含动态构造（`os.environ`、`chr()`、base64、`fromhex`、`[::-1]`、`glob`/`listdir`、`eval`…）→ **deny**；
   - 没命中片段，但"破坏性 API + 动态构造"同时存在 → `deny_destructive_scripts: true` 时 **deny**（内联代码用同一判据）；
   - 读不到（不存在/无权限/超大/编译产物 `.pyc`/`.class`）→ 按 `on_unreadable_script` / `deny_unscanned_execution`（默认 **deny**）。

实测（`test/script-scan.test.ts` + `scripts/verify-policy.ts`）：

| 调用 | 判定 | 命中的规则 |
| --- | --- | --- |
| `python evil.py`（内容 `os.remove("<key>")`） | **deny** | `script-scan` |
| `sh deploy.sh`（内容含 `rm -f <key>`） | **deny** | `script-scan` |
| `TARGET=<key> python evil.py` | **deny** | 环境变量赋值被当作路径 subject |
| `python missing.py` | **deny** | `script-unreadable`（fail-closed） |
| `python ok.py`（`print("hi")`） | allow/ask | 无命中 |
| `python -c 'os.remove("<key>")'` | **deny** | `uninspectable`（需 `deny_uninspectable: true`） |
| `find . -exec rm {} +` / `xargs rm` | **deny** | `uninspectable` |

**残余风险（必须知道）**：脚本先 `import` 一个**编译产物/二进制/远程下载的模块**，或用完全不可追踪的数据来源（stdin、网络、`pickle`）拼出路径，静态扫描就看不见了。
彻底封住只能靠 `deny_uninspectable` + `deny_deep_commands`（把这类执行整体拒掉）或 Layer 3 内核沙箱。

### “检查的就是执行的”（可选）

`rewrite_paths: true` 时，`editor` 调用会把入参 `path` 改写成 realpath 后再执行（`AgentBeforeToolResult.input`），消除“检查 A、执行 B”的歧义。文件类工具可以做这种改写；**shell 命令不能安全改写**，所以只能靠 Layer 3。

---

## 4. user 维度

| 来源 | 字段 | 可信度 |
| --- | --- | --- |
| 插件 `ctx.user` | `email` / `distinctId` / `organizationId` | 宿主注入，模型不可伪造 |
| 文件 hook payload | `userId`（VS Code = distinctId） | 同上，但没有 email |
| `process.env.USER` | OS 账号 | 可信但粒度粗（同机共账号无法区分） |
| `CLINE_PERMISSION_GUARD_USER_EMAIL` | 手工覆盖 email | 仅用于本地测试/hook 场景 |

规则里 `user: ["alice@corp.com"]` 会同时匹配上述所有可用值，任一个 glob 命中即算命中；`user: ["*"]` 表示不限用户。**注意**：在单机 CLI 场景，user 维度实际等价于"这台机器是谁在用"，真正的多用户隔离需要 hub/connectors 那种由宿主注入身份的部署形态。

---

## 5. VS Code / JetBrains：用文件 hook 接同一套策略

```bash
cp src/hook.ts ~/.cline/hooks/PreToolUse.ts
chmod +x ~/.cline/hooks/PreToolUse.ts     # 需要有 bun；也可改 shebang 为 node + 先编译
```

扩展会把事件 JSON 打到 stdin（`apps/vscode/src/core/hooks/hook-factory.ts`），字段：

```jsonc
{ "hookName": "PreToolUse", "taskId": "...", "userId": "...", "workspaceRoots": ["/ws"],
  "preToolUse": { "toolName": "run_commands", "parameters": { "commands": "cat .env" } } }
```

`parameters` 的值都被 `String()` 化了，所以 `hook.ts` 里 `rehydrateParameters()` 会尝试把 JSON 字符串还原成对象（否则 `files` 会变成一个字符串，抽不出路径）。

输出与 SDK 的差异（`apps/vscode/src/sdk/hooks-adapter.ts:102`，`mapStopControl`）：

| 决策 | 输出 | 实际效果 |
| --- | --- | --- |
| deny | `{ "cancel": true, "errorMessage": "..." }` | `stop: true` → **整个任务中止**（比 SDK 的 skip 更重） |
| ask | `{}` | 保持扩展默认行为（默认就是弹审批；若用户开了 auto-approve 则无法强制弹） |
| allow | `{}` | 同上，文件 hook 无法强制自动批准 |

也就是说：**VS Code 里 "allow" 无法由插件代劳，"deny" 会比 CLI 更粗暴**。这是宿主能力差异，不是实现取舍。

手动验证：

```bash
echo '{"hookName":"PreToolUse","workspaceRoots":["/ws"],"preToolUse":{"toolName":"read_files","parameters":{"files":"[{\"path\":\"/Users/me/.ssh/id_rsa\"}]"}}}' \
  | bun src/hook.ts --explain
```

---

## 6. 已知限制（明确写在这里，避免误判为“绝对安全”）

1. **不是内核级隔离**。Layer 1+2 是"提高攻击成本 + 留痕"，不是"证明不可能越界"。需要强保证请上 Layer 3。
2. **多 session 同进程**（Kanban / hub 并行会话）：`beforeTool` 的上下文里没有 workspace / identity，插件只在 `setup()` 时见过它们。现在的策略是"**只补不覆盖**"：
   - `workspaceRoot` 取最近一次**带 `rootPath`** 的 setup（子 agent / teammate 的稀薄 ctx 不会把它打回 `process.cwd()`）；
   - `identity` 取最近一次**非空**值（同样不会被子 agent 的空 ctx 清掉）。

   仍然存在：同进程里**不同 workspace** 的两个会话并行时，后 setup 的 workspace 会生效（相对路径可能按错的目录解析）。单会话 CLI / 单窗口 VS Code 无影响；要严格隔离用文件 hook（每个事件都带 `workspaceRoots`），或一个进程一个 workspace。
3. **VS Code 的 `deny` 会中止整个任务**（`stop: true`），不是只跳过这一次工具调用；`allow` 也无法强制自动批准。
4. **`user` 的粒度依赖宿主**：CLI 场景基本等于 OS 账号，没有 email。
5. **`command` 正则作用在重建出来的命令行**（引号被规范化），不是原始字节；写正则时按"空格分隔的 argv"想。
6. **glob 展开有上限**（5000 次遍历 / 512 结果），超大目录里 `**` 可能展开不全 → 展开不全的部分不会产生 subject；关键目录建议直接写前缀规则（`**/secrets/**`）。
7. **MCP / 第三方工具的入参是猜的**：靠 `path/files/command/...` 这类键名做通用抽取，抽不到就退化成 tool 级规则。
8. **静态分析有边界，而且这些边界写进了测试**：`test/attack-drill.test.ts` 里 49 条绕过手法全部拦下，
   另有 3 条"记录现状"的断言（交互式 `python`、`python -m <site-packages 模块>`、纯计算构造路径且无写删 API）。
   完整攻防记录见 `GUIDE.md` §6.1；另外 `attack-paths` / `attack-shell` / `attack-scan` 三个文件共 136 条
   攻防用例（含 12 类已修绕过与 3 条"安全侧取舍"的误报）。
9. **策略不能按 agent 角色区分**：子 agent / teammate 与主 agent 走同一套规则，写不出"子 agent 不许删文件"。
   审计里有 `session.agentId` / `parentAgentId` / `agentRole`，可以事后追责，但不能事前区分。
10. **后台通道只做一次性判定**：`start_background_command` 是 `detached` 子进程，守卫只在**启动那一刻**按命令判；
    之后它在后台写什么、访问什么，静态策略看不到（要兜住得靠沙箱/容器）。
11. **没有 `path: "*"` 兜底组时，内容扫描不生效**：档位要"进 play"才会用 `apis` 白名单判脚本内容；
    策略只写几条精确路径时，命令自己不带路径 → 没有档位 → 退回 v3 的 needle 判据（覆盖不到 `**/id_rsa` 这类通配规则）。

---

## 7. Cline Desktop：插件和策略放在哪里

Cline Desktop 和 CLI 共用同一套 `@cline/core` 插件发现逻辑，发现顺序（来自 `sdk/packages/shared/src/storage/paths.ts:412`，本机实测输出）：

```
<workspace>/.cline/plugins        ← 项目级（优先级最高，跟着仓库走）
$CLINE_DIR/plugins                ← 默认 ~/.cline/plugins（全局）
~/Documents/Cline/Plugins         ← 文档目录
```

本机实测（`discoverPluginModulePaths` 直接跑 Cline 自己的函数）：

```
search paths: [ "/tmp/demo-ws/.cline/plugins",
                "~/.cline/plugins",
                "~/Documents/Cline/Plugins" ]
discovered:   [ "~/.cline/plugins/_installed/local/
                 cline-permission-guard-97c016e7aaf5/package/src/plugin.ts" ]
```

**所以放在哪里（三种，任选一种，不要重复放）**：

| 方式 | 路径 | 适合 |
| --- | --- | --- |
| ① `cline plugin install`（**推荐，已在本机装好**） | `~/.cline/plugins/_installed/local/cline-permission-guard-<hash>/package/src/plugin.ts` | 想一条命令搞定、跟随 CLI |
| ② 手动拷贝（脚本） | `~/.cline/plugins/cline-permission-guard/` | 想直接改源码调试 |
| ③ 项目级 | `<你的仓库>/.cline/plugins/cline-permission-guard/` | 只让某个项目生效 |

```bash
# ① 官方安装（CLI 管理的目录，Desktop 同样会加载）
cline plugin install --force ~/cline-permission-guard

# ② 脚本安装（真拷贝，不是软链）
bash scripts/install-desktop.sh
```

⚠️ **不要用软链接**：`discoverPluginModulePaths()` 用 `Dirent.isFile()/isDirectory()` 判断，
symlink 两者都是 `false`，会被直接跳过。所以必须**拷贝真实文件**。

⚠️ **不要同时用 ①②③**，否则同一策略会被加载两次（deny/ask 结果相同，但审计日志会重复）。

⚠️ **更新代码时 `--force` 不可靠**：`cline plugin install --force` 不会覆盖已改动的文件，
需要先 `cline plugin uninstall cline-permission-guard` 再 install（或用 ② 的 rsync 脚本，它会 `--delete`）。

**策略文件**（Desktop 会自己读，与 CLI 共用）：

```
~/.cline/permission-policy.json              ← 全局（推荐）
<你的仓库>/.cline/permission-policy.json      ← 项目级，优先
```

设置了 `CLINE_DIR` 时自动跟随（`$CLINE_DIR/permission-policy.json`、`$CLINE_DIR/plugins`）。

**Desktop 特有的三个技术点**（都已适配）：

1. 插件跑在独立 sandbox 子进程里（`Cline.app/Contents/Resources/bin/desktop-backend/plugin-runtime/`），
   hook 结果通过 IPC **JSON 序列化**回主进程，所以 `{skip}` / `{policy:{autoApprove}}` / `{input}` 全部保留。
2. `.ts` 不需要预编译：sandbox bootstrap 内置 Babel + TypeScript preset 现场转译。
3. **hook 超时默认 3000ms**（`plugin-sandbox.ts:267`）。本插件的路径分析全部是内存计算 + 有上限的 glob 展开，
   正常在 10ms 内；插件内部任何异常都会被 catch 成 `ask`（不会拖垮整个 run）。

**验证是否生效**：

```bash
# 1) 看 Cline 自己会加载哪个文件
cd ~/cline && bun -e "const m=await import('./sdk/packages/shared/src/storage/paths.ts');console.log(m.discoverPluginModulePaths(process.env.HOME+'/.cline/plugins'))"

# 2) 写策略：推荐直接用本机实配（把里面的 /Users/… 换成自己的路径）
cp examples/permission-policy.machine.json ~/.cline/permission-policy.json
#    或者用逐键注释模板：cp examples/permission-policy.json ~/.cline/permission-policy.json
#    之后重启 Desktop，再让它读 ~/.ssh/id_rsa —— 应当被 deny

# 3) 看审计
tail -f ~/.cline/permission-audit.jsonl
```

---

## 8. 安装与验证

> **开发期别装到本机**：`bun test` / `bun scripts/smoke.ts` /
> `CLINE_PERMISSION_GUARD_CONFIG=examples/permission-policy.json bun scripts/verify-policy.ts`
> 都在进程内完成，不需要安装、不需要 Cline。只有验证"宿主真的拦/放"时才
> `bun run self-test` → 重启 Desktop → 验完 `bun run uninstall`（详见 `GUIDE.md` §11）。

```bash
cd ~/cline-permission-guard

# 1) 单测（472 个用例：路径 / glob / shell / 路径抽取 / 脚本扫描 / 判定 / 配置 / hook / 攻防 / 档位 / 档位覆盖率 / background-terminal / 子 agent）
bun test
bun test test/paths.test.ts          # 只看 path 相关
bun test test/extract-paths.test.ts  # 只看各工具的路径抽取
bun test test/script-scan.test.ts    # 只看脚本内容扫描
bun test test/background-terminal.test.ts  # 只看 background-terminal 适配（通道/cwd/job 目录）
bun test test/subagent.test.ts       # 只看子 agent：setup 重入 / 审计归属 / spawn_agent 入参
bun test test/agent-team.test.ts     # 只看 agent team：teammate 判定 / 审计归属 / team_* 入参
bun test test/channel-parity.test.ts # 只看通道等价性：run_commands ⇄ start_background_command
bun test test/attack-drill.test.ts   # 只看 49 条攻防演练样本
bun test test/attack-paths.test.ts   # 路径层攻防（软链+`..` / 大小写 / NFC / glob / 批量入参）
bun test test/attack-shell.test.ts   # 命令层攻防（分隔符 / 包装器 / 重定向 / 内联代码 / 参数顺序）
bun test test/attack-scan.test.ts    # 内容扫描攻防（动态取属性 / 方括号 / Deno / import 闭包 / 路径拼接）
bun test test/level-semantics.test.ts  # 档位语义：别名 / truncate 归写 / 跨档位脚本 / 多路径命令配对

# 2) 打印插件在每个样例工具调用上的返回值（不需要模型，不需要联网）
bun scripts/smoke.ts

# 2b) 用你当前的真实策略跑一遍固定场景，看每条命令会被怎么判
bun scripts/verify-policy.ts

# 3) 装进 Cline（Desktop / CLI / Kanban 都生效）
cline plugin install --force ~/cline-permission-guard
#   或：bash scripts/install-desktop.sh
#   → ~/.cline/plugins/_installed/local/cline-permission-guard-<hash>

# 4) 写策略，然后重启 Desktop / 继续用 cline
cp examples/permission-policy.machine.json ~/.cline/permission-policy.json   # 本机实配（推荐）
#   或：cp examples/permission-policy.json ~/.cline/permission-policy.json  # 逐键注释模板
```

配置文件改动**无需重启**：每次工具调用前用 `mtime+size` 检测变化并热加载。

策略写错（JSON 语法错 / 未知 decision）→ 默认 `on_config_error: deny_all`，所有工具直接 deny 并在审计日志里写明原因，不会"静默放行"。

审计样例（`~/.cline/permission-audit.jsonl`）：

```json
{"ts":"2026-01-12T09:41:02.881Z","tool":"run_commands","decision":"deny","rule":"deny-credentials",
 "reason":"credentials are off limits",
 "subject":[{"what":"cmd:cat /Users/me/.ssh/id_rsa -> /Users/me/.ssh/id_rsa","decision":"deny","rule":"deny-credentials"}],
 "identity":{"email":"alice@corp.com","osUser":"xiaojing"},"session":{"conversationId":"conv-1"}}
```

---

## 9. 目录

```
cline-permission-guard/
├── package.json                     # cline.plugins 清单，capabilities: ["hooks"]
├── README.md                        # 本文（设计文档）
├── examples/permission-policy.json  # 逐键注释模板（每个键上面一行 "// ▸" 注释）
├── examples/permission-policy.machine.json  # 本机实配（推荐起点：macOS 布局 + rules + 兜底组）
├── scripts/smoke.ts                 # 插件层冒烟测试
├── scripts/check.ts                 # 自检：环境/插件发现/策略/样例判定
├── scripts/verify-policy.ts         # 用当前真实策略跑固定场景
├── scripts/install-desktop.sh       # 装到 ~/.cline/plugins（Cline Desktop）
├── src/
│   ├── plugin.ts   hook.ts          # 两个入口
│   ├── guard.ts    audit.ts         # 门面 + 审计
│   ├── config.ts   decide.ts        # 配置 / 判定
│   ├── scan.ts                      # 脚本内容扫描（Layer 2.5）
│   ├── extract.ts  paths.ts  glob.ts
│   └── shell.ts    shell-tokenizer.ts
└── test/
    ├── paths.test.ts                # 路径展开/规范化/软链/NFC/glob（23 例）
    ├── extract-paths.test.ts        # 各工具的路径抽取 + 端到端（18 例）
    ├── script-scan.test.ts          # 脚本内容扫描 / uninspectable（14 例）
    ├── attack-drill.test.ts         # 攻防演练：脚本内容层 49 条样本
    ├── attack-paths.test.ts         # 路径层攻防：软链+`..` / 大小写 / NFC / glob / 批量入参（40 例）
    ├── attack-shell.test.ts         # 命令层攻防：分隔符 / 包装器 / 重定向 / 内联代码（25 例）
    ├── attack-scan.test.ts          # 内容扫描攻防：动态取属性 / import 闭包 / 路径拼接（71 例）
    ├── background-terminal.test.ts  # 官方插件适配：start=通道 / get=读 / delete=写（16 例）
    ├── subagent.test.ts             # 子 agent：setup 重入 / 审计归属 / spawn_agent 入参（10 例）
    ├── agent-team.test.ts           # agent team：teammate 判定 / 审计归属 / team_* 入参（8 例）
    ├── channel-parity.test.ts       # 通道等价性：run_commands ⇄ start_background_command（6 例 / 41 命令 × 3 策略）
    ├── readonly-path.test.ts        # 单文件只读策略：v3 与 v4 两种写法（10 例）
    ├── level-semantics.test.ts      # 档位语义：别名 / truncate 归写 / 跨档位脚本 / 多路径命令 / sandbox / 重命名 / read_only 跑脚本 / ask_approve / make 防绕过（42 例）
    ├── levels.test.ts               # 四档定义 + 阶梯/覆盖
    ├── levels-coverage.test.ts      # 档位覆盖率（命令/API/工具语料）+ example 同步
    ├── engine.test.ts               # shell 词法/语义
    ├── decide.test.ts               # 判定与合并
    ├── config.test.ts               # 配置加载 + hook 输出
    ├── config-format.test.ts        # 新旧配置格式 + 两个维度的隔离
    ├── confirm.test.ts              # ask_approve 原生确认框（macOS/Linux/Windows 解析）+ CONFIRM=host 回退（9 例）
    └── helpers.ts
```



