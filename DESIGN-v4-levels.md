# 设计提案：v4「档位制」权限模型

> 状态：**Phase 1 + Phase 2 已实现**。
> Phase 1：`levels` + `paths[].level` + I1–I4 校验 + 迁移脚本。
> Phase 2：脚本内容按档位的 `apis` 白名单判定（read / write / delete 类别；`opaque` 构造一律拒）。
> 起因：v3 的 `paths[].shell_commands/cline_tools` 能表达任意 allow/ask/deny 组合，但
> ① 每个 path 都要重复抄一份命令/工具列表；② 档位语义不明确，`ask` 会让"只读"变成"可写"。

---

## 0. 三条不变量（先定死，其余都从这里推）

| # | 不变量 | 原因 |
|---|---|---|
| I1 | 四个内置档位**默认只产出 allow / deny**，永不 ask；唯一显式口子：path 组写 `"ask_approve": true`（默认关，该组的 deny 降级为 ask） | `ask` + 用户同意 = 权限扩增，档位保证失效 |
| I2 | 档位是**全覆盖**的：没列进 allow 的一律 deny（fail-closed） | 否则会掉到 `defaults.decision`，等于留后门 |
| I3 | `unanalyzable` 在同一档位内也强制 deny（该组 `ask_approve: true` 时降为 ask） | 同上：不能从"看不见"变成"问一下→放行" |
| I4 | **`write` 不含 `delete`**：四档是严格阶梯，`rm`/`mv`/`truncate`/`shred` 只在 `delete` 档 | 用户确认："可写"= `write_no_delete` |

`ask` 只允许出现在 **custom 档**、**全局 defaults**（未命中的调用）和 **path 组的 `ask_approve: true`**（v4.1 新增，默认关），且必须显式写。

### v4.1：`paths[].ask_approve`（把 deny 改成 ask 的口子）

- 配置：`paths[]` 组条目上多一个可选字段 `"ask_approve": true`（布尔；默认不写 = deny；写成别的类型 → 加载期报错）。
- 语义：**该组**产生的 deny 降级为 ask（Cline 弹审批）；不涉及该组的 deny 不受影响；
  同时命中"开了的组"和"没开的组" → 仍 deny（`deny > ask > allow`，ask 不能穿透别的组）。
- 覆盖范围（该次调用涉及该组时）：该组 shell/tool 规律拒绝；guard 层违规
  `<level>.api` / `<level>.redirect` / `deep-command` / `uninspectable` / `unscanned-binary` /
  `unlisted-script` / `script-*`；`apply_patch` Delete/Move 与 `deleteLogs` 的
  `patch-needs-delete-level`（仅当所有冒犯路径都属该组）；档位内 `unanalyzable`（I3 出口）。
- 实现：`normalizePathGroups` 把 `askApprove: true` 挂到该组展开出的每条规则；`decide()` 里
  `hit.decision === "deny" && hit.askApprove` → `ask`，`Violation.askApprove` 的 deny 同样先转 ask 再参与
  "最严胜出"；`guard.ts` 判断本次调用是否涉及 `ask_approve` 组（路径 / 命令主体 / 脚本内容提到的路径）。
- 宿主落地：`DecisionResult.askApprove` 标记这类 ask；plugin / hook 据此由 guard 自己弹**原生确认框**
  （macOS osascript / Windows PowerShell / Linux zenity），允许=放行本次、拒绝/超时（默认 300s）=skip；
  弹不出框时 plugin 回退宿主 `autoApprove:false` 审批、hook fail-closed cancel。
- 防绕过：`make clean` 的 `rm -rf` 在 Makefile recipe 里 → `src/makefile.ts` 解析 Makefile 的 target/recipe，
  只扫被请求 target（含 prerequisites 递归）；recipe 的 `rm` 按档位/`ask_approve` 判，`$(VAR)` 抹占位符、
  `$(shell …)` 保留按 opaque 判，归因不到路径时按命令主体命中的档位判。
- 原因：用户要求保留"默认 deny"的同时开一个**显式、按组**的升级口子（如 `write_no_delete + ask_approve`：
  写仍 allow，删/移时弹审批而不是直接拒）；并补上 `make`+Makefile 的绕过。

---

## 1. 配置形态

```jsonc
{
  "version": 4,

  // ① 档位定义：整个文件里只写一次，可读可审、可改（不是硬编码在引擎里）
  "levels": {
    "no_read":   { "description": "不可读", "...": "见 §2" },
    "read_only": { "description": "只读",   "...": "见 §2" },
    "write":     { "description": "可写",   "...": "见 §2" },
    "delete":    { "description": "可删",   "...": "见 §2" },
    "custom":    { "allow_ask": true, "description": "自定义（唯一允许 ask 的档）" }
  },

  // ② path 只引用档位，不再抄列表
  "paths": [
    { "path": "~/.ssh/**",       "level": "no_read"   },
    { "path": "~/.ssh/test_rsa", "level": "read_only", "note": "测试私钥：只读" },
    { "path": "~/work/**",       "level": "write"     },
    { "path": "/tmp/scratch/**", "level": "delete"    },

    // custom 档：仍然用现在的写法（allow/ask/deny 任意组合）
    { "path": "**/prod/**", "level": "custom",
      "shell_commands": [{ "match": "*", "decision": "ask" }],
      "cline_tools":    [{ "match": "*", "decision": "ask" }] }
  ]
}
```

要点：
- `level` 与 `shell_commands`/`cline_tools` **互斥**（同一组不能两种写法混用，加载期报错）。
- `no/read_only/write/delete` 四档由 `levels` 里的定义决定；用户可以改这些列表（改的是"我理解的只读"），
  但**不能在里面写 ask**（校验器拒绝）。
- `custom` 档没有隐含语义，就是 v3 的写法。

---

## 2. 四个内置档位的默认定义（示意）

每个档位三段：`shell_commands`（run_commands）、`cline_tools`（read_files/editor/apply_patch/mcp_*）、
`apis`（脚本内容里允许出现的 API —— 这是新增的第三段，见 §3）。

| 档位 | shell_commands.allow | cline_tools.allow | apis.allow（脚本里允许） |
|---|---|---|---|
| `no_read` | `[]`（全 deny） | `[]` | `[]` |
| `read_only` | `cat head tail less more stat ls wc file diff sha256sum md5 xxd od grep rg jq` | `read_files` | 只读 API：`open(r/rb)`、`Path.read_text/read_bytes`、`os.listdir`、`glob`、`stat` |
| `write` | read_only ∪ `cp tee mkdir touch install patch sed -i` ∪ `tar -c/-x`、`zip`、`unzip`（**不含** `rm/mv/truncate/shred`） | `read_files editor apply_patch(Update/Add)` | read_only ∪ 写 API：`open(w/a/x)`、`Path.write_text`、`shutil.copy*`、`os.makedirs` |
| `delete` | write ∪ `rm unlink rmdir mv shred truncate dd` ∪ `tar --delete`、`zip -d` | 同 write ∪ `apply_patch(Delete/Move)` | write ∪ 删 API：`os.remove/unlink/rmdir`、`shutil.rmtree`、`Path.unlink`、`fs.rm*` |

⚠️ 具体清单需要你确认（尤其 `write` 是否包含 `mv`、`delete` 是否包含 `chmod/chown`）。

---

## 3. 「apis」这一段是新东西（也是最难的部分）

现状：`src/scan.ts` 里 `DESTRUCTIVE` / `DYNAMIC` 是**全局常量**，只用来做
"提及受保护路径 + 有写删/socket" 的布尔判断，不区分"这个路径是只读还是可写"。

档位制要求：**同一个脚本，对 A 路径（只读）是违规，对 B 路径（可写）是合法**。所以扫描要带"档位上下文"：

```
guard 侧：
  1. 从 extraction 拿到本次调用涉及的所有 path subject
  2. 反查每个 path 命中的规则所属 level
  3. 对每个 level（取最严：no_read < read_only < write < delete）跑一遍内容扫描
  4. 扫描时把 level.apis 传进去：命中 deny 列表（或不在 allow 列表里）→ violation `<group>.api`
```

`scan.ts` 需要新增：
- `ScanOptions.apiPolicy?: { allow: RegExp[]; deny: RegExp[] }`
- `apis` 用「正则字符串」写在配置里（`"open:(w|a|x)"`），加载时编译；也用 `path` 那样的 `~` 展开不需要。
- 判定顺序：`deny` 优先 → 不在 `allow` 里也算违规（I2）。

代价：`apis` 天然不如 shell 命令那么可穷举（Python 生态写文件的路径有十几种）。两个选择：
- **A（推荐）白名单**：只允许列表里的 API，其余一律拒 → 安全，但容易误拒，需要用户加白名单；
- **B 黑名单**：只拒列表里的 → 好用，但漏一个就开门。

---

## 4. 引擎改动清单

| 文件 | 改动 | 规模 |
|---|---|---|
| `src/types.ts` | 新增 `Level`、`ApiPolicy`；`Rule` 加 `level?: string` | S |
| `src/config.ts` | 解析 `levels`；`paths[].level` 展开成规则（allow 列表 + 兜底 deny）；互斥校验；禁 ask 校验 | L |
| `src/decide.ts` | 规则已能表达（不用改判定）；新增 `levelOfPath()` 反查 | S |
| `src/scan.ts` | `apiPolicy` 选项 + 违规产出（`deny` 命中 / 不在 `allow`） | M |
| `src/guard.ts` | 收集 level、按 level 跑扫描、`unanalyzable` 强制 deny（I3） | M |
| `src/hook.ts` | 同上（共用 guard） | S |
| `scripts/migrate-policy.ts` | v3 → v4 自动映射（见 §5） | M |
| `scripts/validate-policy.ts` | 校验档位不变量（I1/I2/I3） | S |
| 文档 + 测试 | GUIDE §4 重写、§7 配方、v4 迁移说明；新增 `levels.test.ts` | M |

保守估计：**配置层（不含 apis 判定）≈ 半天**；**apis 判定 ≈ 1 天**（含误拒调优）。

---

## 5. v3 → v4 自动迁移映射

| v3 组的形态 | 推测的档位 | 备注 |
|---|---|---|
| 全部 `deny`、无 allow | `no_read` | 例如 `credentials`、`git-hooks` |
| allow 列表 + 兜底 deny，且列表里只有读命令/`read_files` | `read_only` | 例如 `test-key`、`ssh-dir-listing` |
| allow 列表里有写命令（`cp/tee` 等） | `write` | |
| 全部 `allow` | `delete` | 例如 `guard-repo-allow`、`my-project` |
| 任何条目是 `ask` | `custom` | 保留原样，不猜 |

迁移脚本输出「组 → 档位」对照表，必须人工确认后再 `--write`。

---

## 6. 取舍（要先说清楚）

**好处**
1. 一个 path 一行，档位语义自解释，配置从 200 行降到 ~30 行；
2. 档位里没有 `ask` ⇒ "只读"真的只读，不会因为点了一次同意就变可写；
3. 列表集中在 `levels`，审计/评审只需看一处；团队可以共享同一份档位定义。

**代价 / 风险**
1. **误拒会变多**：没有 ask 兜底，正常但未列出的命令会被直接拒（换配置才能过）——这是 I1 的必然代价；
2. `apis` 白名单维护成本高，且静态分析本来就有盲区（会漏，也会误）；
3. 档位太粗：想表达"shell 只读但 MCP 工具可写"就不行，只能退 custom；
4. 迁移有猜的成分（§5），必须人工过一遍。

---

## 7. 已确认 / 待确认

**已确认（2026-12-05）**：`write` = 可写**不可删**（用户原话："可写就是 write_no_delete"）；
不设 `list_only`（列目录算 read）；`mv` = delete；`chmod 000` = write；`tar`/`zip` **进档**；
解释器按脚本内容判，`apis` 做成**每档可配置的 API / 正则列表**。

**待确认**：见 `LEVELS-checklists.md` §5.1 的 A1–A5 / B1–B8 / C1–C8（每条都给了推荐）。

---

## 8. 建议的实施顺序（每步都可独立上线）

1. **Phase 1｜配置层**：`levels` + `paths[].level` + 互斥/禁 ask 校验 + v3→v4 迁移脚本 + 文档。
   （引擎判定逻辑完全不变，只是"档位展开成规则"。）
2. **Phase 2｜apis 判定**：`scan.ts` 加 `apiPolicy`、guard 按 level 跑扫描、新增 `<group>.api` 违规。
3. **Phase 3｜收口**：`unanalyzable` 强制 deny（I3）、`ask` 只留给 custom、把 live 策略迁到 v4。
