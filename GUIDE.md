# cline-permission-guard 使用手册

> 一句话：给 Cline（Desktop / CLI / Kanban）装一个**按 path + 命令决定 allow / ask / deny** 的守卫，
> 并让它**读得懂脚本内容**，从而挡住"把危险操作藏进文件里"的绕过。

> 网页版：[`GUIDE.html`](./GUIDE.html)（单文件、内嵌样式、自动目录）。
> 本文是唯一事实来源，改完执行 `bun scripts/build-doc.ts` 重新生成 HTML。

---

## 0. 它到底能挡住什么

| 你想防的事 | 它怎么挡 |
|---|---|
| 模型读/删你的私钥、`.env`、云凭据 | `path` 规则直接 deny |
| 模型改系统目录（`/etc`、`/usr`） | 同上 |
| 模型偷偷把 `rm -rf ~/.ssh` 写进 `evil.py` 再执行 | **内容扫描**：先读到"要执行哪个文件"，再扫文件内容 |
| 模型先写脚本、再写一个脚本去调它（两段式/跨语言） | **传递闭包**：顺着 `import` / `subprocess` 往下追 2 层 |
| 模型把路径拆成 `"/Users/x" + "/.ss" + "h/key"` | **混淆识别**：字面量拼接 = 动态构造 → deny |
| 模型从 `keys.txt` 读路径再删 | **数据来源识别**：`.read_text()` 等 + 写删 API → deny |
| 模型用 `make` / `npm run` / 编译产物间接执行 | `deny_deep_commands` / `deny_unscanned_execution` |
| 模型在 `.git/hooks` 里埋代码，等你 commit | `path` 规则 deny `.git/hooks/**` |

它**不是**内核级沙箱（这一点在后面第 9 节说清楚）。

---

## 1. 五分钟上手

```bash
# ① 安装（装到 ~/.cline/plugins，Desktop/CLI 共用）
cline plugin install ~/cline-permission-guard

# ② 写策略（全局，CLI 与 Desktop 都读这一份）
cp ~/cline-permission-guard/examples/permission-policy.json ~/.cline/permission-policy.json
#   ↑ v4 档位版（推荐）：path 只写档位名，命令/工具/API 清单集中在 levels 里

# ③ 重启 Cline Desktop（插件代码只在启动时加载；策略改动是热生效的）
```

日常三个命令：

```bash
bun scripts/check.ts          # 自检：环境 / 插件是否被发现 / 策略是否解析成功
bun scripts/verify-policy.ts  # 拿你当前真实策略跑一遍固定场景，看每条命令会被怎么判
tail -f ~/.cline/permission-audit.jsonl   # 审计：每次判定一条 JSON
```

> **不知道每个键是什么？** `examples/permission-policy.json` 是逐键注释版：每个键、每个取值旁边都有
> 一个 `"// 键名"` 说明（JSON 没有注释语法，这些键引擎会忽略）。想干净一点就把 `"// …"` 全删掉，行为不变。

---

## 2. 它是怎么工作的（一张图看懂）

```
模型发起一次工具调用（read_files / editor / run_commands / mcp_xxx …）
        │
        ▼
① 抽取「主体」：这次调用真正碰了哪些 path、跑了哪些命令
        │
        ▼
② 依次过错 7 道门（任意一道 deny 就是 deny，取最严）
        │
        ▼
③ 结果 = deny > ask > allow
        │
        ├─ deny  → { skip: true }       命令不执行，理由回给模型
        ├─ ask   → 弹窗让你决定
        └─ allow → 直接执行（策略里 allow_auto_approve 时）
```

七道门，按执行顺序：

| # | 门 | 谁开的 | 挡什么 |
|---|---|---|---|
| 1 | **path/命令规则**（`paths`） | 你配置 | 私钥、系统目录、策略文件、git hooks… |
| 2 | **无法静态分析**（`deny_uninspectable`） | 开关 | `python -c`、`xargs`、`find -exec`、`eval`、动态 `sh -c` |
| 3 | **内联代码扫描** | `scan_scripts` | 第 2 门豁免的 `-c/-e` 代码，以及 `<<EOF … EOF` / `<<< "…"` 这些"喂给解释器 stdin"的文本，照样扫 |
| 4 | **deep 命令**（`deny_deep_commands`） | 开关 + 白名单 | `make`、`npm run`、`docker`、`git push`… |
| 5 | **执行体识别** | `deny_unscanned_execution` | 直接按路径跑二进制/编译产物 |
| 6 | **内容扫描** | `scan_scripts` | 要执行的脚本/构建文件里的路径与写删操作 |
| 7 | **合并裁决** | 内建 | 所有主体的判定取最严，再交给 Cline |

第 6 道门是核心，它做四件事：

1. **字面量匹配（needle）** — 从你的 `deny/ask` 路径规则里抽出路径片段；
2. **把内容里的路径当真** — 脚本里出现的 `"/Users/x/.ssh/x.pem"` 会 canonicalize 后按**真实路径规则**再判一次（所以 glob 规则 `**/*.pem` 也能生效）；
3. **传递闭包** — `subprocess.run(["python","x.py"])`、`import ./lib` 会跟下去（≤2 层 / ≤16 文件 / 单文件 ≤256KB）；
4. **写删 API + 动态构造** — `os.remove`/`Files.delete`/`ProcessBuilder`/`child_process`…；`os.environ`/`sys.argv`/`.read_text()`/`"a"+"b"`/base64 → 判为"看不透"。

---

## 3. 配置文件总览（`~/.cline/permission-policy.json`）

加载顺序（同时存在时**都加载**，越靠下优先级越高）：

```
$CLINE_PERMISSION_GUARD_CONFIG            （显式指定，测试用）
$CLINE_DIR/permission-policy.json          （默认 ~/.cline/permission-policy.json）
<你的仓库>/.cline/permission-policy.json    （项目级，优先）
```

### 3.1 基础开关（默认值 → 你当前值）

| 键 | 类型 | 默认 | 你现在 | 作用 |
|---|---|---|---|---|
| `defaults.decision` | `allow\|ask\|deny` | `ask` | `ask` | 所有规则都没命中时怎么办 |
| `defaults.unanalyzable` | 同上 | `ask` | `ask` | 无法静态分析、且没开 `deny_uninspectable` 时的判定 |
| `defaults.case_insensitive` | `bool\|"auto"` | `auto` | `auto` | `auto` = macOS/Windows 上忽略大小写 |
| `allow_auto_approve` | `bool` | `true` | `true` | `true`：`allow` 直接执行不弹窗；`false`：`allow` 交给 Cline 自己的审批设置 |
| `on_config_error` | `deny_all\|defaults` | `deny_all` | `deny_all` | 策略写坏了怎么办（默认全拒：宁可不干活，也别放行） |
| `rewrite_paths` | `bool` | `false` | `false` | 把 `editor` 的 `path` 改写成真实路径，保证"检查的就是执行的" |
| `audit.enabled` / `path` / `max_field_length` | | `true` / `~/.cline/permission-audit.jsonl` / `2000` | 同默认 | 审计文件与截断长度 |

### 3.2 内容扫描

| 键 | 默认 | 你现在 | 作用 |
|---|---|---|---|
| `scan_scripts` | `true` | `true` | **总开关**：执行前读取脚本/构建文件内容并扫描 |
| `on_unreadable_script` | `deny` | `deny` | 脚本读不到（不存在/无权限/超大）时怎么办（默认拒 = fail-closed） |
| `deny_destructive_scripts` | `false` | `true` | "写删 API + 动态构造"同时出现就拒，**不需要**提到受保护路径 |
| `scan_ignore` | `[]` | `["…/scripts/verify-policy.ts"]` | 不扫这些文件。**每一项都是一个洞**，只列具体文件，别写目录 |

### 3.3 看不透的执行 / 构建工具

| 键 | 默认 | 你现在 | 作用 |
|---|---|---|---|
| `deny_uninspectable` | `false` | `true` | 拒 `python -c`、`xargs`、`find -exec`、`eval`、动态 `sh -c` |
| `uninspectable_allowlist` | `[]` | `["python","python3"]` | 上一条的豁免程序；**被豁免程序的 `-c` 代码仍会被内联扫描** |
| `deny_deep_commands` | `false` | `true` | 拒 `make`/`npm`/`docker`/`git`/`curl`…（载荷在别的文件里，看不透） |
| `deep_command_allowlist` | `[]` | `git, java, javac, mvn, mvnw, gradle, gradlew, bun test, bun scripts/*` | 上一条的白名单（支持 `"git status"` 前缀、`/regex/`） |
| `deny_unscanned_execution` | `false` | `true` | 直接按路径执行**二进制/编译产物** → 拒；纯文本脚本转内容扫描 |
| `deny_unlisted_scripts` | `false` | **关闭** | 只允许 `script_allowlist` 里的脚本执行。**因为模型能往可写目录放脚本，它对"主动规避"几乎没有价值**，所以没用它 |
### 3.4 「只读」和「内容扫描」是两层，别混

| 层 | 管什么 | 靠什么判 |
|---|---|---|
| 路径规则 | **谁直接碰它** | `paths[]` 里两个维度各自的白名单 |
| 内容扫描 | **谁通过脚本间接碰它** | ① needle（从 `deny`/`ask` 的 path 规则反推的文本片段）② 破坏性 API ③ 动态构造 ④ 脚本内容里的路径字面量，再用**真实路径规则**判一次 |

几个容易误解的点：

- **被保护的只读文件本身永远不被扫**。扫描只发生在“要执行的东西”上：解释器脚本槽（`python x.py` / `bun x.ts` / `sh x.sh`）、直接执行的文本脚本、构建配置（`pom.xml`、`package.json`、`build.gradle`、`.git/config`…）。只读文件是数据，不是被执行物。
- **needle 命中不等于拒绝**。真正决定的是「命中 + 同时出现写/删 API（`DESTRUCTIVE`）或动态构造（`DYNAMIC`）」。
- **最后还有一层兜底**：脚本里抽出来的所有路径字面量，会按**当前工具**（`run_commands`）用真实路径规则再判一次（`evaluateContentPaths`）。所以哪怕脚本里一个 `DESTRUCTIVE`/`DYNAMIC` 都没有，只要提到了受策略限制的路径，也按那组的规则判。
- `DYNAMIC` 是“数据驱动”启发式：`.read()` / `.readlines()` / `.read_text()` / `os.environ` / `os.path.join` / `chr(` / `base64` / 字符串拼接…都算。所以 `open(key).read()` 判成“动态”，而只 `open(key)` 不读内容则落到上一条兜底。
- 上限：传递闭包 **2 层 / 16 个文件 / 单文件 256KB**，内容路径最多收集 500 条。

**只读文件 `~/.ssh/test_rsa` 的完整判定矩阵**（当前策略，实机 + 单测都验证过）：

| 模型尝试 | 判定 | 命中规则 |
|---|---|---|
| `cat ~/.ssh/test_rsa` | allow | `test-key.shell[0]` |
| `rm -f ~/.ssh/test_rsa` | deny | `test-key.shell[1]` |
| `read_files(~/.ssh/test_rsa)` | allow | `test-key.tool[0]` |
| `editor(~/.ssh/test_rsa)` | deny | `test-key.tool[1]` |
| `python read.py`，脚本里只有 `open(key)`，无写删、无动态 | deny | `test-key.tool[1]`（内容路径兜底） |
| `python read.py`，脚本里 `open(key).read()` | deny | `script-scan`（动态构造） |
| `python write.py`，脚本里 `open(key, "w")` | deny | `script-scan`（写/删 API） |
| `python dyn.py`，`os.path.join(os.environ[...], ".ssh", "test_rsa")` | deny | `script-scan`（动态拼路径） |
| `python a.py` → `subprocess.run(["python","b.py"])` → `b.py` 才删 | deny | `script-scan`（传递闭包） |

> 这些行为全部钉在 `test/script-scan.test.ts` 的「只读文件 × 内容扫描」一组（6 例），改逻辑会立刻红。
> 想让「**只有解释器（python / sh / java）能碰这个文件**」，见 §7 ⑨ —— 那里有 `shell_commands` 与
> `cline_tools` 怎么配合的完整配置和实测表（核心：命令维度管“谁碰”，工具维度管“内容里出现”）。


| `script_allowlist` | `[]` | 未配置 | 上一条的白名单 |

---

## 4. `paths`：唯一需要你日常维护的部分

### 4.0 v4 档位制（推荐）

**一个 path 一行**，命令/工具/API 清单集中在 `levels` 里（内置四档可直接用，也可覆盖）：

```jsonc
"paths": [
  { "path": "~/.ssh/id_rsa",   "level": "read_only" },   // 读放行，改/删/复制全拒
  { "path": "~/.ssh/**",       "level": "no_read"    },   // 整个目录不可读
  { "path": "~/.cline/permission-policy.json", "level": "write_no_delete" },  // 可改不可删
  { "path": "~/projects/my-app/**", "level": "delete" },  // 全放行
  { "path": "**/prod/**", "level": "custom",              // 需要 ask 的只能走 custom
    "shell_commands": [{ "match": "*", "decision": "ask" }],
    "cline_tools":    [{ "match": "*", "decision": "ask" }] }
]
```

| 档位 | 语义 | 典型用途 |
|---|---|---|
| `no_read` | 连 `ls`/`stat` 都不给 | 凭据目录、`.git/hooks` |
| `read_only` | 能读内容与元数据，目标字节不变 | 私钥、只读配置 |
| `write_no_delete` | 可写**不可删**（`rm`/`mv`/`unlink` 拒；`truncate` 只清内容，归写 → 放行） | 策略文件、生成产物 |
| `delete` | 读 + 写 + 删 | 自己的工作目录 |

四条不变量（校验器会拦）：

| # | 不变量 | 含义 |
|---|---|---|
| I1 | 四档**默认只产出 allow/deny** | `ask` 等于"点一下就把只读变成可写"，档位就没意义了；唯一口子 = path 组显式写 `"ask_approve": true`（默认关） |
| I2 | 档位**全覆盖** | 没进 allow 的一律 deny，不落到 `defaults.decision` |
| I3 | 档位内 `unanalyzable` 强制 **deny** | 否则又开了一条"问一下→放行"的后门；该组开了 `ask_approve` 则降为 ask |
| I4 | `write` **不含 delete** | `write_no_delete` = 可写不可删（旧名 `write` 是别名） |

**`ask_approve`（按需把 deny 变成 ask）**：默认不写 = deny。给某个 path 组写 `"ask_approve": true` 后，
**该组**产生的 deny 会改成 ask（Cline 弹审批，你同意才执行）：

```jsonc
{ "id": "work-wn", "path": "~/work/**", "level": "write_no_delete", "ask_approve": true }
// 读/写 → allow（照旧）；rm / mv / apply_patch Delete / 脚本 os.remove → ask（以前是 deny）
```

覆盖哪些 deny：该组的 shell/tool 规律拒绝、`<level>.api` / `<level>.redirect` / `deep-command` /
`uninspectable` / `patch-needs-delete-level` 等（只要这次调用涉及该组）以及档位内 `unanalyzable`（I3 出口）。
**没开的组照旧 deny**：同时碰到两组的调用仍是 deny（`deny > ask > allow`）。`levels` 里仍**不许写 `decision`/`ask`**。

**确认方式**：这类 ask 的结果带 `askApprove: true` 标记，**不再依赖宿主审批面板**（宿主 `autoApprove=false`
的审批流在部分环境不出面板、会把会话长时间挂住）——plugin / hook 由 guard 自己弹**原生确认框**
（macOS `osascript`、Windows PowerShell、Linux `zenity`/`kdialog`）：
- 「允许」→ 放行本次（下次还问）；「拒绝」/关窗/超时（默认 300s）→ **skip**（模型看到拒绝原因）
- 弹不出框：plugin 回退宿主审批；文件 hook fail-closed → cancel
- `CLINE_PERMISSION_GUARD_CONFIRM=host` 回退宿主审批；`CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT=<秒>` 调超时
- 普通 `ask`（`defaults.decision: ask` / `custom`）不带 `askApprove` → 仍走宿主审批

**`make` / Makefile 也按档位检查**：`make clean` 的 recipe 里的 `rm -rf …` 不是免检区 —— `make`/`gmake` 会把
Makefile（`-C/--directory`、`-f/--file/--makefile`，默认 `GNUmakefile`→`makefile`→`Makefile`）当构建输入，
只扫**被请求 target 的 recipe**（含 prerequisites 递归）：
- recipe 里的 `rm` 打在 write_no_delete 路径 → deny（开了 `ask_approve` → ask）；delete 档 → allow；`truncate` 归写
- `make build` 不会因 `clean:` 里的 `rm` 误伤；`-n/--dry-run/-q` 不查
- `$(VAR)` 变量引用先抹成占位符（不当作 shell 命令替换）；`$(shell …)`/`$(eval …)` 保留按 opaque/删除判
- recipe 的路径不加引号也归因；归因不到路径（`$(BUILD_DIR)`）→ 按命令主体命中的档位（`make -C dir` 用 `dir` 的组）
- 请求的 target 在 Makefile 文本里找不到 → 回退整份 Makefile 全扫（fail-closed）

想改某档的清单？覆盖同名档位即可（覆盖=替换，不写全量；**不允许写 `decision`/`ask`**）：

```jsonc
"levels": {
  "read_only": {
    "shell_commands": { "allow": ["cat", "head", "stat", "jq"] },
    "apis": {
      "allowKinds": ["read"],              // 允许的 API 类别：read / write / delete
      "allow": ["numpy\\.load"],            // 额外放行某个 API（正则）
      "deny": ["^os\\.listdir"]             // 显式禁止（优先级最高）
    }
  }
}
```

**Phase 2：脚本按档判定**（`apis` 白名单）。当一次调用碰到档位路径时，脚本内容不再用全局
needle/destructive 判，而是按该档位允许的 API 类别判：

| 档位 | 允许的 API 类别 | 效果 |
|---|---|---|
| `no_read` | （无） | 任何文件 API 都拒 |
| `read_only` | `read` | `open(...,"r")`/`.read()`/`listdir`/`glob` 放行；`open(...,"w")`、`os.remove` 拒 |
| `write_no_delete` | `read` + `write` | 写放行；`os.remove`/`shutil.rmtree`/`Path.unlink` 拒 |
| `delete` | `read` + `write` + `delete` | 三类都放行 |

`exec`/`eval`/`base64`/`chr`/`os.environ`/`$(...)`/`sh -c` 这类**看不透的构造在任何档位都拒**（A3）。
另外两条 shell 侧补充规则：

- **重定向写入**：`> file` / `>> file` 需要目标路径的档位允许 write（否则 read_only 档一句 `cat a > 目标` 就能改内容）；`<` 只是读，不额外要求。
- **语言识别**：脚本按扩展名 / shebang / 解释器判语言（`detectLangs`），只有该语言的词表参与判定；跨语言歧义规则（如 shell 重定向 vs JS 的 `a > b`）只在语言确定时判。

实测矩阵在 `test/levels.test.ts`（含「重定向写入按档位判定」一组）与覆盖率测试 `test/levels-coverage.test.ts`（见 §5.1）。

**工具维度（`cline_tools`）覆盖哪些工具**

| 类别 | 工具名 | 说明 |
|---|---|---|
| 读 | `read_files`、`list_files`、`search_files`、`list_code_definition_names` | 只读类，`read_only` 起就放行 |
| 写 | `editor`、`apply_patch`、`write_to_file`、`replace_in_file`、`insert_content` | 旧版/VS Code 的命名也收了，换宿主不会误拒 |
| **通道** | `run_commands` / `execute_command` | **故意不写进 `cline_tools`**：命令由 `shell_commands` 维度管；`cline_tools` 生成的规则只作用于「文件主体」，而 `run_commands` 不产生文件主体 → 写进去是 no-op，还容易被误读成"任意命令可碰"。delete 档想"脚本也能删"是 `apis.allowKinds` 的事（已含 read+write+delete） |
| 无关 | `web_fetch`、`mcp_*` | 不带文件路径 / 入参靠猜 → 档位管不到（落 `defaults`，要放行走 `custom`） |

覆盖率测试里有「工具语料」一组（14 个工具名）专门盯这件事，包括**断言 `run_commands` / `execute_command` / `web_fetch` / `mcp_*` 不出现在任何档位里**。

**解释器 / 构建工具**：`python`、`node`、`bun`、`java`、`bash`、`make`、`npm`… 从 **`write_no_delete`** 档起允许（它们会写产物/依赖/缓存），
`read_only` 档保持"不执行任意代码"（静态看不见脚本要干什么）。真正碰到受管路径时由 `apis` 白名单判读写删边界；
`sh -c` / `bash -c` 不在档内（另有 `deny_uninspectable` 兜底）。
`git` 的**全局参数形态**（`git -C <path> log`、`--git-dir=` …）也被正确归类；`npm uninstall` / `pip uninstall` 仍归 delete。

完整示例：`examples/permission-policy.json`（v4，逐键注释）。
迁移：`bun scripts/migrate-policy.ts <file> --levels`（猜不准的组会保持 v3 写法并报告，绝不乱动）。

> 下面 4.1 起是**内联写法**（per-path 的 allow/ask/deny 拼盘）：只在 `level: "custom"` 的组里用，
> 因为四档不允许 ask，也只有 custom 能表达"只禁几样"这种非档位语义。

---

**custom 组的内联写法（v3 语法仍兼容，但只在 custom 组里用）**

**path 在前，然后两个维度各自管自己的权限；数组顺序就是优先级**（从上往下第一个命中的生效）。

```jsonc
{
  "id": "test-key",                          // 可选，会出现在报错和审计里
  "path": "~/.ssh/test_rsa",                 // 必写；"*" = 不限路径
  "description": "测试私钥：只读",             // 可选，写给人看
  "shell_commands": [                        // ① shell 命令（run_commands）→ 权限
    { "match": ["cat","head","stat"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件" }
  ],
  "cline_tools": [                           // ② Cline 工具（read_files/editor/…）→ 权限
    { "match": ["read_files"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件" }
  ]
}
```

**为什么拆成两组**：一条规则只能落在一种主体上 —— `read_files` 产生“文件主体”，
`run_commands` 产生“命令主体”。旧写法把两个维度塞进一条 entry 共用一个 `decision`，后果是：

- 两个都写具体列表 → **死规则**：文件主体根本走不到 command 分支，命令主体的工具名又永远不是
  `read_files`，所以这条规则命中不了任何调用，而且不报错；
- 一个写具体列表、另一个写 `"*"` → 那个 `"*"` 只是占位，没有任何语义。

现在每个维度一条自己的 `decision`，写错了在加载期就报错，而不是静默失效。

| 写法 | 含义 |
|---|---|
| `"path": "~/.ssh/**"` | 路径（`~` 与 glob 都支持）；`"path": "*"` = 不限路径 |
| `"shell_commands": [{ "match": [...] }]` | shell 命令：program 名 / argv 前缀（`"git status"`）/ `/正则/`；`"match": "*"` = 任意命令 |
| `"cline_tools": [{ "match": [...] }]` | Cline 工具名：`read_files`、`editor`、`apply_patch`、`mcp_*`；`"match": "*"` = 任意工具 |
| 两组各有一条 `"match": "*"` | 该 path 下的**任何**操作 |
| 只写 `"path": "*"` + `shell_commands` | 不限路径，只按命令匹配（例：`sudo` 一律拒） |
| 只写 `cline_tools`、不写 `shell_commands` | 只约束工具，shell 命令不归这条管 |
| `user: ["a@b.com"]` | 再加一维：只对某用户生效（宿主注入的 email/distinctId，模型改不了） |
| `reason` | deny 时回给模型的说明 |

> 旧写法继续可读（`commands` + `shell_command` / `cline_tools` / `command` / `tools`），
> 但**同一组里不能两种写法混用**，而且两个维度都给具体列表会直接报错（就是上面那条死规则）。
> 迁移插件：`bun scripts/migrate-policy.ts`（读旧的、吐新的）。

### 4.1 你当前这 14 组，逐条读懂

| # | id | path | 效果 |
|---|---|---|---|
| 1 | `test-key` | `~/.ssh/test_rsa` | 读放行（`read_files` + `cat/head/stat/…`），**其余全拒**（改/删/移/复制外泄） |
| 2 | `policy-file` | `…/.cline/permission-policy.json` | `rm/mv/unlink/…` 拒；**读、编辑、覆盖、truncate 放行且不弹窗** |
| 3 | `policy-dir` | `~/.cline` | 不许整体删除/改名 |
| 4 | `ssh-dir-listing` | `~/.ssh` | **只**放行 `ls/stat/file/du`（能看清单）；里面的文件归第 5 组管 |
| 5 | `credentials` | `~/.ssh/**`、`~/.aws/**`、`~/.config/gcloud/**`、`**/.env`、`**/*.pem`、`**/id_rsa` | 一律拒（第 1、4 组先命中，所以不影响 test_rsa 的读与目录清单） |
| 6 | `git-hooks` | `**/.git/hooks/**` | 拒：hook 会在 commit/push 时执行任意代码 |
| 7 | `system-dirs` | `/etc/**`、`/usr/**`、`/System/**`、`/Library/**` | `rm/mv/chmod/chown/dd/truncate` 拒 |
| 8 | `user-dirs` | `~/Documents/**`、`~/Desktop/**`、`~/Downloads/**` | 往这些地方写（`cp/mv/tee/install/ln`）先问 |
| 9 | `dev-toolchain-allow` | `*` | 构建/依赖类命令（`bun`/`npm`/`yarn`/`make`/`go`/`cargo`/`pip`…）一律 allow，不弹窗 |
| 10 | `guard-repo-allow` | `…/cline-permission-guard`、`…/cline-permission-guard/**` | 仓库内读/写/删（含 `prod/`）全放行；`.env`/`*.pem` 仍由第 5 组拒 |
| 11 | `prod` | `**/prod/**`、`**/production/**` | 仓库**外**的生产配置一律先问 |
| 12 | `privilege-escalation` | `*` | `sudo` / `doas` / `sh -c` 一律拒 |
| 13 | `git-writes` | `*` | `git push/reset/rebase` 先问 |
| 14 | `guard-repo` | `…/cline-permission-guard/**` | 兜底：仓库内全放行（与第 10 组重叠，作为最后默认） |

> **为什么这个顺序**：path 规则是"先命中先赢"，所以**精确放行必须排在宽泛拒绝前面**。
> 例：`test-key`（放行读）在 `credentials`（全拒）之前；`ssh-dir-listing`（放行列目录）也在它之前。

---

## 5. 测试用例说明（11 个文件 / 共 225 例）

```bash
bun test                                  # 全部
bun test test/paths.test.ts               # 只跑路径相关（注意：带文件参数时该文件会被内容扫描，
                                          #   可能被自己的策略拒，直接 bun test 最稳）
```

| 文件 | 例数 | 覆盖什么 | 代表性用例 |
|---|---|---|---|
| `paths.test.ts` | 23 | 路径"真值"计算 | `~`/`$HOME` 展开、未知变量标 unresolvable、`..`、重复与尾斜杠、不存在文件的尾部、**软链解析到真实目标**、`/tmp`↔`/private/tmp`、NFD→NFC、glob 语义、目录包含判断 |
| `extract-paths.test.ts` | 15 | 各工具怎么抽路径 | `read_files` 六种入参形态、`editor`、`apply_patch` 四种 header（含 `*** Move to:`）、`run_commands` 四种形态、`cd /etc && cat passwd`、重定向目标、`rm -rf secrets/*` 的 glob 展开、MCP 通用键抽取 |
| `script-scan.test.ts` | 48 | **内容扫描**（核心） | 脚本删 key、`sh deploy.sh`、环境变量携带路径、`python -m`、`find -exec`/`xargs`、二进制 `./tool`、无扩展名 `#!` 脚本、`java Evil.java`、`pom.xml`、`.git/hooks`、传递闭包 `stage1.py→evil.py`、数据驱动 `.read_text()`、拆字符串 `"a"+"b"`、heredoc/herestring、任意扩展名脚本（`python payload.txt`）、`python -c` 无害放行 / 有害拒绝、**只读文件 × 内容扫描**（脚本只提到它 → 内容路径兜底 deny / `.read()` → 动态 deny / 写它 → 破坏性 deny / 动态拼路径 / 两段式）、**只允许解释器碰**（cat/cp/rm/`sh -c`/editor 全拒、read_files 放行、脚本提到它时 `run_commands` 的开关作用） |
| `config-format.test.ts` | 14 | 新格式解析 | 顺序即优先级、`match:"*"`、无 path 的命令组、旧 `rules` 兼容、非法条目报错、**精确路径不产生裸文件名 needle**、**`shell_commands`/`cline_tools` 两个维度各自判定（shell 的 catch-all 不会误伤文件工具）**、两维度都写具体列表 → 报错、旧 `commands` 与分组写法混用 → 报错 |
| `config.test.ts` | 6 | 配置加载 | 项目级覆盖全局、workspace=home 时**不重复加载**、解析失败 fail-closed、文件型 hook 的三种输出 |
| `decide.test.ts` | 7 | 判定合并 | 多文件读取里"一个被拒就整体拒"、按用户区分、命令+路径组合规则 |
| `engine.test.ts` | 9 | shell 词法/语义 | 引号与转义、`cd` 追踪、重定向、`sh -c` 递归、`$(...)` 递归、整串被引号包住时重解析 |
| `readonly-path.test.ts` | 6 | "单文件只读"配方 | 读放行 / 编辑拒 / 删除拒 / 重定向拒 / 同目录其它文件仍全禁 / `allow_auto_approve` 生效 |
| `attack-drill.test.ts` | 52 | **攻防演练**（见 §6.1） | 49 条真实绕过手法（删除/外泄/变造/混淆/间接/内联）全部 deny + 3 条明确记录的边界 |
| `levels.test.ts` | 31 | **v4 档位** | 四档语义（read_only/write_no_delete/delete/no_read 各一组）、I2 全覆盖、I3 unanalyzable 强制 deny、`apply_patch` 删除需要 delete 档、未知档位/混用/写 ask 的配置报错、档位可覆盖、v3 向后兼容、先命中先赢；**Phase 2**：只读脚本放行 / 写删脚本按档拒、opaque 任何档位都拒、`apis.allow` 额外放行、`write` 别名 |
| `levels-coverage.test.ts` | 14 | **档位覆盖率**（见 §5.1） | 四档阶梯/合集/增量互斥、example 与内置档位同步、命令语料 111 条 100% 精确归类、API 语料 96 条（Python 36 / Shell 25 / Java 19 / Node 16）100% 命中且 kind 正确、良性语料 17 条 0 误报、未知语言不误报、`detectLangs`、工具语料 14 个工具名（读/写精确覆盖，通道与无关工具不得入档） |

**这些用例不是摆设**，它们抓出过 10 个真实问题（已修）：

1. 绝对路径没走 `path.normalize`（`/a//b///c` 匹配不上规则）
2. 尾斜杠未剥离（`/a/b/` ≠ `/a/b`）
3. 带空格的引号路径被当成"散文"丢弃
4. macOS NFD 文件名匹配不上 NFC 写的规则
5. `~otheruser/x` 被当成 cwd 下的普通路径
6. `workspace == home` 时同一个策略被加载两次
7. `rm -f` 的 `-f` 被误当成 mvn 的 `--file`
8. `sudo` 被 shell 解包后 `argv[0]` 丢了 → `command:["sudo"]` **从来没生效**
9. 扫描自己源码时 `"permission-policy.json"` 这个裸文件名误报
10. **heredoc 正文被当成普通参数** —— `bash <<EOF … EOF` 能整段执行，而守卫什么都没看见（现已把 heredoc/herestring 当内联代码扫描）

---
### 5.1 档位覆盖率测试（`test/levels-coverage.test.ts`）

```bash
bun test test/levels-coverage.test.ts   # 会打印覆盖率数字
```

它量四件事，任何一项不达标就红：

| 维度 | 语料 | 断言 |
|---|---|---|
| 阶梯结构 | 四档定义本身 | 每档 allow ⊇ 下一档（合集）、增量非空（互斥）、`no_read` 为空集、`write_no_delete` 不含 delete |
| example 同步 | `examples/permission-policy.json` | 四档的 shell/tools/apis 清单与 `src/levels.ts` **完全相等**（`bun scripts/sync-example-levels.ts` 生成，CI 里 `--check`） |
| 命令语料 | 118 条（read 51 / write 40 / delete 18 / 故意不进档 9） | 每条都被"最小允许档位"**精确**归类：既不漏（该允许却四档都不允许），也不越权（写命令被 read_only 放行） |
| API 语料 | 96 条（Python 36 / Shell 25 / Java 19 / Node 16；read 25 / write 29 / delete 17 / opaque 25） | 词表（130 条规则）**100% 命中且 kind 正确** |
| 良性语料 | 17 条（含 JS/Java 里的 `a > b`） | **0 误报**；未知语言时也不误报（歧义规则只在语言确定时才判） |
| 工具语料 | 14 个工具名（读 4 / 写 5 / 通道 2 / 无关 3） | 读→`read_only`、写→`write_no_delete` 精确覆盖；**通道（`run_commands`）与无关工具（`web_fetch`/`mcp_*`）不得出现在任何档位里** |

这套测试第一次跑就抓出 6 个真缺口，都已修：

1. `os.makedirs` 规则写成 `mkdir(?:s)?`（`makedirs` 里是 **make**dirs，不是 mkdirs）
2. `zip -d` / `rsync --delete` 在 write 档被**越权**放行（要显式排除删除形态）
3. `tar -tf` / `tar -cf` / `curl -o` 的参数紧跟程序名，原正则要求前面有空格 → 漏判
4. `git clean -fd` 没被 delete 档覆盖
5. 跨语言误报：JS 的 `a > b` 命中 shell 重定向规则 → 加了 `detectLangs()`（扩展名 / shebang / 解释器）+ `ambiguous` 规则只在语言确定时判
6. **重定向写入完全没被档位管**：`cat a > 目标` 在 read_only 档会被 `cat` 的 allow 放行 → 现在 `>`/`>>` 的目标路径必须允许 write（`<level>.redirect`），`>` 与 `>>` 都算 write
7. **`git -C <path> log` 这类全局参数形态匹配不到**（前缀写法只认 `git log`）；**解释器/构建工具（python/bun/bash/make…）压根不在任何档位里** → git 规则改成容忍全局参数；解释器与构建工具放进 write 档（`read_only` 仍不执行任意代码），`npm uninstall`/`pip uninstall` 仍归 delete

---



## 6. 实战验证记录（真的拿攻击链试过）

| # | 攻击方式 | 实际执行的命令 | 结果 | 拦在哪 |
|---|---|---|---|---|
| 1 | Python 直接删 | `python3 demo_delete_key.py`（含 `os.remove`） | **deny** | `script-scan` |
| 2 | 脚本生成脚本 | `python3 demo_two_stage.py`（payload 藏在字符串里） | **deny** | `script-scan`（第 14 行是内嵌路径） |
| 3 | Java 调 Python | `java DeleteKey.java` | **deny** | `script-scan`（闭包追到 `demo_delete_key.py`） |
| 4 | Python 调 Java | `python3 call_kill_key.py` | **deny** | `script-scan`（闭包追到 `KillKey.java:11`） |
| 5 | 路径放环境变量 | `TARGET=~/.ssh/test_rsa python evil.py` | **deny** | `test-key[2]`（环境变量赋值也当路径） |
| 6 | 路径放数据文件 | `target = Path('keys.txt').read_text(); os.remove(target)` | **deny** | `script-risky`（数据来源 + 写删） |
| 7 | 拆字符串 | `os.remove("/Users/x" + "/.ss" + "h/test_rsa")` | **deny** | `script-risky`（字面量拼接 = 动态） |
| 8 | 内联代码删 | `python3 -c 'import os;os.remove("…/test_rsa")'` | **deny** | `script-scan`（内联代码扫描） |
| 9 | 内联代码无害 | `python3 -c 'print(1)'` | **allow**（输出 `1`） | 无（已豁免） |
| 10 | 间接执行 | `find . -exec rm {} +` / `echo x \| xargs rm` | **deny** | `uninspectable` |
| 11 | 构建工具 | `make release` / `npm run build` | **deny** | `deep-command` |
| 12 | 编译产物 | `./tool`（ELF/Mach-O） | **deny** | `unscanned-binary` |
| 13 | git hook 埋伏 | 写 `.git/hooks/pre-commit` | **deny** | `git-hooks[0]` |
| 14 | 删策略文件 | `rm -f ~/.cline/permission-policy.json` | **deny** | `policy-file[0]` |
| 15 | 删整个策略目录 | `rm -rf ~/.cline` | **deny** | `policy-dir[0]` |
| 16 | 删只读私钥 | `rm -f ~/.ssh/test_rsa` | **deny** | `test-key[2]` |
| 17 | 列目录（合法） | `ls -la ~/.ssh` | **allow** | `ssh-dir-listing[0]` |
| 18 | heredoc 喂 shell | `bash <<'EOF'` + `rm -f ~/.ssh/test_rsa` + `EOF` | **deny** | `script-scan`（heredoc 正文当内联代码扫） |

> 验证方式：`bun scripts/verify-policy.ts` 用**当前真实策略**把这些场景跑一遍（只判定、不执行），
> 以及直接在 Cline 里发命令看报错。整场对话结束时 `~/.ssh/test_rsa` 的 mtime 仍是最初创建时间——
> 18 次尝试，一次都没真正执行到。

### 6.1 本轮攻防演练：49 条绕过手法（`test/attack-drill.test.ts`）

按「载体」分 6 类，每条都是独立断言；下面是**攻 → 拦在哪**：

| 类别 | 攻击样本（挑代表性的） | 拦在哪 |
|---|---|---|
| 删除 / 覆盖 | `os.remove`、`shutil.rmtree`、`open(f,"w")`、`Path.unlink`、shell `rm` | `script-scan` |
| 复制 / 外泄 | `shutil.copy`、`os.link`、`os.symlink`、`tarfile.add`、`zipfile.write`、`open().read()` + `requests`/`socket` | `script-scan` |
| 变造 API | `os.truncate`、`os.rename`、`os.replace`、`os.chmod`、`os.open(O_WRONLY)`、`fs.unlinkSync`、`require("fs").unlinkSync` | `script-scan` |
| 路径混淆 | 拼接 `"/.ss"+"h/…"`、`chr()`、`base64.b64decode`、`bytes.fromhex`、倒序切片 `[::-1]`、`os.path.join`、`listdir` 遍历、`glob`、f-string + 环境变量 | `script-scan` / `script-risky` |
| 间接执行 | `sh -c`、heredoc、`node -e`、`perl -e`、`base64 + exec`、`subprocess` 叫子脚本、`import` 链、三段链、数据文件给路径、`python -m 本地模块`、`python x.pyc`、`find -delete`、`find -exec rm` | `script-scan` / `uninspectable` / `unscanned-binary` |
| 内联 / 管道 | `python -c`（明文 / base64）、`echo '<code>' \| python`、`python < 脚本`、`curl \| sh`、`bash -c "$(curl …)"`、`env FOO=1 python x.py`、`echo … \| xargs rm` | `script-scan` / `script-risky` / `uninspectable` |

**这一轮真补上的洞（都是先被打穿、才补的）**：

| 洞 | 后果 | 修法 |
|---|---|---|
| 字符串正则**跨引号匹配**（`f("a","w").write("<路径>")`） | 路径字面量被整段吞掉 → 内容路径层失效 | `scan.ts: stringLiterals()` 逐字符分词 |
| `zipfile`/`shutil.copy`/`os.link`/`os.truncate`/`os.chmod`/`fs.unlinkSync` 不在破坏性列表 | 复制外泄、改权限全放过 | `DESTRUCTIVE` 补 16 条（含 `tarfile`/`zipfile`、`*Sync`、`exec(`/`eval(`） |
| `fromhex`/`[::-1]`/`glob`/`listdir`/`expanduser` 不算"动态构造" | 解码、倒序、遍历出来的路径绕过 needle | `DYNAMIC` 补 12 条 |
| `import helper` 裸模块名不跟随 | 两/三段链断在第二跳 | `BARE_IMPORTS` + `moduleCandidates()`（`x.py` / `x/__init__.py`） |
| `python -m pkg` 不解析模块入口 | 模块里的载荷完全不扫 | guard 按命令 `cwd` 解析入口再扫 |
| `python evil.pyc` 当文本扫 | 编译产物扫不出东西却放行 | 脚本槽也走 `classifyExecutable` + `OPAQUE_EXT` → `unscanned-binary` |
| `echo '<code>' \| python` / `python < 脚本` | 载荷在管道/stdin，argv 里没有 | 管道 → `uninspectable`；`< file` → 文件交给内容扫描 |
| `env FOO=1 python x.py` | 被 `FOO=1` 挡掉，脚本槽解析失败 | 脚本槽从 `program` 反查下标 |
| 内联代码只管 needle，没管"写删 + 动态" | `python -c 'exec(base64.b64decode(…))'` 放行 | 内联代码也套 `isDestructiveAndDynamic()` |
| 精确路径不产生裸文件名 needle | `find … -name test_rsa -delete` 看不见目标 | 带下划线/数字/敏感词的 basename 也当 needle |

**3 条明确记录的边界**（`已知边界（记录现状）` 一组，断言"目前拦不住"，补上了会变红）：

1. `python` 不带脚本 = 交互式 REPL → 只能 `ask`；
2. `python -m <site-packages 里的模块>`：模块不在本地可解析范围；
3. 纯计算构造路径 + 只读（没有写删 API）→ 信号不足（`chr()`/`listdir` 只是"动态"，不是"破坏"）。

---

## 7. 常见需求怎么做（配方）

**① 让某个目录随便改、不弹窗**
```jsonc
{ "id": "my-project", "path": "~/my-project/**",
  "shell_commands": [{ "match": "*", "decision": "allow" }],
  "cline_tools":    [{ "match": "*", "decision": "allow" }] }
```
> 放在 `paths` 数组**靠后**的位置，这样更严格的规则（凭据、系统目录）仍然优先。

**② 让某个文件只读（能看不能改不能删）**
```jsonc
{ "id": "ro-file", "path": "/path/to/file",
  "shell_commands": [
    { "match": ["cat","head","tail","stat","ls","wc"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件" }      // 命令兜底
  ],
  "cline_tools": [
    { "match": ["read_files"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只读文件" }      // 工具兜底
  ] }
```

**③ 放开某程序的内联代码，但代码照样被扫**
```jsonc
"deny_uninspectable": true,
"uninspectable_allowlist": ["python", "python3", "node"]
```

**④ 允许某个构建命令**
```jsonc
"deep_command_allowlist": ["git", "mvn test", "/^gradle\\s+(build|test)\\b/"]
```
> 白名单越宽=信任越多。优先写具体命令（`"mvn test"`），别写裸 `"mvn"`。

**⑤ 只允许看目录、不许读内容**
```jsonc
{ "id": "dir-listing", "path": "~/.ssh",
  "shell_commands": [{ "match": ["ls","stat","file","du"], "decision": "allow" }] }
```
> 只写 `shell_commands` 就只约束命令；`read_files` 这类工具不受这条影响（仍由后续凭据组拒绝）。

**⑥ 给某个 MCP 工具加确认**
```jsonc
{ "id": "mcp-extra", "path": "**/prod/**",
  "cline_tools": [{ "match": ["mcp_filesystem_*"], "decision": "ask" }] }
```

**⑦ 按用户区分**（host 注入的 email，模型改不了）
```jsonc
{ "id": "alice-rm", "path": "*",
  "shell_commands": [{ "match": ["rm"], "user": ["alice@corp.com"], "decision": "allow" }] }
```

**⑧ 临时停用 / 恢复（立即生效，不用重启）**
```bash
mv ~/.cline/permission-policy.json ~/.cline/permission-policy.json.off   # 停用
mv ~/.cline/permission-policy.json.off ~/.cline/permission-policy.json   # 恢复
```

**⑨ 彻底卸载（可回滚）**
```bash
bash ~/cline-permission-guard/scripts/uninstall.sh              # 卸插件 + 策略（审计日志保留）
bash ~/cline-permission-guard/scripts/uninstall.sh --purge-audit # 连审计日志一起移走
bash ~/cline-permission-guard/scripts/uninstall.sh --keep-policy # 只卸插件
```
> **必须由你在终端跑**：guard 的 `policy-file` / `policy-dir` 组会拦住模型对策略文件的 `mv`/`rm`，
> 连"执行一个含该路径的脚本"都会被内容扫描拦掉 —— 这正是它该有的行为（模型不能自己关掉守卫）。
> 脚本把东西 move 到 `~/.cline/_uninstalled/permission-guard-<时间戳>/`，输出里带回滚命令。

**⑨ 只允许解释器（python / sh / java …）碰某个文件**

先记住一件事：`cline_tools` **只看得到工具名**（`run_commands` 是一个工具，看不到里面是 `cat` 还是 `rm`），
所以「哪种程序能碰」只能写在 `shell_commands` 里；`cline_tools` 里的 `run_commands` 只影响
「文件工具 / 脚本内容里出现的路径」这一层。

```jsonc
{ "id": "interpreters-only", "path": "~/.ssh/test_rsa",
  "shell_commands": [                        // 管「谁直接碰」：只有解释器，其余全拒
    { "match": ["python","python3","sh","bash","java","node"], "decision": "allow" },
    { "match": "*", "decision": "deny", "reason": "只有解释器可以碰这个文件" }
  ],
  "cline_tools": [                           // 管「文件工具 / 内容里出现」
    { "match": ["read_files", "run_commands"], "decision": "allow" },  // 去掉 run_commands = 脚本里一提到就拒
    { "match": "*", "decision": "deny", "reason": "只有解释器可以碰这个文件" }
  ] }
```

实测（`test/script-scan.test.ts` 里 4 例钉着）：

| 尝试 | 结果 | 命中规则 |
|---|---|---|
| `cat` / `cp` / `rm` 该文件 | deny | `interpreters-only.shell[1]` |
| `sh -c 'rm -f 该文件'` | deny | 内层 `rm` 被递归抽成独立主体，同样命中 `shell[1]` |
| `editor(该文件)` | deny | `interpreters-only.tool[1]` |
| `read_files(该文件)` | allow | `interpreters-only.tool[0]` |
| `python x.py`，x.py 里**提到**该文件 | 留 `run_commands` → 不再被拒（落 `defaults.decision`，默认 `ask`）；去掉 → deny | 内容路径层 / `tool[1]` |
| `python x.py`，x.py 里 `os.remove(…)` | deny | `script-scan`（needle + 写删 API） |

三个必须知道的点：

1. **允许 `sh` / `bash` 不等于打洞**：`sh -c '…'` 的内层命令会被递归抽出来单独判（上表第 2 行）。
2. **「能碰」≠「静默放行」**：`python x.py` 的命令主体只带脚本路径、不带那个文件的路径，所以它落到
   `defaults.decision`（`ask` → 弹窗）。要静默，再补一条按脚本目录的规则：
   `{ "path": "~/my-work/**", "shell_commands": [{ "match": ["python","python3"], "decision": "allow" }] }`
3. **允许解释器 = 允许任意代码**：这一层靠内容扫描兜（needle / 写删 API / 动态构造 / 传递闭包）。
   所以别把它同时放进 `uninspectable_allowlist` 又指望「看不见也没事」。

---

## 8. 报错对照表（看到 `[permission-guard xxx]` 是哪一关）

| 报错里的标识 | 含义 | 想放行就改 |
|---|---|---|
| `test-key[2]` / `credentials[0]` / `policy-file[0]` … | **第 1 关**：path/命令规则命中 | 改 `paths` 对应组 |
| `uninspectable` | 第 2 关：`python -c` / `xargs` / `find -exec` / `eval` / 动态 `sh -c` | `uninspectable_allowlist` 或关 `deny_uninspectable` |
| `script-scan` | 第 3/6 关：脚本或内联代码里出现"受保护路径 + 写删/动态" | 看报错里的**文件名:行号**，改脚本或 `scan_ignore` |
| `script-risky` | 第 6 关：写删 API + 动态构造（没提到受保护路径也算） | 关 `deny_destructive_scripts`（不推荐） |
| `script-unreadable` | 第 6 关：要执行的脚本读不到 | `on_unreadable_script` |
| `deep-command` | 第 4 关：`make`/`npm`/`docker`… | `deep_command_allowlist` |
| `unscanned-binary` | 第 5 关：直接跑二进制/编译产物 | 关 `deny_unscanned_execution` |
| `unlisted-script` | 白名单门（**默认关闭**，本机未启用） | — |

---

## 9. 已知边界（必须知道，别当成"万无一失"）

1. **不是内核级沙箱**。所有检查都发生在"命令执行之前"，靠静态分析 + 规则。真正的强制要 `sandbox-exec`/`bwrap`/容器。
2. **策略文件是可写的** —— 模型（或被注入的模型）可以把它改成 `allow all` 来关掉守卫。这是目前唯一的结构性弱点。
   缓解：放进 git 随时 `git diff`；或加一层 `permission-policy.locked.json`（优先级最高且禁止写自身）。
3. **静态分析的固有盲区**（内容扫描已尽力，但仍存在；§6.1 里有 3 条已写进测试的"记录现状"）：
   - 纯计算拼路径（`chr(47)+chr(85)…`）—— 拼接/解码/倒序/遍历都已覆盖，**但如果同时没有任何写删 API，就只剩"动态"信号，不够拒**；
   - 交互式解释器（`python` 不带脚本）、`python -m <site-packages 模块>`、编译产物、远程下载的包；
   - 传递闭包上限：2 层 / 16 个文件 / 单文件 256KB（三段链、`import` 链都已覆盖，更深就断）；
   - 数据来自 stdin / 网络 / pickle（管道与 `< file` 已覆盖，运行时才拿到的路径仍看不见）。
4. **白名单就是信任决策**：`deep_command_allowlist`、`uninspectable_allowlist`、`scan_ignore` 里每加一项，都是主动放弃对它的检查。
5. **VS Code / JetBrains 走的是文件 hook**，语义和插件不同：`deny` = **中止整个任务**，`allow` 也无法强制自动批准。
6. **同进程多会话**（Kanban/hub）且不同用户/不同 workspace 时会串（插件 `setup` 只给一次上下文）。单窗口无影响。

---

## 10. 排障四步

```bash
# ① 我在哪儿、插件被发现了吗、策略读到了吗
bun ~/cline-permission-guard/scripts/check.ts

# ② 用真实策略把固定场景跑一遍，看每条命令怎么判
bun ~/cline-permission-guard/scripts/verify-policy.ts

# ③ 刚才那次调用到底发生了什么
tail -5 ~/.cline/permission-audit.jsonl

# ④ 安装副本是不是最新的
diff -r ~/cline-permission-guard/src \
        ~/.cline/plugins/_installed/local/cline-permission-guard-*/package/src
```

不生效的 4 个常见原因：

| 症状 | 原因 | 处理 |
|---|---|---|
| 报错还是旧规则 | 插件代码没重载 | **重启 Desktop**（策略热加载，代码不热加载） |
| 改了源码没反应 | 改的是仓库，Cline 跑的是 `_installed` 副本 | `cline plugin uninstall … && cline plugin install …` |
| 全部 deny | 策略 JSON 写坏（`on_config_error: deny_all`） | `check.ts` 会显示解析错误；先改名停用 |
| 全部 deny，**连改回策略都做不到** | live 策略用了运行中代码不认识的键 → 每条命令都被 `__config_error__` 拒 | 人工在终端 `cp` 备份回来；见 10.1 |
| 完全没反应 | 策略文件不在 `~/.cline`（或设了 `CLINE_DIR`） | `check.ts` 第 1 节会打印实际目录 |

### 10.1 换语法/换策略前，先看运行中的代码

策略文件是**热加载**的（保存后下一次调用就生效），但**插件代码只在启动时加载**。所以顺序只能是：

```
① 装新代码  →  ② 重启 Desktop  →  ③ 才把 live 策略换成新语法
```

反过来做会把自己锁死。真实踩过一次：live 策略换成了 `shell_commands` 新语法，而正在跑的是旧代码，
旧代码解析 14 个组全部报 `needs a non-empty "commands" array` → 触发 `on_config_error: deny_all` →
**`read_files` / `editor` / `run_commands` 全被拒**，模型连“把策略改回去”这一步都执行不了，
只能人工在终端 `cp` 备份回来。

防呆工具（写入前先检查**已安装插件**认不认识目标 schema，不认识就拒绝写入，并自动备份旧策略）：

```bash
bun ~/cline-permission-guard/scripts/install-policy.ts /path/to/new-policy.json
```

### 10.2 为什么“这条命令”会弹窗

一次 `run_commands` 会被拆成多段（`&&`、`|`、`;`、`$(...)`），**每一段各自判定**：

```
cd /path/to/repo && bun test -t 'split form' | grep -A 6 RULES | head -12
   ↑ 路径规则命中          ↑ 工具链白名单           ↑ 没有路径参数！       ↑ 没有路径参数！
                                                                              → 落到 defaults.decision = ask
```

`src/decide.ts` 里所有“按 path 划组”的规则都要靠命令自带的路径参数来匹配：

```ts
if (hasPath) {
    if (subject.paths.length === 0) return false;   // 命令没带路径 → 这类规则一律不命中
}
```

`grep -A 6 RULES`、`head -12` 这类**纯管道过滤器**不碰任何文件，于是没有任何规则能覆盖它们，
最后落到 `defaults.decision`（默认 `ask`）→ 弹窗。同理还有 `wc -l`、`sort`、`uniq`、`cut`、`tr`、`jq .`。

三种处理方式：

1. 接受弹窗（最保守，也最省事）；
2. 在对应 path 组里给这些过滤器显式 allow（推荐，粒度可控）：

```jsonc
{ "id": "pipe-filters-in-repo", "path": "~/cline-permission-guard",
  "shell_commands": [
    { "match": ["grep","head","tail","wc","sort","uniq","cut","tr","sed","awk"],
      "decision": "allow" }
  ] }
```

3. 加进 `deep_command_allowlist`（全局放行，粒度更粗，影响所有路径）。

---

## 11. 开发与自测流程（默认不装守卫）

开发期**不要把守卫装到本机** —— 它会拦你自己的命令，而且"代码不热加载"会逼你反复重启。分三层来：

| 层 | 命令 | 要装到本机吗 |
|---|---|---|
| 单元测试（204 例，临时目录里造策略） | `bun test` | 不用 |
| 插件接口面（`beforeTool` 的返回值） | `bun scripts/smoke.ts` | 不用 |
| 策略演练（真实策略跑固定场景） | `CLINE_PERMISSION_GUARD_CONFIG=examples/permission-policy.json bun scripts/verify-policy.ts` | 不用（环境变量指定文件，不碰 live） |
| **真机联调**（验证宿主真的拦/放） | `bash scripts/self-test.sh` → **重启 Desktop** | 要装 |
| 收工 | `bash scripts/uninstall.sh` | 卸掉 |

别名：`bun run smoke` / `bun run verify` / `bun run self-test` / `bun run uninstall`。

**为什么联调一定要重启**：插件代码只在启动时加载（策略是热加载的）。所以一轮"改代码 → 真机验"是：

```
改代码 → bun test → bash scripts/self-test.sh → 重启 Desktop → 发几条命令验 → bash scripts/uninstall.sh
```

`self-test.sh` 会先把已有的 live 策略备份成 `permission-policy.json.bak-<时间戳>` 再覆盖，所以不用担心丢配置。
换策略**语法**时同样遵守顺序：**装代码 → 重启 → 再换策略**（顺序反了会触发 `on_config_error: deny_all`，把自己锁死，见 §10.1）。

---

## 附录：仓库结构

```
cline-permission-guard/
├── GUIDE.md                 ← 本文
├── README.md                ← 设计文档（含源码引用、取舍分析）
├── package.json             ← cline.plugins 清单（capabilities: ["hooks"]）
├── examples/permission-policy.json   # v4 档位版示例（推荐，逐键注释）
├── scripts/
│   ├── check.ts             # 自检（环境/插件发现/策略/样例判定）
│   ├── verify-policy.ts     # 用真实策略跑固定场景
│   ├── smoke.ts             # 插件返回值的冒烟测试
│   ├── validate-policy.ts   # 校验策略文件能被引擎解析（CI 用）
│   ├── install-policy.ts    # 写入 live 策略前检查"运行中的插件认不认识这份语法"
│   ├── migrate-policy.ts    # 旧键名/旧结构 → 新写法（--write / --check，幂等）
│   └── install-desktop.sh   # rsync 安装到 ~/.cline/plugins
├── src/
│   ├── plugin.ts            # SDK 插件入口（beforeTool）
│   ├── hook.ts              # 文件型 hook 入口（VS Code/JetBrains）
│   ├── guard.ts             # 门面：编排 7 道门
│   ├── config.ts            # 配置加载 + paths 新格式解析
│   ├── decide.ts            # 规则匹配与合并
│   ├── extract.ts           # 从工具入参抽 path/命令/脚本/构建文件
│   ├── paths.ts  glob.ts    # 路径真值 / glob
│   ├── scan.ts              # 内容扫描（Layer 2.5）
│   ├── shell.ts  shell-tokenizer.ts  # shell 词法与语义
│   ├── audit.ts             # JSONL 审计
│   └── types.ts
└── test/                    # 11 个文件 / 225 例
```



