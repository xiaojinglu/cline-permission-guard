# v4 档位清单（草稿，待你批注）

> **状态（2026-12-05）**：A/B/C/D 全部按"我的推荐"确认；四档的 shell 命令清单已落地到
> `src/levels.ts`（`no_read` / `read_only` / `write_no_delete` / `delete`，旧名 `write` 为别名）；
> `apis` 词表同样落在 `src/levels.ts`（`API_RULES` + 每档 `allowKinds`），Phase 2 已接进 guard。
> 用法：直接在表里删/加/改；**「争议点」那张表是重点**，每条我给了推荐 + 备选。
> 确认后我按它生成 `levels` 默认定义、校验器规则、以及按档位断言的攻击测试。

---

## 0. 判定标准（先对齐，否则清单没法收敛）

一个动作属于哪一档，只看**它对目标文件的最终效果**，不看意图、不看工具名：

| 档位 | 定义 | 判据 |
|---|---|---|
| `no_read` 不可读 | 连"目标存在/大小/名字"都不给 | 没有任何允许项（全 deny） |
| `read_only` 只读 | 能读到内容/元数据，**目标字节不变** | 进程结束后目标文件内容、mtime、存在性都不变 |
| `write` 可写（**不含删**） | 能改内容、新建、改元数据 | 内容/权限/属主/时间变了，且**文件还在**；`rm`/`mv`/`truncate`/`shred` 不在此档 |
| `delete` 可删 | 能让目标消失或不可恢复 | 文件不存在了 / 内容不可恢复（截断、覆写、shred） |

推论（这几条决定很多边界）：
1. **`mv` 归 `delete`**：原位置消失了（新位置有没有是次要的）。
2. **`cp` 覆盖目标 = `write`**（目标还在，内容变了）；`cp` 只是读源 = `read`（但一条命令既读又写，按最严取 `write`）。
3. **重定向 `> file` 是 `delete`**（先截断再写）；`>> file` 是 `write`（追加）。
4. **`truncate` / `dd of=` / `shred` 是 `delete`**（不可恢复）。
5. **`chmod` / `chown` / `chattr` 归 `write`**（文件还在，只是元数据变了）。
6. **`sed -i` / `tee` / `patch` 是 `write`**；不带 `-i` 的 `sed` 是 `read`。
7. **解释器（python/java/node/…）不按程序名定档**：程序名只说明"它可能做任何事"，
   真正定档的是脚本内容里出现的 API（见 §3）。

---

## 1. shell 命令候选清单

### 1.1 `read_only` 候选（不改目标）

| 组 | 命令 | 备注 |
|---|---|---|
| 看内容 | `cat tac head tail less more most bat nl` | |
| 看元数据 | `stat ls dir eza tree du df file wc cksum readlink realpath basename dirname pwd` | 目录列举算"读"，见争议点 Q2 |
| 哈希/转储 | `md5 md5sum shasum sha1sum sha256sum sha512sum b2sum xxd od hexdump strings` | |
| 比较 | `diff cmp comm` | |
| 搜索/过滤 | `grep egrep fgrep rg ag ripgrep ack cut tr sort uniq join paste column fold expand unexpand tee?` | `tee` 是写，见 1.2 |
| 查询 | `which type whereis command -v id whoami groups uname sw_vers date printenv env hostname ps` | `command` 作为包装器要特殊处理 |
| 结构化 | `jq yq xmllint --noout` | `jq` 只读，`jq -i` 不存在（安全） |
| 递归查找 | `find`（仅无 `-delete` / `-exec` / `-fprint` 时） | 建议用 `match` 正则排除危险选项 |
| git 只读 | `git log/show/diff/status/blame/ls-files/reflog/cat-file` | `git` 参数差异大，建议单独一组 |

### 1.2 `write` 候选（内容/元数据变，文件还在；**不含删除**）

| 组 | 命令 | 备注 |
|---|---|---|
| 复制/安装 | `cp install ln rsync scp` | `rsync --delete` → delete；`ln` 建议不进档（见 B3） |
| 新建/追加 | `mkdir mkdir -p touch tee` | |
| 原地编辑 | `sed -i` / `sed --in-place` / `perl -pi` / `patch` / `ed` | 需用正则区分有无 `-i` |
| 权限/属主 | `chmod chown chgrp chflags setfacl xattr` | 已定：`chmod 000` 也算 write |
| 压缩/解包 | `tar`（`-c`/`-x`/`-u`/`-r`）、`zip`、`unzip`、`gzip`、`gunzip`、`bzip2`、`xz`、`7z` | 已定：进档。`tar -t`（只列）算 read；`tar --delete`/`--remove-files`、`zip -d` 算 delete；`tar --to-command`/`-I <prog>` 永远 deny |
| 下载 | `curl -o` / `curl -O` / `wget` / `wget -O` | 不带 `-o/-O` 只到 stdout = read |
| 包管理 | `npm install` / `bun install` / `pip install` / `cargo add` / `go get` | 写 `node_modules`/`site-packages`；`uninstall` → delete |

### 1.3 `delete` 候选（目标消失或不可恢复）

`rm`、`unlink`、`rmdir`、`shred`、`srm`、`mv`、`truncate`、`dd of=`、`find -delete`、
`find -exec rm`、`git clean -fdx`、`git reset --hard`、`git checkout -- .`（丢弃工作区改动）、
`npm uninstall`、`pip uninstall`、`docker rm`、`docker rmi`、`> file` 重定向、
`tar --delete` / `tar --remove-files`、`zip -d`

### 1.4 「任何档都不给」的黑名单（不参与档位，直接拒）

`sudo`、`doas`、`su`、`sh -c`/`bash -c`（不透明）、`eval`、`xargs`（间接）、
`find -exec`/`-execdir`、`make`/`npm run`/`cmake`/`gradle`（载荷在别的文件）、
`docker run`（可挂载宿主目录）、`dd`（裸设备/任意偏移）、`mkfs`、`fdisk`、`parted`、
`shutdown`/`reboot`、`kill`/`killall`、`osascript`、`defaults write`、`launchctl`

> 黑名单建议**独立于档位**放在 `deny_always` 里：任何 path、任何档位都先过它。


---

## 2. cline_tools 候选清单

| 工具 | 建议档位 | 说明 |
|---|---|---|
| `read_files` | `read_only` | 读多个文件时"任一被拒即整体拒"，不用额外处理 |
| `editor` | `write` | 写/改/新建都是"文件还在、内容变了" |
| `apply_patch` | **按 patch 内容**：`Update File`/`Add File` → `write`；`Delete File` → `delete`；`*** Move to:` → `delete` | 引擎已能抽出这几种 header |
| `list_files` / `search_files`（宿主若有） | `read_only` | |
| `run_commands` | **不在工具层定档** | 由 shell 命令名 + 脚本内容里的 API 决定（见 §3） |
| `mcp_*` / 第三方工具 | **默认不进任何档**（fallback `custom` 或拒） | 入参语义靠猜，不能假设它只读 |
| 未知新工具（宿主升级带来的） | **deny**（fail-closed） | 其它档也不自动放行 |

> 关键点：档位制里 `run_commands` 是"通道"，它自己的权限 = 被它执行的命令/脚本的权限。
> 所以 `no_read` 档**不是**"禁掉 run_commands"，而是"run_commands 里任何东西都不许碰这个路径"。

---

## 3. APIs 候选清单（脚本内容扫描用）

这一节决定"脚本能不能碰这个路径"，是四档里唯一需要**新增判定**的部分
（现在 `src/scan.ts` 的 `DESTRUCTIVE` / `DYNAMIC` 是全局常量，不分档）。

### 3.1 Python

| 类别 | API（正则片段） |
|---|---|
| read | `open\([^)]*["']r`, `\.read_text`, `\.read_bytes`, `os\.listdir`, `os\.scandir`, `os\.walk`, `glob\.glob`, `os\.stat`, `os\.path\.getsize`, `json\.load`, `yaml\.safe_load`, `csv\.reader`, `pandas\.read_\w+`, `openpyxl\.load_workbook`, `Image\.open`, `hashlib\.\w+` |
| write | `open\([^)]*["'][wax]`, `\.write_text`, `\.write_bytes`, `os\.makedirs`, `os\.mkdir`, `shutil\.copy\w*`, `os\.chmod`, `os\.chown`, `os\.utime`, `os\.symlink`, `os\.link`, `tarfile.*\.add`, `zipfile.*\.write`, `pickle\.dump`, `json\.dump`, `csv\.writer`, `\.to_csv`, `\.to_excel`, `\.save\(` |
| delete | `os\.remove`, `os\.unlink`, `os\.rmdir`, `os\.removedirs`, `shutil\.rmtree`, `\.unlink`, `\.rmdir`, `os\.truncate`, `os\.replace`, `os\.rename`（按 §0 推论 1 归 delete） |
| 动态/不透明 | `exec\(`, `eval\(`, `compile\(`, `__import__`, `getattr`, `subprocess`, `os\.system`, `os\.popen`, `base64`, `fromhex`, `unhexlify`, `chr\(`, `os\.environ`, `sys\.argv`, `\[::-1\]`, `ctypes`, `marshal`, `pickle\.loads` |

### 3.2 Node / TypeScript

| 类别 | API |
|---|---|
| read | `readFile(Sync)?`, `createReadStream`, `readdir(Sync)?`, `stat(Sync)?`, `lstatSync`, `access(Sync)?` |
| write | `writeFile(Sync)?`, `appendFile(Sync)?`, `mkdir(Sync)?`, `copyFile(Sync)?`, `createWriteStream`, `chmod(Sync)?`, `chown(Sync)?`, `utimes(Sync)?`, `symlink(Sync)?`, `link(Sync)?` |
| delete | `unlink(Sync)?`, `rm(Sync)?`, `rmdir(Sync)?`, `truncate(Sync)?`, `rename(Sync)?` |
| 动态/不透明 | `eval`, `new Function`, `child_process`, `execSync`, `spawnSync`, `Buffer\.from`, `String\.fromCharCode`, `process\.env` |

### 3.3 Java

| 类别 | API |
|---|---|
| read | `Files\.readAllBytes`, `Files\.readString`, `Files\.newBufferedReader`, `new FileInputStream`, `new RandomAccessFile\([^)]*"r"`, `File\.list(Files)?`, `Files\.list`, `Files\.walk`, `ImageIO\.read` |
| write | `Files\.write`, `Files\.writeString`, `Files\.newOutputStream`, `Files\.newBufferedWriter`, `new FileOutputStream`, `new FileWriter`, `Files\.copy`, `Files\.setPosixFilePermissions` |
| delete | `Files\.delete`, `Files\.deleteIfExists`, `File\.delete`, `File\.deleteOnExit`, `Files\.move`, `FileOutputStream`（默认截断） |
| 动态/不透明 | `Runtime\.getRuntime`, `ProcessBuilder`, `Class\.forName`, `Method\.invoke`, `ScriptEngine`, `Base64` |

### 3.4 Shell（脚本里又调命令行）

| 类别 | 模式 |
|---|---|
| read | §1.1 的命令名 |
| write | `>`、`>>`、`tee`、`sed -i`、`cp`、`patch` |
| delete | `rm`、`mv`、`shred`、`truncate`、`find -delete` |
| 动态/不透明 | `$(...)`、反引号、`eval`、`sh -c`、`xargs` |

> **建议**：`动态/不透明` 一栏在任何档位都 **deny**（包括 `delete` 档），因为无法判定 ——
> 正好对上现有的 `deny_uninspectable` / `deny_destructive_scripts`。要放行只能退 `custom`。

---

## 4. 四档的组合语义（假设累进）

```
no_read   = { }                                  // 连 read 都没有
read_only = read
write     = read ∪ write（**不含 delete**）        // 可写隐含可读，但不隐含可删
delete    = read ∪ write ∪ delete                 // 可删隐含可写、可读

每档都自动叠加 "§1.4 黑名单"（永久 deny，不进并集）
每档都自动叠加 "apis 动态/不透明"（永久 deny）
```

对 `paths[].level` 的展开结果（举例 `read_only`）：

```
rules:
  1) shell: match = read_only 的命令白名单      → allow
  2) shell: match = "*"                          → deny   ← 兜底（I2）
  3) tool : match = ["read_files"]               → allow
  4) tool : match = "*"                          → deny   ← 兜底
  5) api  : 命中 deny/不在 allow                 → deny   ← 内容扫描时（Phase 2）
```

---

## 5. 争议点（**请重点批注这张表**）

| # | 问题 | 结论 |
|---|---|---|
| Q1 | `mv` 算哪档 | **delete**（已定：原位置消失） |
| Q2 | `chmod`/`chown` 算哪档 | **write**（已定；`chmod 000` 也算 write） |
| Q3 | `ls`/`stat`/`du` 算不算 `read` | **算 read**（已定；不单设 `list_only`） |
| Q4 | `tee` 算哪档 | **write** |
| Q5 | `rsync --delete` | **delete**（不带 `--delete` 的算 write） |
| Q6 | `tar`/`zip` 要不要进档 | **进档**（已定）：见 §1.2/§1.3 的细分 |
| Q7 | `curl -o` / `wget -O` | **write**（不带 `-o` 只是 stdout = read） |
| Q8 | 解释器怎么定档 | **档位 + 脚本 API 判定**；`apis` 做成**每档可配置的 API/正则列表**（已定） |
| Q9 | 包管理 `install` | **write**；`uninstall` → delete |
| Q10 | `git add/commit/checkout` | **write**；`git push` 建议**永不进档** |
| Q11 | 清单外的新命令 | **deny**（fail-closed） |
| Q12 | `mcp_*` 默认 | **deny**，逐条白名单 |

### 5.1 仍然待你确认的（回答方式：写编号 + 结论即可）

**档位结构**
- **A1** `apis` 的判定方向：**白名单**（未列出即拒，安全但易误拒）还是**黑名单**（只拒列出的，好用但漏一个就开门）？我推荐白名单。
- **A2** `apis` 按语言分节（`apis.python` / `apis.node` / `apis.java` / `apis.shell`）还是一个通用列表？我推荐分节（`open(` 在 Python 和 Java 里含义不同）。
- **A3** `apis` 里"动态/不透明"（`exec`/`eval`/`base64`/`chr`/`os.environ`/`$(...)`/`sh -c`）在四档里**一律 deny**，只在 `custom` 可放行 —— 同意？
- **A4** 解释器程序本身（`python`/`node`/`java`/`sh`）在 `read_only` 及以上是否允许执行（靠 API 判定兜底）？我推荐允许；但 `echo '<code>' | python`、`python < 文件`、`python -m <外部模块>` 一律 deny。
- **A5** `apis` 只用于"脚本内容"，还是也用于"命令行内联代码"（`python -c`）？我推荐两者都套（现在已实现）。

**清单边界**
- **B1** `find` 无 `-delete`/`-exec` = read；但 `-fprint`/`-fls`（写文件）= write —— 同意？
- **B2** `awk`：能写文件（`print > f`），算 **write** 还是**不进档**？我推荐不进档。
- **B3** `ln`（硬链/软链）：新路径能读到目标内容，等于绕过路径规则 → **不进档**（只能 custom）？我推荐不进档。
- **B4** 重定向 `> file` = **delete**（先截断）、`>> file` = write —— 同意？
- **B5** `git` 只读子命令（`log/show/diff/status/blame/ls-files`）进 `read_only`；`push`/`reset --hard`/`clean -fdx` = delete；`push` 是否真的永不进档？
- **B6** `dd`：建议**永不进档**（能写裸设备）—— 同意？
- **B7** `mkdir` = write、`rmdir` = delete —— 同意？
- **B8** `install -d` / `install -m`（复制并设权限）= write —— 同意？

**结构 / 工程**
- **C1** `levels` 里的四档默认清单：允许用户**覆盖**（改列表）还是只能**增量追加**？我推荐允许覆盖 + 校验器禁 ask。
- **C2** `deny_always`（`sudo`/`sh -c`/`eval`/`xargs`/`find -exec`/`docker run`/`dd`/`mkfs`…）是否作为**独立配置段**、优先于所有档位？我推荐是。
- **C3** 老 v3 配置是否继续支持一个版本？我推荐是。
- **C4** 一个 path 只能引用**一个**档位（不能 `["read_only","write"]`）—— 同意？
- **C5** `ask` 只允许出现在 `custom` 档和全局 `defaults` —— 同意？
- **C6** 未命中任何 path 组的调用 → 用 `defaults.decision`（当前 `ask`）。档位制下要不要改成 `deny`？我推荐**保持 ask**（不受管的路径不该被档位语义牵连）。
- **C7** 档位内 `unanalyzable` 强制 `deny`（不允许 ask 穿透）—— 同意？
- **C8** 同一路径命中多个组时仍是"先命中先赢"（书写顺序即优先级）—— 保持现状？

**路径语义（新发现，v3 也没写清的部分）**
- **D1** 目录递归：`path: "~/x"` 只匹配目录本身，`path: "~/x/**"` 才递归到子项 —— 确认这个区分？还是让档位自动递归（写目录就给整棵子树）？
- **D2** "对被创建的路径"判定：`mkdir ~/x/y` 该看 `y` 的档位，还是同时要求 `x` 有 write？我推荐**只看被创建的路径本身**（与 D1 一致）。
- **D3** 白名单模式下，脚本里出现**未列出**的 API（比如某个新库的 `numpy.save`）→ 整条调用 deny（fail-closed）还是 ask？我推荐 **deny**（否则 I1 被绕过）。
- **D4** 是否允许"临时提权"（一次调用内 ask 升级到更高档）？我推荐**不允许**（与 I1 冲突，想要就改配置）。

---

## 6. 和你**当前 live 配置**的对照（迁移时会变成什么）

| 现在 | 现在的写法 | v4 档位 | 需要你确认的点 |
|---|---|---|---|
| `test-key` | `cat/head/tail/…` + `read_files` allow，其余 deny | `read_only` | 解释器要不要给（Q8） |
| `ssh-dir-listing` | 只 allow `ls/stat/file/du` | `read_only` | 这样会额外允许 `cat`！需要单独一档或 custom |
| `credentials` | 全 deny | `no_read` | — |
| `policy-file` | `rm/mv/truncate` deny，其余 allow | **custom**（或 `write` + 单独禁删） | 语义是"可写不可删"，四档里没有"可写不可删" |
| `git-hooks` | 全 deny | `no_read` | — |
| `system-dirs` | `rm/mv/chmod/chown` deny，其余不限 | `custom` | 现在不是"档位"，是"只禁几样" |
| `user-dirs` | `cp/mv/tee/install/ln` ask | `custom` | 有 ask，四档都不行 |
| `dev-toolchain-allow` | 全 allow | `delete`（或 custom） | 全放行等于可删，风险自担 |
| `guard-repo-allow` | 全 allow | `delete` | 同上 |
| `prod-config` | 全 ask | `custom` | — |
| `privilege-escalation` / `git-writes` | `sudo`/`git push` 拒或问（`path: "*"`） | **`deny_always` 全局黑名单** | 更适合放这里，而不是某档 |

> ⚠️ 这张表暴露了一个真问题：**你现在有 3 个组并不是"四档之一"**（`policy-file` 是"可写不可删"、
> `system-dirs` 是"只禁几样"、`user-dirs` 是"写要问"）。所以 v4 不能只有四档 + custom，
> 还需要（或只用 custom 表达）：
> - **`write_no_delete`（可写不可删）** ← 要不要加第五个内置档？
> - `ask_before_write`（写前问）← 只能 custom

---

## 7. 你确认之后我做什么

1. 把确认后的清单写进 `levels` 默认定义（`src/config.ts` 里作为可覆盖的内置模板）；
2. 校验器加三条不变量检查（I1 禁 ask / I2 必须兜底 deny / I3 unanalyzable 强制 deny）；
3. 迁移脚本输出「组 → 档位」对照表（§6），逐条人工确认；
4. 按档位重写攻击测试：同一批攻击样本，在 `read_only` 下必须 deny、在 `write` 下写类放行、删类仍 deny；
5. 文档：GUIDE §4 改成"档位 + 引用"，§7 配方改成"选档位"。

