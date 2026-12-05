# v4 档位清单（草稿，待你批注）

> 用法：直接在表里删/加/改；**「争议点」那张表是重点**，每条我给了推荐 + 备选。
> 确认后我按它生成 `levels` 默认定义、校验器规则、以及按档位断言的攻击测试。

---

## 0. 判定标准（先对齐，否则清单没法收敛）

一个动作属于哪一档，只看**它对目标文件的最终效果**，不看意图、不看工具名：

| 档位 | 定义 | 判据 |
|---|---|---|
| `no_read` 不可读 | 连"目标存在/大小/名字"都不给 | 没有任何允许项（全 deny） |
| `read_only` 只读 | 能读到内容/元数据，**目标字节不变** | 进程结束后目标文件内容、mtime、存在性都不变 |
| `write` 可写 | 能改内容、新建、改元数据 | 内容或权限/属主/时间变了，但**文件还在** |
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

### 1.2 `write` 候选（内容/元数据变，文件还在）

| 组 | 命令 | 备注 |
|---|---|---|
| 复制/安装 | `cp install ln rsync scp` | `rsync --delete` 会删远端文件 → 见争议点 Q5 |
| 新建/追加 | `mkdir mkdir -p touch tee` | |
| 原地编辑 | `sed -i` / `sed --in-place` / `perl -pi` / `patch` / `ed` | 需用正则区分有无 `-i` |
| 权限/属主 | `chmod chown chgrp chflags setfacl xattr` | 争议点 Q3 |
| 压缩/解包 | `gzip gunzip bzip2 xz zip unzip tar`（`-x` 解包=写；`-c` 打包只读） | `tar` 参数差别大，建议永不或按正则 |
| 下载 | `curl -o` / `curl -O` / `wget` / `wget -O` | 不带 `-o` 只到 stdout = read |
| 包管理 | `npm install` / `bun install` / `pip install` / `cargo add` / `go get` | 写 `node_modules`/`site-packages`；也可视为 `delete`（清理旧版） |

### 1.3 `delete` 候选（目标消失或不可恢复）

`rm`、`unlink`、`rmdir`、`shred`、`srm`、`mv`、`truncate`、`dd of=`、`find -delete`、
`find -exec rm`、`git clean -fdx`、`git reset --hard`、`git checkout -- .`（丢弃工作区改动）、
`npm uninstall`、`pip uninstall`、`docker rm`、`docker rmi`、`> file` 重定向、`install -d`?(否)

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
write     = read ∪ write                          // 可写隐含可读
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

| # | 问题 | 我的推荐 | 备选 | 为什么 |
|---|---|---|---|---|
| Q1 | `mv` 算 `write` 还是 `delete` | **delete** | write | 原位置消失了；但"移到同目录改名"也算删，可能偏严 |
| Q2 | `chmod`/`chown` 算哪档 | **write** | delete | 文件还在；但 `chmod 000` 等于不可读，从严可归 delete |
| Q3 | `ls`/`stat`/`du` 算不算 `read` | **算** | `no_read` 也禁 | 你现在 `ssh-dir-listing` 特意放行了 `ls`，说明"看清单"是有用场景 |
| Q4 | `tee` 算哪档 | **write** | read | 它写文件 |
| Q5 | `rsync --delete` | **delete**（用正则区分） | 一律 write | 不带 `--delete` 的 rsync 只是 write |
| Q6 | `tar`/`zip`/`unzip` 要不要进档 | **不进档**（走 custom） | 只放进 delete | 参数组合太多（`-x` 写、`-c` 只读、`--to-command` 执行任意命令） |
| Q7 | `curl -o` / `wget -O` | **write** | read | 不带 `-o` 才只是 stdout |
| Q8 | 解释器（python/node/java/sh）在四档怎么表现 | **档位 + 脚本 API 判定**（§3） | 四档一律 deny，只能 custom | 一律 deny 会让"只读"档失去"跑只读脚本"的能力，但最安全 |
| Q9 | 包管理 `install` | **write** | delete | 会清理旧版本，但主效果是"装上" |
| Q10 | `git add/commit/checkout` | **write** | 不进档 | 改工作区；`git push` 建议**永远不进档** |
| Q11 | 清单外的新命令 | **deny**（fail-closed） | 落到 custom | 否则新命令默认放行 |
| Q12 | `mcp_*` 默认 | **deny**，逐条白名单 | 默认 read | 入参语义靠猜 |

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

