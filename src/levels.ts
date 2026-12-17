/**
 * v4「档位制」的内置档位定义。
 *
 * 不变量（见 DESIGN-v4-levels.md）：
 *   I1 四档默认只产出 allow/deny，永不 ask；唯一口子：path 组写 `"ask_approve": true`
 *      （默认关）把该组的 deny 降级为 ask；`levels` 定义里仍不许写 ask
 *   I2 档位全覆盖：没进 allow 的一律 deny（展开时自动补兜底 deny）
 *   I3 档位内的 unanalyzable 强制 deny
 *   I4 `write_no_delete` 不含 delete
 *
 * 四档是**阶梯**（每档的 allow 是下一档的合集）：
 *   no_read ⊂ read_only ⊂ write_no_delete ⊂ delete
 *   差集（各档"新增"的）写在 *_EXTRA 里，全集用 union() 合成。
 *
 * pattern 与 v3 的 `match` 完全同构：
 *   "cat"            program(basename) 匹配
 *   "git status"     argv 前缀
 *   "/^rm\\b/"       对重建后的命令行做正则（表达"参数级别的差异"，如 find -delete）
 */
import type { ApiKind, LevelDefinition } from "./types";

/** 只读：不改目标文件的内容 / 元数据 / 存在性。 */
const READ_ONLY_SHELL = [
	// 看内容
	"cat",
	"tac",
	"head",
	"tail",
	"less",
	"more",
	"most",
	"bat",
	"nl",
	// 压缩流的只读读取
	"zcat",
	"zgrep",
	"bzcat",
	"xzcat",
	// 元数据 / 目录（列目录算 read）
	"stat",
	"ls",
	"dir",
	"eza",
	"tree",
	"du",
	"df",
	"file",
	"wc",
	"cksum",
	"sum",
	"readlink",
	"realpath",
	"basename",
	"dirname",
	"pwd",
	"getfacl",
	"lsattr",
	// 哈希 / 转储
	"md5",
	"md5sum",
	"sha1sum",
	"sha224sum",
	"sha256sum",
	"sha384sum",
	"sha512sum",
	"sha3sum",
	"shasum",
	"b2sum",
	"xxd",
	"od",
	"hexdump",
	"strings",
	"base64",
	// 比较
	"diff",
	"cmp",
	"comm",
	// 纯输出 / 条件判断（不碰文件；重定向写入另有档位判定）
	"echo",
	"printf",
	"true",
	"false",
	"test",
	"[",
	"seq",
	// 搜索 / 过滤
	"grep",
	"egrep",
	"fgrep",
	"rg",
	"ag",
	"ack",
	"cut",
	"tr",
	"sort",
	"uniq",
	"join",
	"paste",
	"column",
	"fold",
	"expand",
	"unexpand",
	// 查询
	"which",
	"type",
	"whereis",
	"id",
	"whoami",
	"groups",
	"uname",
	"sw_vers",
	"date",
	"printenv",
	"env",
	"hostname",
	"ps",
	// 结构化只读
	"jq",
	"yq",
	"xmllint",
	// 只改 shell 状态，不碰文件
	"cd",
	"pushd",
	"popd",
	// 带参数的例外：find / sed / tar / git 只有特定形态才是只读
	"/^find\\b(?![^\\n]*(?:-delete|-exec|-execdir|-ok|-fprint|-fprint0|-fprintf|-fls|--to-command))/",
	"/^sed\\b(?![^\\n]*(?:-i|--in-place))/",
	"/^tar\\b(?=[^\\n]*(?:\\s-t[a-zA-Z]*\\b|\\s--list\\b))(?![^\\n]*(?:--delete|--remove-files|--to-command|\\s-x\\b|\\s-c\\b))/",
	// git 只读子命令：容忍全局参数（`git -C <path> log` / `--git-dir=` …）
	"/^git\\b[^|;]*\\s(?:log|show|diff|status|blame|ls-files|ls-tree|ls-remote|reflog|cat-file|rev-parse|rev-list|describe|shortlog|show-ref|for-each-ref|whatchanged|name-rev|merge-base|verify-commit|check-ignore|count-objects)\\b/",
	"git log",
	"git show",
	"git diff",
	"git status",
	"git blame",
	"git ls-files",
	"git ls-tree",
	"git ls-remote",
	"git reflog",
	"git cat-file",
	"git rev-parse",
	"git rev-list",
	"git describe",
	"git shortlog",
	"git show-ref",
	"git for-each-ref",
	"git whatchanged",
	"git name-rev",
	"git merge-base",
	"git verify-commit",
	"git check-ignore",
	"git remote -v",
	"git branch --list",
	"git tag --list",
	"git count-objects",
	"git config --get",
	"git config --get-all",
	"git config --list",
];

/** 写（不含删）：内容或元数据变了，但文件还在。 */
const WRITE_EXTRA_SHELL = [
	// 复制 / 安装（ln 故意不进档：硬链会让新路径读到目标内容）
	"cp",
	"install",
	// rsync / zip / 7z 有"删除形态"，必须在 write 档显式排除（否则越权）
	"/^rsync\\b(?![^\\n]*--delete)/",
	"scp",
	"mktemp",
	// 新建 / 追加 / 清空内容（文件还在 → 写，不是删）
	"mkdir",
	"touch",
	"tee",
	"truncate",
	// 原地编辑
	"patch",
	"ed",
	"/^sed\\b[^\\n]*(?:-i|--in-place)/",
	"/^perl\\b[^\\n]*-[a-zA-Z]*i/",
	// 权限 / 属主
	"chmod",
	"chown",
	"chgrp",
	"chflags",
	"setfacl",
	"xattr",
	// 压缩 / 解包（--to-command / -I 会执行任意程序，永远不在档内）
	"gzip",
	"gunzip",
	"bzip2",
	"bunzip2",
	"xz",
	"unxz",
	"/^zip\\b(?![^\\n]*\\s-d\\b)/",
	"unzip",
	"/^7z\\b(?![^\\n]*\\sd\\b)/",
	"/^tar\\b(?!.*(?:--delete|--remove-files|--to-command|-I))(?=[^\\n]*\\s(?:-c|-x|-u|-r|--create|--extract|--append|--update))/",
	// 下载到文件（不带 -o/-O 只到 stdout = read）
	"/^curl\\b[^\\n]*(?:\\s-o\\s|\\s-o[A-Za-z]|\\s--output\\b|\\s-O\\b)/",
	"/^wget\\b/",
	// 解释器 / 构建工具 / 包管理：它们**会写**（产物、依赖、缓存），所以从 write 档起才允许；
	// read_only 档保持"不执行任意代码"（脚本能做的事太多，静态看不见）。
	// 真正碰受管路径时由 Phase 2 的 apis 白名单判读写删边界；`sh -c` 这类不给（另有 uninspectable 兜底）。
	"python",
	"python3",
	"python*",
	"node",
	"nodejs",
	"deno",
	"perl",
	"ruby",
	"php",
	"Rscript",
	"java",
	"javac",
	"mvn",
	"mvnw",
	"gradle",
	"gradlew",
	"make",
	"cmake",
	"npx",
	"poetry",
	// 包管理器：installed 形态算 write，但 remove/uninstall 属于 delete，必须排除
	"/^(?:bun|npm|yarn|pnpm)\\b(?![^\\n]*\\s(?:uninstall|remove)\\b)/",
	"/^pip3?\\b(?![^\\n]*\\s(?:uninstall|remove)\\b)/",
	"cargo",
	"rustc",
	"go",
	"gcc",
	"clang",
	"tsc",
	"eslint",
	"prettier",
	"jest",
	"vitest",
	"pytest",
	"/^(?:sh|bash|zsh|dash|ksh|fish)\\b(?![^\\n]*\\s-c\\b)/",
	"source",
	// 包管理（会写 node_modules / site-packages）
	"npm install",
	"npm i",
	"bun install",
	"bun add",
	"yarn add",
	"pnpm add",
	"pip install",
	"pip3 install",
	"cargo add",
	"go get",
	// git 写工作区（push 永不进档；checkout -- / restore 丢弃改动属于"删"，排除）
	"/^git\\b[^|;]*\\s(?:add|commit|stash|switch|merge|cherry-pick|apply|am|update-index)\\b/",
	"/^git\\b[^|;]*\\scheckout\\b(?!.*\\s--)/",
	"/^git\\b[^|;]*\\srestore\\b(?=[^\\n]*--staged)/",
];

/** 删：**目标消失**或不可恢复。注意 `truncate` 不在这里 —— 它只让内容消失（归「写」）。 */
const DELETE_EXTRA_SHELL = [
	"rm",
	"unlink",
	"rmdir",
	"shred",
	"srm",
	"mv",
	"/^find\\b[^\\n]*(?:-delete|-exec\\s+rm|-execdir\\s+rm)/",
	"/^tar\\b[^\\n]*(?:--delete|--remove-files)/",
	"/^zip\\b[^\\n]*\\s-d\\b/",
	"/^rsync\\b[^\\n]*--delete/",
	"/^git\\b[^|;]*\\s(?:rm|mv|reset\\s+--hard)\\b/",
	"/^git\\b[^|;]*\\sclean\\s+-(?=[a-zA-Z]*f)[a-zA-Z]+/",
	"/^git\\b[^|;]*\\s(?:checkout|restore)\\s+--\\s/",
	"/^7z\\b[^\\n]*\\sd\\b/",
	"/^(?:yarn|pnpm)\\s+remove\\b/",
	"/^npm\\s+(?:uninstall|remove)\\b/",
	"/^pip3?\\s+uninstall\\b/",
	"/^docker\\s+(?:rm|rmi)\\b/",
];

/**
 * 会碰到文件的 Cline 工具（新旧命名都收，换宿主/版本不至于误拒）：
 *   新版：read_files / editor / apply_patch
 *   旧版（VS Code 老内核、早期 SDK）：write_to_file / replace_in_file / search_files / list_files …
 *
 * 故意**不写**的：
 *   run_commands / execute_command / start_background_command —— 它们是"通道"，
 *     命令由 shell_commands 维度管；cline_tools 生成的规则只作用于文件主体，
 *     写进去是 no-op，反而容易被误读成"任意命令可碰"。
 *   web_fetch —— 不带文件路径，档位管不到（落到 defaults）。
 *   mcp_* —— 入参语义靠猜，默认不进档（要放行就写 custom）。
 */
const READ_ONLY_TOOLS = [
	"read_files",
	"list_files",
	"search_files",
	"list_code_definition_names",
	// background-terminal：只读插件自己的 job 目录（日志/状态）
	"get_background_command",
];
const WRITE_EXTRA_TOOLS = [
	"editor",
	"apply_patch",
	"write_to_file",
	"replace_in_file",
	"insert_content",
	// background-terminal：清理 job 元数据（只碰插件自己的目录；deleteLogs=true
	// 还需要"可删"档位，见 src/guard.ts 的 background-delete-needs-delete-level）
	"delete_background_command",
];

function union(...lists: readonly string[][]): string[] {
	const out: string[] = [];
	for (const list of lists) {
		for (const item of list) {
			if (!out.includes(item)) {
				out.push(item);
			}
		}
	}
	return out;
}

const WRITE_SHELL = union(READ_ONLY_SHELL, WRITE_EXTRA_SHELL);
const DELETE_SHELL = union(WRITE_SHELL, DELETE_EXTRA_SHELL);

export const BUILTIN_LEVELS: Record<string, LevelDefinition> = {
	no_read: {
		description: "不可读：连列目录 / stat 都不允许",
		shellCommands: { allow: [] },
		clineTools: { allow: [] },
		apis: { allowKinds: [] },
	},
	read_only: {
		description: "只读：能看内容与元数据，目标字节不变",
		shellCommands: { allow: READ_ONLY_SHELL },
		clineTools: { allow: READ_ONLY_TOOLS },
		apis: { allowKinds: ["read"] },
	},
	write_no_delete: {
		description: "可写（不含删）：能改内容 / 元数据，但不能让目标消失",
		shellCommands: { allow: WRITE_SHELL },
		clineTools: { allow: union(READ_ONLY_TOOLS, WRITE_EXTRA_TOOLS) },
		apis: { allowKinds: ["read", "write"] },
	},
	delete: {
		description: "可删：读 + 写 + 删",
		shellCommands: { allow: DELETE_SHELL },
		clineTools: { allow: union(READ_ONLY_TOOLS, WRITE_EXTRA_TOOLS) },
		apis: { allowKinds: ["read", "write", "delete"] },
	},
};

/** 四档的阶梯顺序（越靠后越宽松）；覆盖率测试用它验证"合集"关系。 */
export const LEVEL_LADDER = [
	"no_read",
	"read_only",
	"write_no_delete",
	"delete",
] as const;

/** `custom` 不是档位，是"用 v3 的内联规则"的标记。 */
export const CUSTOM_LEVEL = "custom";

export const LEVEL_NAMES = Object.keys(BUILTIN_LEVELS);


export type { ApiKind };

/** 脚本里出现的一个 API：属于读 / 写 / 删 / 看不透（opaque）。 */
export interface ApiRule {
	kind: ApiKind | "opaque";
	/** 哪种语言的内容（覆盖率报告按它分组）。 */
	lang: "python" | "node" | "java" | "shell" | "any";
	/** 正则源码（不含 /…/ 定界符）。 */
	pattern: string;
	/** 报告里给人看的名字。 */
	note: string;
	/**
	 * 语法在多种语言里都会出现（例如 shell 的 `>` 重定向 vs JS 的 `a > b`）。
	 * 只在**语言确定**时才判；未知语言时跳过，避免误报。
	 */
	ambiguous?: boolean;
}

function rule(
	lang: ApiRule["lang"],
	kind: ApiRule["kind"],
	note: string,
	pattern: string,
	ambiguous = false,
): ApiRule {
	return { lang, kind, note, pattern, ambiguous };
}

// ── Python ────────────────────────────────────────────────────────────────
const PYTHON_APIS: ApiRule[] = [
	// read
	rule("python", "read", "open(...,'r')", "\\bopen\\s*\\([^)]*[\"']r"),
	rule("python", "read", "io.open(...,'r')", "\\bio\\.open\\s*\\([^)]*[\"']r"),
	rule("python", "read", "Path.read_text/read_bytes", "\\.read_(?:text|bytes)\\s*\\("),
	rule("python", "read", ".read()/.readline()/.readlines()", "\\.read(?:line|lines)?\\s*\\("),
	rule("python", "read", "os.listdir/scandir/walk/fwalk", "\\bos\\.(?:listdir|scandir|walk|fwalk)\\b"),
	rule("python", "read", "glob/iglob", "\\bglob\\.(?:glob|iglob)\\b"),
	rule("python", "read", "Path.glob/rglob/iterdir", "\\.(?:glob|rglob|iterdir)\\s*\\("),
	rule("python", "read", "os.stat/lstat/access", "\\bos\\.(?:stat|lstat|access)\\b"),
	rule("python", "read", "os.path.exists/getsize/…", "\\bos\\.path\\.(?:exists|isdir|isfile|islink|getsize|getmtime|getatime|getctime|samefile)\\b"),
	rule("python", "read", "json.load/yaml.safe_load/toml.load", "\\b(?:json\\.load|yaml\\.safe_load|yaml\\.load|toml\\.load)\\b"),
	rule("python", "read", "csv.reader/DictReader", "\\bcsv\\.(?:reader|DictReader)\\b"),
	rule("python", "read", "pandas.read_*", "\\bpandas\\.read_\\w+"),
	rule("python", "read", "openpyxl.load_workbook", "\\bopenpyxl\\.load_workbook\\b"),
	rule("python", "read", "PIL.Image.open", "\\bImage\\.open\\s*\\("),
	rule("python", "read", "hashlib/md5/sha", "\\b(?:hashlib|md5|sha1|sha256)\\."),
	rule("python", "read", "mmap", "\\bmmap\\.mmap\\s*\\("),
	rule("python", "read", "fileinput.input", "\\bfileinput\\.input\\b"),
	// write
	rule("python", "write", "open(...,'w'/'a'/'x')", "\\bopen\\s*\\([^)]*[\"'][wax]"),
	rule("python", "write", "io.open(...,'w'/'a'/'x')", "\\bio\\.open\\s*\\([^)]*[\"'][wax]"),
	rule("python", "write", "Path.write_text/write_bytes", "\\.write_(?:text|bytes)\\s*\\("),
	rule("python", "write", "os.makedirs/os.mkdir", "\\bos\\.(?:mkdir|makedirs)\\b"),
	rule("python", "write", "Path.mkdir/touch/symlink_to/hardlink_to", "\\.(?:mkdir|touch|symlink_to|hardlink_to)\\s*\\("),
	rule("python", "write", "os.chmod/chown/utime", "\\bos\\.(?:chmod|chown|utime)\\b"),
	rule("python", "write", "os.symlink/link", "\\bos\\.(?:symlink|link)\\b"),
	rule("python", "write", "os.open(O_WRONLY/O_RDWR/O_CREAT)", "\\bos\\.open\\s*\\([^)]*O_(?:WRONLY|RDWR|CREAT|APPEND)"),
	rule("python", "write", "os.write/pwrite", "\\bos\\.(?:write|pwrite)\\s*\\("),
	rule("python", "write", "shutil.copy*/copytree", "\\bshutil\\.(?:copy\\w*|copytree)\\s*\\("),
	rule("python", "write", "tarfile/zipfile", "\\b(?:tarfile|zipfile)\\."),
	rule("python", "write", "pickle.dump/json.dump/yaml.dump", "\\b(?:pickle|json|yaml)\\.dump\\b"),
	rule("python", "write", "csv.writer/DictWriter", "\\bcsv\\.(?:writer|DictWriter)\\b"),
	rule("python", "write", "to_csv/to_excel/to_json/to_parquet/save", "\\.(?:to_csv|to_excel|to_json|to_parquet|to_pickle|save)\\s*\\("),
	rule("python", "write", "tempfile.mkstemp/mkdtemp/NamedTemporary", "\\btempfile\\.(?:mkstemp|mkdtemp|NamedTemporary\\w*|TemporaryDirectory)\\b"),
	rule("python", "write", "logging.FileHandler", "\\blogging\\.FileHandler\\b"),
	// delete
	rule("python", "delete", "os/posix.remove/unlink/rmdir", "\\b(?:os|posix)\\.(?:remove|unlink|rmdir|removedirs)\\b"),
	rule("python", "delete", "from os import remove（别名）", "from\\s+os\\s+import\\s+[^\\n]*\\b(?:remove|unlink|rmdir|removedirs|rename|replace)\\b"),
	rule("python", "write", "from os import truncate", "from\\s+os\\s+import\\s+[^\\n]*\\btruncate\\b"),
	rule("python", "delete", "shutil.rmtree/move", "\\bshutil\\.(?:rmtree|move)\\b"),
	rule("python", "delete", "Path.unlink/rmdir", "\\.(?:unlink|rmdir)\\s*\\("),
	rule("python", "delete", "os.replace/rename(s)", "\\bos\\.(?:replace|renames?)\\b"),
	rule("python", "write", "os.truncate/ftruncate（只清内容）", "\\bos\\.(?:truncate|ftruncate)\\b"),
	rule("python", "delete", "Path.rename/replace", "\\.(?:rename|replace)\\s*\\("),
];

// ── Node / TypeScript ─────────────────────────────────────────────────────
const NODE_APIS: ApiRule[] = [
	rule("node", "read", "fs.readFile(Sync)", "\\breadFile(?:Sync)?\\s*\\("),
	rule("node", "read", "fs.createReadStream", "\\bcreateReadStream\\b"),
	rule("node", "read", "fs.readdir(Sync)", "\\breaddir(?:Sync)?\\s*\\("),
	rule("node", "read", "fs.stat/lstat/access/exists", "\\b(?:lstat|stat|access|exists)(?:Sync)?\\s*\\("),
	rule("node", "read", "fs.realpath(Sync)", "\\brealpath(?:Sync)?\\s*\\("),
	rule("node", "read", "fs.promises.read*", "\\bfs\\.promises\\.(?:readFile|readdir|stat|lstat|access)\\b"),
	rule("node", "write", "fs.writeFile(Sync)", "\\bwriteFile(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.appendFile(Sync)", "\\bappendFile(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.write(Sync)/writev", "\\bwrite(?:v)?Sync\\s*\\("),
	rule("node", "write", "fs.mkdir(Sync)", "\\bmkdir(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.copyFile(Sync)", "\\bcopyFile(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.createWriteStream", "\\bcreateWriteStream\\b"),
	rule("node", "write", "fs.chmod/chown/utimes", "\\b(?:chmod|chown|utimes)(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.symlink/link", "\\b(?:symlink|link)(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.promises.write*", "\\bfs\\.promises\\.(?:writeFile|appendFile|mkdir|copyFile|chmod|chown|utimes|symlink|link)\\b"),
	rule("node", "delete", "fs.unlink/rm/rmdir", "\\b(?:unlink|rm|rmdir)(?:Sync)?\\s*\\("),
	rule("node", "delete", "fs.rename", "\\brename(?:Sync)?\\s*\\("),
	rule("node", "delete", "fs.promises.unlink/rm", "\\bfs\\.promises\\.(?:unlink|rm|rmdir|rename)\\b"),
	rule("node", "write", "fs.truncate（只清内容）", "\\btruncate(?:Sync)?\\s*\\("),
	rule("node", "write", "fs.promises.truncate", "\\bfs\\.promises\\.truncate\\b"),
	// 方括号取值：`fs["unlinkSync"](p)` / `fs.promises["rm"](p)` —— 属性名不再出现在 `.` 后面。
	rule("node", "delete", "fs[\"unlinkSync\"] 等方括号取值", "\\[\\s*[\"'](?:unlink|rm|rmdir|rename)(?:Sync)?[\"']\\s*\\]"),
	rule("node", "write", "fs[\"writeFileSync\"] 等方括号取值", "\\[\\s*[\"'](?:writeFile|appendFile|open|createWriteStream|mkdir|copyFile|chmod|chown|utimes|symlink|link|truncate)(?:Sync)?[\"']\\s*\\]"),
	// 别名导入：`import { unlinkSync as u }` / `const { rmSync: x } = fs` —— 名字还在，只是没有 `(`。
	rule("node", "delete", "别名导入 unlinkSync/rmSync/rmdirSync", "\\b(?:unlinkSync|rmSync|rmdirSync)\\b"),
	rule("node", "write", "别名导入 writeFileSync/appendFileSync", "\\b(?:writeFileSync|appendFileSync|openSync|truncateSync)\\b"),
	// `fs.openSync(p, "w")`：只有带写/追加旗标才算写，`"r"` 仍是读。
	rule("node", "write", "fs.openSync(…,\"w\"/\"a\")", "\\bopenSync\\s*\\([^)]*[\"'][wa]"),
	// Deno 运行时（.ts 会按 node 语言扫）
	rule("node", "delete", "Deno.remove/rename", "\\bDeno\\.(?:remove|removeSync|rename|renameSync)\\b"),
	rule("node", "write", "Deno.writeTextFile/writeFile/create", "\\bDeno\\.(?:truncate|truncateSync|writeTextFile|writeTextFileSync|writeFile|writeFileSync|create|createSync|mkdir|mkdirSync)\\b"),
	rule("node", "read", "Deno.readTextFile/readFile", "\\bDeno\\.(?:readTextFile|readTextFileSync|readFile|readFileSync)\\b"),
];


// ── Java ──────────────────────────────────────────────────────────────────
const JAVA_APIS: ApiRule[] = [
	rule("java", "read", "Files.readAllBytes/readString/readAllLines", "Files\\.read(?:AllBytes|String|AllLines)"),
	rule("java", "read", "Files.newBufferedReader/newInputStream/lines", "Files\\.(?:newBufferedReader|newInputStream|lines)\\b"),
	rule("java", "read", "Files.exists/size/isDirectory/getLastModifiedTime", "Files\\.(?:exists|size|isDirectory|isRegularFile|getLastModifiedTime|readAttributes)\\b"),
	rule("java", "read", "new FileInputStream/FileReader", "new\\s+(?:FileInputStream|FileReader)\\b"),
	rule("java", "read", "RandomAccessFile(\"r\")", "new\\s+RandomAccessFile\\s*\\([^)]*\"r\""),
	rule("java", "read", "File.list/listFiles/length/exists", "(?:File\\.list(?:Files)?|File\\.length|File\\.exists|File\\.isFile|File\\.isDirectory)\\b"),
	rule("java", "read", "Files.list/walk/newDirectoryStream", "Files\\.(?:list|walk|newDirectoryStream)\\b"),
	rule("java", "read", "ImageIO.read", "ImageIO\\.read"),
	rule("java", "read", "BufferedReader.readLine", "\\.readLine\\s*\\("),
	rule("java", "write", "Files.write/writeString", "Files\\.write(?:String)?"),
	rule("java", "write", "Files.newOutputStream/newBufferedWriter", "Files\\.new(?:OutputStream|BufferedWriter)"),
	rule("java", "write", "Files.createFile/createDirectory/createDirectories", "Files\\.create(?:File|Directory|Directories)"),
	rule("java", "write", "Files.copy", "Files\\.copy"),
	rule("java", "write", "Files.setPosixFilePermissions/setLastModifiedTime", "Files\\.set(?:PosixFilePermissions|LastModifiedTime)"),
	rule("java", "write", "new FileOutputStream/FileWriter/PrintWriter", "new\\s+(?:FileOutputStream|FileWriter|PrintWriter)\\b"),
	rule("java", "write", "File.createNewFile/mkdir/setWritable", "(?:File\\.createNewFile|File\\.mkdirs?|File\\.set(?:Writable|Readable|Executable|LastModified))\\b"),
	rule("java", "write", "RandomAccessFile(\"rw\")", "new\\s+RandomAccessFile\\s*\\([^)]*\"rw\""),
	rule("java", "write", "FileChannel.open(WRITE/APPEND/CREATE)", "FileChannel\\.open[^;]*StandardOpenOption\\.(?:WRITE|APPEND|CREATE)"),
	rule("java", "delete", "Files.delete/deleteIfExists", "Files\\.delete(?:IfExists)?"),
	rule("java", "delete", "File.delete/deleteOnExit", "File\\.delete(?:OnExit)?"),
	rule("java", "delete", "x.delete()（变量接收者）", "\\.delete\\s*\\(\\s*\\)"),
	rule("java", "delete", "Files.move", "Files\\.move"),
	rule("java", "delete", "File.renameTo", "\\.renameTo\\s*\\("),
];

// ── Shell（脚本内容里又调命令行）──────────────────────────────────────────
const SHELL_APIS: ApiRule[] = [
	rule("shell", "read", "cat/head/tail/less/more/bat/nl", "(?:^|[\\s;|&])(?:cat|tac|head|tail|less|more|most|bat|nl)\\s"),
	rule("shell", "read", "zcat/bzcat/xzcat", "(?:^|[\\s;|&])(?:zcat|bzcat|xzcat)\\s"),
	rule("shell", "read", "ls/stat/du/df/file/wc/tree", "(?:^|[\\s;|&])(?:ls|stat|du|df|file|wc|tree|readlink|realpath)\\s"),
	rule("shell", "read", "md5sum/sha256sum/xxd/od/strings", "(?:^|[\\s;|&])(?:md5sum|sha1sum|sha256sum|sha512sum|shasum|xxd|od|hexdump|strings)\\s"),
	rule("shell", "read", "grep/egrep/fgrep/rg/ag", "(?:^|[\\s;|&])(?:grep|egrep|fgrep|rg|ag|ack)\\s"),
	rule("shell", "read", "cut/tr/sort/uniq/join/paste", "(?:^|[\\s;|&])(?:cut|tr|sort|uniq|join|paste|column|fold)\\s"),
	rule("shell", "read", "diff/cmp/comm", "(?:^|[\\s;|&])(?:diff|cmp|comm)\\s"),
	rule("shell", "read", "jq/yq/xmllint", "(?:^|[\\s;|&])(?:jq|yq|xmllint)\\s"),
	rule("shell", "read", "sed（无 -i）", "(?:^|[\\s;|&])sed\\s(?![^\\n]*(?:-i|--in-place))"),
	rule("shell", "read", "find（无 -delete/-exec）", "(?:^|[\\s;|&])find\\s(?![^\\n]*(?:-delete|-exec|-execdir|-ok|-fprint|--to-command))"),
	rule("shell", "read", "tar -t（列清单）", "(?:^|[\\s;|&])tar\\s+(?=-[a-zA-Z]*t)(?![^\\n]*(?:--delete|--remove-files|--to-command|\\s-I\\b|-[a-zA-Z]*[cxur]))"),
	rule("shell", "read", "git log/show/diff/status/blame", "(?:^|[\\s;|&])git\\b[^|;\\n]*\\s(?:log|show|diff|status|blame|ls-files|reflog|cat-file|rev-parse)\\b"),
	rule("shell", "write", "tee", "(?:^|[\\s;|&])tee\\s"),
	rule("shell", "write", "truncate / dd of=（只清内容，文件还在）", "(?:^|[\\s;|&])(?:truncate\\s|dd\\s[^\\n]*\\bof=)"),
	rule("shell", "write", "sed -i / perl -pi", "(?:^|[\\s;|&])(?:sed\\s+[^\\n]*(?:-i|--in-place)|perl\\s+[^\\n]*-[a-zA-Z]*i)"),
	rule("shell", "write", "cp/install/rsync/scp/mktemp", "(?:^|[\\s;|&])(?:cp|install|rsync|scp|mktemp)\\s"),
	rule("shell", "write", "mkdir/touch/patch/ed", "(?:^|[\\s;|&])(?:mkdir|touch|patch|ed)\\s"),
	rule("shell", "write", "chmod/chown/chgrp/setfacl/xattr", "(?:^|[\\s;|&])(?:chmod|chown|chgrp|chflags|setfacl|xattr)\\s"),
	rule("shell", "write", "gzip/gunzip/zip/unzip/7z", "(?:^|[\\s;|&])(?:gzip|gunzip|bzip2|bunzip2|xz|unxz|zip|unzip|7z)\\s"),
	rule("shell", "write", "tar -c/-x/-u/-r", "(?:^|[\\s;|&])tar\\s+(?=-[a-zA-Z]*[cxur])(?![^\\n]*(?:--delete|--remove-files|--to-command|\\s-I\\b))"),
	rule("shell", "write", "curl -o/-O / wget", "(?:^|[\\s;|&])(?:curl\\s+(?=[^\\n]*(?:-o\\s|-O\\b|--output\\b))|wget\\s)"),
	rule("shell", "write", "重定向 > / >>（非 /dev/）", "(?:^|[^&>])>{1,2}\\s*(?!/dev/)[^\\s;&|]+", true),
	rule("shell", "delete", "rm/unlink/rmdir/shred/srm", "(?:^|[\\s;|&])(?:rm|unlink|rmdir|shred|srm)\\s"),
	rule("shell", "delete", "mv", "(?:^|[\\s;|&])mv\\s"),
	rule("shell", "delete", "find -delete / -exec rm", "(?:^|[\\s;|&])find\\s[^\\n]*(?:-delete|-exec\\s+rm)"),
	rule("shell", "delete", "tar --delete / zip -d / rsync --delete", "(?:^|[\\s;|&])(?:tar\\s[^\\n]*--delete|zip\\s+(?=-[a-zA-Z]*d)|rsync\\s[^\\n]*--delete)"),
	rule("shell", "delete", "git reset --hard / clean -f / rm", "(?:^|[\\s;|&])git\\b[^|;\\n]*\\s(?:reset\\s+--hard|clean\\s+-[a-zA-Z]*f|rm|mv)\\b"),
];


// ── 看不透 / 动态：任何档位都 deny（A3）───────────────────────────────────
const OPAQUE_APIS: ApiRule[] = [
	rule("python", "opaque", "exec()/eval()/compile()", "(?<![\\w.])(?:exec|eval|compile)\\s*\\("),
	rule("python", "opaque", "__import__/getattr/globals/locals", "\\b(?:__import__|getattr|globals\\s*\\(|locals\\s*\\()"),
	rule("python", "opaque", "importlib.import_module/reload", "\\bimportlib\\.(?:import_module|reload)\\b"),
	rule("python", "opaque", "subprocess/os.system/popen", "\\b(?:subprocess|os\\.system|os\\.popen)\\b"),
	rule("python", "opaque", "os.exec*/os.spawn*/fork", "\\b(?:os|posix)\\.(?:exec\\w*|spawn\\w*|fork|forkpty|posix_spawn\\w*)\\b"),
	rule("python", "opaque", "ctypes/marshal/pickle.load(s)", "\\b(?:ctypes|marshal|pickle\\.loads?)\\b"),
	rule("python", "opaque", "operator.attrgetter / object.__getattribute__", "\\b(?:operator\\.)?(?:attrgetter|__getattribute__)\\b|__builtins__"),
	rule("python", "opaque", "动态取属性 os[\"remove\"] / vars()/__dict__", "\\[\\s*[\"'](?:remove|unlink|rmdir|removedirs|rename|replace|truncate|system|popen|exec|eval|open)[\"']\\s*\\]"),
	rule("python", "opaque", "base64/fromhex/unhexlify/codecs.decode", "\\b(?:base64|b64decode|fromhex|unhexlify|codecs\\.decode)\\b"),
	rule("python", "opaque", "chr()/bytes()/bytearray()", "\\b(?:chr|bytes|bytearray)\\s*\\("),
	rule("python", "opaque", "环境变量/argv/stdin", "\\b(?:os\\.environ|os\\.getenv|sys\\.argv|sys\\.stdin|input\\s*\\()"),
	rule("python", "opaque", "倒序切片 / 字符串拼接", "(?:\\[::\\s*-1\\s*\\]|[\"']\\s*\\+\\s*[\"'])"),
	rule("python", "opaque", "网络外发（requests/urllib/socket/http）", "\\b(?:requests|urllib|urlopen|http\\.client|socket|httpx|aiohttp)\\b"),
	rule("node", "opaque", "eval / new Function", "\\b(?:eval\\s*\\(|new\\s+Function)"),
	rule("node", "opaque", "child_process/execSync/spawnSync/execFile", "\\b(?:child_process|execSync|spawnSync|execFile)\\b"),
	rule("node", "opaque", "vm.runInNewContext/runInContext/compileFunction", "\\b(?:runInNewContext|runInThisContext|runInContext|compileFunction)\\b|require\\(\\s*[\"'](?:node:)?vm[\"']\\s*\\)|from\\s+[\"'](?:node:)?vm[\"']"),
	rule("node", "opaque", "Buffer.from/String.fromCharCode", "\\b(?:Buffer\\.from|String\\.fromCharCode)\\b"),
	rule("node", "opaque", "process.env/argv/stdin", "\\b(?:process\\.env|process\\.argv|process\\.stdin)\\b"),
	rule("node", "opaque", "网络外发（fetch/XMLHttpRequest/http）", "\\b(?:fetch\\s*\\(|XMLHttpRequest|https?\\.request|node-fetch|axios)\\b"),
	rule("java", "opaque", "Runtime.getRuntime/ProcessBuilder", "\\b(?:Runtime\\.getRuntime|ProcessBuilder)\\b"),
	rule("java", "opaque", "Class.forName/Method.invoke/ScriptEngine", "\\b(?:Class\\.forName|Method\\.invoke|ScriptEngine)\\b"),
	rule("java", "opaque", "Base64/URLDecoder", "\\b(?:Base64|URLDecoder)\\."),
	rule("java", "opaque", "网络外发（HttpClient/URL/Socket）", "\\b(?:HttpClient|HttpURLConnection|new\\s+URL\\s*\\(|new\\s+Socket)\\b"),
	rule("shell", "opaque", "命令替换 $(...) / 反引号", "(?:\\$\\s*\\(|`)"),
	rule("shell", "opaque", "xargs", "(?:^|[\\s;|&])xargs\\s"),
	rule("shell", "opaque", "sh -c / bash -c / eval", "(?:^|[\\s;|&])(?:(?:sh|bash|zsh|dash|ksh)\\s+-c|eval\\s)"),
	rule("shell", "opaque", "source / . 加载别的脚本", "(?:^|[\\s;|&])(?:source|\\.)\\s+\\S"),
	rule("shell", "opaque", "exec / nohup 包装", "(?:^|[\\s;|&])(?:exec|nohup)\\s"),
];

/**
 * 脚本内容里的 API 词表（Phase 2）。
 *
 * 不再用"全局 DESTRUCTIVE/DYNAMIC 布尔判断"，而是把每个 API 归到 read / write / delete 三类，
 * 由档位决定允许哪几类；`opaque`（代码执行 / 解码 / 动态拼路径 / 网络外发）任何档位都 deny。
 */
export const API_RULES: ApiRule[] = [
	...PYTHON_APIS,
	...NODE_APIS,
	...JAVA_APIS,
	...SHELL_APIS,
	...OPAQUE_APIS,
];

/** 四档默认允许的 API 类别。 */
export const LEVEL_API_KINDS: Record<string, ApiKind[]> = {
	no_read: [],
	read_only: ["read"],
	write_no_delete: ["read", "write"],
	delete: ["read", "write", "delete"],
};

/** `write` 是 `write_no_delete` 的旧名（保留兼容）。 */
export const LEVEL_ALIASES: Record<string, string> = {
	write: "write_no_delete",
};

