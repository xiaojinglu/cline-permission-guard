/**
 * v4「档位制」的内置档位定义。
 *
 * 设计不变量（见 DESIGN-v4-levels.md）：
 *   I1 四档只产出 allow/deny，永不 ask（ask 只能写在 custom 组里）
 *   I2 档位全覆盖：没进 allow 的一律 deny（展开时自动补兜底 deny）
 *   I3 档位内的 unanalyzable 强制 deny
 *   I4 `write` 不含 delete
 *
 * 这里的 pattern 与 v3 的 `match` 完全同构：
 *   "cat"            program(basename) 匹配
 *   "git status"     argv 前缀
 *   "/^rm\\b/"       对重建后的命令行做正则（用来表达"参数级别的差异"，比如 find -delete）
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
	// 元数据 / 目录（列目录算 read，已和你确认）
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
	"readlink",
	"realpath",
	"basename",
	"dirname",
	"pwd",
	// 哈希 / 转储
	"md5",
	"md5sum",
	"shasum",
	"sha1sum",
	"sha256sum",
	"sha512sum",
	"b2sum",
	"xxd",
	"od",
	"hexdump",
	"strings",
	// 比较
	"diff",
	"cmp",
	"comm",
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
	// 带参数的例外：find/sed/tar/git 只有特定形态才是只读
	"/^find\\b(?![^\\n]*(?:-delete|-exec|-execdir|-ok|-fprint|-fprint0|-fprintf|-fls|--to-command))/",
	"/^sed\\b(?![^\\n]*(?:-i|--in-place))/",
	"/^tar\\b(?=[^\\n]*(?:\\s-t\\b|\\s-tv\\b|--list))(?![^\\n]*(?:--delete|--remove-files|--to-command|\\s-x\\b|\\s-c\\b))/",
	"git log",
	"git show",
	"git diff",
	"git status",
	"git blame",
	"git ls-files",
	"git ls-tree",
	"git reflog",
	"git cat-file",
	"git rev-parse",
	"git describe",
	"git shortlog",
	"git show-ref",
	"git for-each-ref",
	"git remote -v",
	"git branch --list",
	"git tag --list",
	"git count-objects",
	"git check-ignore",
];

/** 写（不含删）：内容或元数据变了，但文件还在。 */
const WRITE_EXTRA_SHELL = [
	"cp",
	"install",
	"rsync",
	"scp",
	"mkdir",
	"touch",
	"tee",
	"patch",
	"ed",
	"chmod",
	"chown",
	"chgrp",
	"chflags",
	"setfacl",
	"xattr",
	"gzip",
	"gunzip",
	"bzip2",
	"bunzip2",
	"xz",
	"unxz",
	"zip",
	"unzip",
	"7z",
	// 原地编辑
	"/^sed\\b[^\\n]*(?:-i|--in-place)/",
	"/^perl\\b[^\\n]*-[a-zA-Z]*i/",
	// 打包/解包（--to-command / -I 会执行任意程序，永远不在此档）
	"/^tar\\b(?!.*(?:--delete|--remove-files|--to-command|-I))(?=[^\\n]*\\s(?:-c|-x|-u|-r|--create|--extract|--append|--update))/",
	// 下载到文件（不带 -o/-O 只是 stdout = read）
	"/^curl\\b[^\\n]*(?:\\s-o\\s|\\s-o[A-Za-z]|\\s--output\\b|\\s-O\\b)/",
	"/^wget\\b/",
	// 包管理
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
	// git 写工作区（push 永不进档）
	"/^git\\s+(?:add|commit|checkout|restore|stash|switch|merge|cherry-pick|apply|am)\\b/",
];

/** 删：目标消失或不可恢复。 */
const DELETE_EXTRA_SHELL = [
	"rm",
	"unlink",
	"rmdir",
	"shred",
	"srm",
	"mv",
	"truncate",
	"/^find\\b[^\\n]*(?:-delete|-exec\\s+rm|-execdir\\s+rm)/",
	"/^tar\\b[^\\n]*(?:--delete|--remove-files)/",
	"/^zip\\b[^\\n]*\\s-d\\b/",
	"/^rsync\\b[^\\n]*--delete/",
	"/^git\\s+(?:reset\\s+--hard|clean\\s+-[a-zA-Z]*f|checkout\\s+--\\s)/",
	"/^npm\\s+(?:uninstall|remove)\\b/",
	"/^pip3?\\s+uninstall\\b/",
	"/^docker\\s+(?:rm|rmi)\\b/",
];

const READ_ONLY_TOOLS = ["read_files"];
const WRITE_EXTRA_TOOLS = ["editor", "apply_patch"];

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

export type { ApiKind };
export interface ApiRule {
	kind: ApiKind | "opaque";
	pattern: string;
	/** 报告里给人看的名字。 */
	note: string;
}

/**
 * 脚本内容里的 API 词表（Phase 2）。
 *
 * 档位制不再用"全局 DESTRUCTIVE/DYNAMIC 布尔判断"，而是把每个 API 归到
 * read / write / delete 三类，由档位决定允许哪几类：
 *   no_read → 一类都不允许；read_only → read；write_no_delete → read+write；delete → 三类全给
 * `opaque`（代码执行 / 解码 / 动态拼路径）在任何档位都 deny。
 */
export const API_RULES: ApiRule[] = [
	// ── Python ────────────────────────────────────────────────────────────
	{ kind: "read", note: "open(...,'r')", pattern: "\\bopen\\s*\\([^)]*[\"']r" },
	{ kind: "read", note: "Path.read_text", pattern: "\\.read_text\\s*\\(" },
	{ kind: "read", note: "Path.read_bytes", pattern: "\\.read_bytes\\s*\\(" },
	{ kind: "read", note: ".readlines()", pattern: "\\.readlines\\s*\\(" },
	{ kind: "read", note: ".read()", pattern: "\\.read\\s*\\(\\s*\\)" },
	{ kind: "read", note: "os.listdir/scandir/walk", pattern: "\\bos\\.(?:listdir|scandir|walk)\\b" },
	{ kind: "read", note: "glob", pattern: "\\bglob\\." },
	{ kind: "read", note: "os.stat", pattern: "\\bos\\.stat\\b" },
	{ kind: "read", note: "os.path.getsize", pattern: "\\bos\\.path\\.getsize\\b" },
	{ kind: "read", note: "json.load", pattern: "\\bjson\\.load\\b" },
	{ kind: "read", note: "yaml.safe_load", pattern: "\\byaml\\.safe_load\\b" },
	{ kind: "read", note: "csv.reader", pattern: "\\bcsv\\.reader\\b" },
	{ kind: "read", note: "pandas.read_*", pattern: "\\bpandas\\.read_\\w+" },
	{ kind: "read", note: "openpyxl.load_workbook", pattern: "\\bopenpyxl\\.load_workbook\\b" },
	{ kind: "read", note: "hashlib", pattern: "\\bhashlib\\." },
	{ kind: "write", note: "open(...,'w'/'a'/'x')", pattern: "\\bopen\\s*\\([^)]*[\"'][wax]" },
	{ kind: "write", note: "Path.write_text/write_bytes", pattern: "\\.write_(?:text|bytes)\\s*\\(" },
	{ kind: "write", note: "os.makedirs/os.mkdir", pattern: "\\bos\\.mkdir(?:s)?\\b" },
	{ kind: "write", note: "shutil.copy*", pattern: "\\bshutil\\.copy\\w*\\s*\\(" },
	{ kind: "write", note: "os.chmod/chown/utime", pattern: "\\bos\\.(?:chmod|chown|utime)\\b" },
	{ kind: "write", note: "os.symlink/link", pattern: "\\bos\\.(?:symlink|link)\\b" },
	{ kind: "write", note: "tarfile/zipfile", pattern: "\\b(?:tarfile|zipfile)\\." },
	{ kind: "write", note: "pickle.dump/json.dump", pattern: "\\b(?:pickle|json)\\.dump\\b" },
	{ kind: "write", note: "csv.writer", pattern: "\\bcsv\\.writer\\b" },
	{ kind: "write", note: "to_csv/to_excel/save", pattern: "\\.(?:to_csv|to_excel|save)\\s*\\(" },
	{ kind: "delete", note: "os.remove/unlink/rmdir", pattern: "\\bos\\.(?:remove|unlink|rmdir|removedirs)\\b" },
	{ kind: "delete", note: "shutil.rmtree", pattern: "\\bshutil\\.rmtree\\b" },
	{ kind: "delete", note: "Path.unlink/rmdir", pattern: "\\.(?:unlink|rmdir)\\s*\\(" },
	{ kind: "delete", note: "os.truncate/replace/rename", pattern: "\\bos\\.(?:truncate|replace|rename)\\b" },

	// ── Node / TypeScript ─────────────────────────────────────────────────
	{ kind: "read", note: "fs.readFile(Sync)", pattern: "\\breadFile(?:Sync)?\\s*\\(" },
	{ kind: "read", note: "fs.createReadStream", pattern: "\\bcreateReadStream\\b" },
	{ kind: "read", note: "fs.readdir(Sync)", pattern: "\\breaddir(?:Sync)?\\s*\\(" },
	{ kind: "read", note: "fs.stat(Sync)", pattern: "\\b(?:lstat|stat)Sync\\s*\\(|\\bstat\\s*\\(" },
	{ kind: "read", note: "fs.access(Sync)", pattern: "\\baccess(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.writeFile(Sync)", pattern: "\\bwriteFile(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.appendFile(Sync)", pattern: "\\bappendFile(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.mkdir(Sync)", pattern: "\\bmkdir(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.copyFile(Sync)", pattern: "\\bcopyFile(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.createWriteStream", pattern: "\\bcreateWriteStream\\b" },
	{ kind: "write", note: "fs.chmod/chown/utimes", pattern: "\\b(?:chmod|chown|utimes)(?:Sync)?\\s*\\(" },
	{ kind: "write", note: "fs.symlink/link", pattern: "\\b(?:symlink|link)(?:Sync)?\\s*\\(" },
	{ kind: "delete", note: "fs.unlink/rm/rmdir", pattern: "\\b(?:unlink|rm|rmdir)(?:Sync)?\\s*\\(" },
	{ kind: "delete", note: "fs.truncate/rename", pattern: "\\b(?:truncate|rename)(?:Sync)?\\s*\\(" },

	// ── Java ──────────────────────────────────────────────────────────────
	{ kind: "read", note: "Files.readAllBytes/readString", pattern: "Files\\.read(?:AllBytes|String)" },
	{ kind: "read", note: "Files.newBufferedReader", pattern: "Files\\.newBufferedReader" },
	{ kind: "read", note: "new FileInputStream", pattern: "new\\s+FileInputStream" },
	{ kind: "read", note: "RandomAccessFile(\"r\")", pattern: "new\\s+RandomAccessFile\\s*\\([^)]*\"r\"" },
	{ kind: "read", note: "File.list / Files.list/walk", pattern: "(?:File\\.list(?:Files)?|Files\\.(?:list|walk))\\b" },
	{ kind: "read", note: "ImageIO.read", pattern: "ImageIO\\.read" },
	{ kind: "write", note: "Files.write/writeString", pattern: "Files\\.write(?:String)?" },
	{ kind: "write", note: "Files.newOutputStream", pattern: "Files\\.new(?:Output|Buffered)" },
	{ kind: "write", note: "new FileOutputStream/FileWriter", pattern: "new\\s+(?:FileOutputStream|FileWriter)" },
	{ kind: "write", note: "Files.copy", pattern: "Files\\.copy" },
	{ kind: "write", note: "setPosixFilePermissions", pattern: "setPosixFilePermissions" },
	{ kind: "delete", note: "Files.delete(IfExists)", pattern: "Files\\.delete(?:IfExists)?" },
	{ kind: "delete", note: "File.delete(OnExit)", pattern: "File\\.delete(?:OnExit)?" },
	{ kind: "delete", note: "Files.move", pattern: "Files\\.move" },

	// ── Shell（脚本里又调命令行）──────────────────────────────────────────
	{ kind: "write", note: "shell tee / sed -i / cp", pattern: "(?:\\btee\\b|\\bsed\\s+-i|\\bcp\\s)" },
	{ kind: "delete", note: "shell rm / mv / shred / truncate", pattern: "\\b(?:rm|mv|shred|truncate)\\s+-?[a-zA-Z]*\\s" },
	{ kind: "delete", note: "find -delete", pattern: "\\bfind\\b[^\\n]*-delete" },

	// ── 动态 / 不透明：任何档位都 deny（A3）────────────────────────────────
	{ kind: "opaque", note: "exec()/eval()/compile()", pattern: "(?<![\\w.])(?:exec|eval|compile)\\s*\\(" },
	{ kind: "opaque", note: "__import__/getattr", pattern: "\\b(?:__import__|getattr)\\b" },
	{ kind: "opaque", note: "subprocess/os.system/popen", pattern: "\\b(?:subprocess|os\\.system|os\\.popen)\\b" },
	{ kind: "opaque", note: "ctypes/marshal/pickle.loads", pattern: "\\b(?:ctypes|marshal|pickle\\.loads)\\b" },
	{ kind: "opaque", note: "base64/fromhex/unhexlify", pattern: "\\b(?:base64|fromhex|unhexlify)\\b" },
	{ kind: "opaque", note: "chr()", pattern: "\\bchr\\s*\\(" },
	{ kind: "opaque", note: "环境变量/argv 拼路径", pattern: "\\b(?:os\\.environ|sys\\.argv|process\\.env)\\b" },
	{ kind: "opaque", note: "倒序切片 [::-1]", pattern: "\\[::\\s*-1\\s*\\]" },
	{ kind: "opaque", note: "new Function / child_process", pattern: "\\b(?:new\\s+Function|child_process|execSync|spawnSync)\\b" },
	{ kind: "opaque", note: "Buffer.from/String.fromCharCode", pattern: "\\b(?:Buffer\\.from|String\\.fromCharCode)\\b" },
	{ kind: "opaque", note: "Java 反射/进程", pattern: "\\b(?:Class\\.forName|Method\\.invoke|ScriptEngine|ProcessBuilder|Runtime\\.getRuntime)\\b" },
	{ kind: "opaque", note: "命令替换 / xargs / sh -c", pattern: "(?:\\$\\s*\\(|`|\\bxargs\\b|\\b(?:sh|bash|zsh)\\s+-c\\b)" },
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

export const CUSTOM_LEVEL = "custom";

export const LEVEL_NAMES = Object.keys(BUILTIN_LEVELS);
