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
import type { LevelDefinition } from "./types";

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
	},
	read_only: {
		description: "只读：能看内容与元数据，目标字节不变",
		shellCommands: { allow: READ_ONLY_SHELL },
		clineTools: { allow: READ_ONLY_TOOLS },
	},
	write: {
		description: "可写（不含删）：能改内容 / 元数据，但不能让目标消失",
		shellCommands: { allow: WRITE_SHELL },
		clineTools: { allow: union(READ_ONLY_TOOLS, WRITE_EXTRA_TOOLS) },
	},
	delete: {
		description: "可删：读 + 写 + 删",
		shellCommands: { allow: DELETE_SHELL },
		clineTools: { allow: union(READ_ONLY_TOOLS, WRITE_EXTRA_TOOLS) },
	},
};

/** `custom` 不是档位，是"用 v3 的内联规则"的标记。 */
export const CUSTOM_LEVEL = "custom";

export const LEVEL_NAMES = Object.keys(BUILTIN_LEVELS);
