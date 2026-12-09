/**
 * 把旧键名的策略迁移到新键名（幂等）：
 *   command    -> shell_command
 *   tools      -> cline_tools
 *   group.path 缺失 -> "*"
 *   entry 缺 shell_command / cline_tools -> "*"
 *
 *   bun scripts/migrate-policy.ts <file> [--write]   # 不带 --write 只打印结果
 *   bun scripts/migrate-policy.ts <file> --check     # 需要迁移则退出码 1（CI 用）
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

type Json = Record<string, unknown>;

/** `"*"` / 省略 / 空数组 -> undefined（表示该维度不限） */
function normalize(value: unknown): string[] | undefined {
	const list =
		typeof value === "string"
			? [value]
			: Array.isArray(value)
				? value.filter((entry): entry is string => typeof entry === "string")
				: undefined;
	if (!list || list.length === 0) return undefined;
	if (list.some((entry) => entry === "*" || entry === "any")) return undefined;
	return list;
}

/** 只看"写"动作的标记：命中这些就说明这组不是纯只读。 */
const WRITE_MARKERS = [
	"cp",
	"tee",
	"mkdir",
	"touch",
	"install",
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
	"xz",
	"zip",
	"unzip",
	"7z",
	"tar",
	"curl",
	"wget",
	"sed -i",
	"perl -pi",
	"npm install",
	"npm i",
	"pip install",
	"pip3 install",
	"bun install",
	"yarn add",
	"pnpm add",
];

/** 只看"删"动作的标记：用来区分"可写不可删"（write）与"混着禁"（猜不准）。 */
const DELETE_MARKERS = [
	"rm",
	"unlink",
	"rmdir",
	"shred",
	"srm",
	"mv",
	"truncate",
	"dd",
];

function toMatchList(value: unknown): string[] {
	if (typeof value === "string") {
		return [value];
	}
	if (Array.isArray(value)) {
		return value.filter((entry): entry is string => typeof entry === "string");
	}
	return [];
}

function entryMatches(entry: Json): string[] {
	// 优先 `match`；只有没有 `match` 时才看旧键名（v2 的 shell_command / cline_tools 可能
	// 残留在同一条 entry 里，混着读会把 `"*"` 误当成"兜底覆盖"）。
	if (entry.match !== undefined) {
		return toMatchList(entry.match);
	}
	return [
		...toMatchList(entry.shell_command ?? entry.command),
		...toMatchList(entry.tool ?? entry.tools),
	];
}

/**
 * v3（per-path 的 allow/ask/deny 拼盘）→ v4（档位引用）。
 * 猜不准的一律**保持原样**并报告，只动能确定的 —— 迁移必须可核对。
 */
export function migrateToLevels(document: Json): {
	document: Json;
	changes: string[];
} {
	const changes: string[] = [];
	const groups = document.paths;
	if (!Array.isArray(groups)) {
		return { document, changes };
	}
	document.paths = groups.map((rawGroup, index) => {
		if (!isObject(rawGroup)) {
			return rawGroup;
		}
		const group: Json = { ...rawGroup };
		if (typeof group.level === "string") {
			return group; // 已经是档位
		}
		const entries = [
			...(Array.isArray(group.shell_commands) ? group.shell_commands : []),
			...(Array.isArray(group.cline_tools) ? group.cline_tools : []),
			...(Array.isArray(group.commands) ? group.commands : []),
		].filter(isObject) as Json[];
		if (entries.length === 0) {
			return group;
		}

		const label = `paths[${index}] (${String(group.id ?? "")})`;
		const decisions = entries.map((entry) => entry.decision);
		const hasAsk = decisions.includes("ask");
		const allDeny = decisions.every((decision) => decision === "deny");
		const allAllow = decisions.every((decision) => decision === "allow");
		const allowPatterns = entries
			.filter((entry) => entry.decision === "allow")
			.flatMap(entryMatches);
		const denyPatterns = entries
			.filter((entry) => entry.decision === "deny")
			.flatMap(entryMatches);
		const catchAllAllow = allowPatterns.includes("*");
		const catchAllDeny = denyPatterns.includes("*");
		const allowIsWrite = allowPatterns.some((pattern) =>
			WRITE_MARKERS.some(
				(marker) => pattern === marker || pattern.startsWith(`${marker} `),
			),
		);
		const denyOnlyDelete = denyPatterns.every((pattern) =>
			DELETE_MARKERS.some(
				(marker) => pattern === marker || pattern.startsWith(`${marker} `),
			),
		);

		let level: string | undefined;
		if (hasAsk) {
			changes.push(`${label}: 含 ask → level: "custom"（保持内联规则）`);
			group.level = "custom";
			return orderedGroup(group);
		} else if (allDeny && catchAllDeny) {
			level = "no_read";
		} else if (allAllow && catchAllAllow) {
			level = "delete";
		} else if (catchAllAllow && denyOnlyDelete) {
			level = "write_no_delete";
		} else if (!catchAllAllow && catchAllDeny) {
			level = allowIsWrite ? "write_no_delete" : "read_only";
		}
		if (!level) {
			changes.push(
				`${label}: 语义不是四档之一（既非"全覆盖的拒绝/允许"，又非"白名单+兜底"）→ level: "custom"（保持内联）`,
			);
			group.level = "custom";
			return orderedGroup(group);
		}
		delete group.shell_commands;
		delete group.cline_tools;
		delete group.commands;
		group.level = level;
		changes.push(`${label} → level: "${level}"`);
		return orderedGroup(group);
	});
	return { document, changes };
}


function orderedGroup(group: Json): Json {
	const out: Json = {};
	for (const key of ["id", "path", "description", "level"]) {
		if (group[key] !== undefined) out[key] = group[key];
	}
	for (const key of ["shell_commands", "cline_tools"]) {
		if (group[key] !== undefined) out[key] = group[key];
	}
	for (const [key, value] of Object.entries(group)) {
		if (!(key in out)) out[key] = value;
	}
	return out;
}

function orderedEntry(entry: Json): Json {
	const out: Json = {};
	if (entry.id !== undefined) out.id = entry.id;
	out.match = entry.match ?? "*";
	if (entry.user !== undefined) out.user = entry.user;
	out.decision = entry.decision;
	for (const key of ["reason", "description"]) {
		if (entry[key] !== undefined) out[key] = entry[key];
	}
	for (const [key, value] of Object.entries(entry)) {
		if (!(key in out)) out[key] = value;
	}
	return out;
}

function isObject(value: unknown): value is Json {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function orderedEntry(entry: Json): Json {
	const out: Json = {};
	if (entry.id !== undefined) out.id = entry.id;
	out.shell_command = entry.shell_command ?? "*";
	out.cline_tools = entry.cline_tools ?? "*";
	if (entry.user !== undefined) out.user = entry.user;
	out.decision = entry.decision;
	for (const key of ["reason", "description"]) {
		if (entry[key] !== undefined) out[key] = entry[key];
	}
	for (const [key, value] of Object.entries(entry)) {
		if (!(key in out)) out[key] = value;
	}
	return out;
}

export function migratePolicy(document: Json): { document: Json; changes: string[] } {
	const changes: string[] = [];
	const groups = document.paths;
	if (!Array.isArray(groups)) {
		return { document, changes };
	}
	document.paths = groups.map((rawGroup, groupIndex) => {
		if (!isObject(rawGroup)) return rawGroup;
		const group: Json = { ...rawGroup };
		if (group.path === undefined && group.paths === undefined) {
			group.path = "*";
			changes.push(`paths[${groupIndex}]: 补 path: "*"`);
		}

		// v2 `commands`（一条 entry = 命令 + 工具 + 一个 decision）
		// -> v3 `shell_commands` / `cline_tools`（各自一条 decision）
		const legacy = group.commands;
		if (Array.isArray(legacy)) {
			const shell: Json[] = [];
			const tools: Json[] = [];
			legacy.forEach((rawEntry, entryIndex) => {
				if (!isObject(rawEntry)) return;
				const at = `paths[${groupIndex}].commands[${entryIndex}]`;
				const shellMatch = normalize(rawEntry.shell_command ?? rawEntry.command);
				const toolMatch = normalize(rawEntry.cline_tools ?? rawEntry.tools);
				const base: Json = { decision: rawEntry.decision };
				if (rawEntry.user !== undefined) base.user = rawEntry.user;
				if (rawEntry.reason !== undefined) base.reason = rawEntry.reason;
				if (rawEntry.description !== undefined) {
					base.description = rawEntry.description;
				}
				const shape = (match: string[] | undefined): Json => ({
					match: match ?? "*",
					...base,
				});
				if (shellMatch && toolMatch) {
					shell.push(shape(shellMatch));
					tools.push(shape(toolMatch));
					changes.push(`${at}: 同时约束两个维度的死规则已拆成两条`);
				} else if (shellMatch) {
					shell.push(shape(shellMatch));
					changes.push(`${at}: shell_command -> shell_commands[].match`);
				} else if (toolMatch) {
					tools.push(shape(toolMatch));
					changes.push(`${at}: cline_tools -> cline_tools[].match`);
				} else {
					shell.push(shape(undefined));
					tools.push(shape(undefined));
					changes.push(`${at}: 两个维度都放开 -> 各自一条 match: "*"`);
				}
			});
			delete group.commands;
			if (shell.length > 0) group.shell_commands = shell;
			if (tools.length > 0) group.cline_tools = tools;
			return orderedGroup(group);
		}

		// 已经是 v3：把 entry 里的旧键名归一化
		for (const key of ["shell_commands", "cline_tools"] as const) {
			const entries = group[key];
			if (!Array.isArray(entries)) continue;
			group[key] = entries.map((rawEntry, entryIndex) => {
				if (!isObject(rawEntry)) return rawEntry;
				const entry: Json = { ...rawEntry };
				if ("command" in entry) {
					entry.match = entry.command;
					delete entry.command;
					changes.push(`paths[${groupIndex}].${key}[${entryIndex}]: command -> match`);
				}
				if ("tool" in entry) {
					entry.match = entry.tool;
					delete entry.tool;
					changes.push(`paths[${groupIndex}].${key}[${entryIndex}]: tool -> match`);
				}
				if (entry.match === undefined) {
					entry.match = "*";
					changes.push(`paths[${groupIndex}].${key}[${entryIndex}]: 补 match: "*"`);
				}
				return orderedEntry(entry);
			});
		}
		return orderedGroup(group);
	});
	return { document, changes };
}

function main(): void {
	const args = process.argv.slice(2);
	const target = args.find((arg) => !arg.startsWith("--"));
	const wantsWrite = args.includes("--write");
	const wantsCheck = args.includes("--check");
	const wantsLevels = args.includes("--levels");
	const run = (parsed: Json): { document: Json; changes: string[] } => {
		const renamed = migratePolicy(parsed);
		if (!wantsLevels) {
			return renamed;
		}
		const leveled = migrateToLevels(renamed.document);
		return {
			document: leveled.document,
			changes: [...renamed.changes, ...leveled.changes],
		};
	};
	if (!target && (wantsWrite || wantsCheck)) {
		console.error(
			"usage: bun scripts/migrate-policy.ts <file> [--write|--check] [--levels]",
		);
		console.error("       cat policy.json | bun scripts/migrate-policy.ts   # stdin -> stdout");
		process.exit(2);
	}
	if (!target) {
		// stdin -> stdout，避免把策略文件当成脚本参数传给解释器
		const input = readFileSync(0, "utf8");
		const parsed = JSON.parse(input) as Json;
		const { document, changes } = run(parsed);
		if (changes.length > 0) {
			console.error(`stdin: 迁移 ${changes.length} 处`);
		}
		process.stdout.write(`${JSON.stringify(document, null, "\t")}\n`);
		return;
	}
	const path = resolve(target);
	const original = readFileSync(path, "utf8");
	const parsed = JSON.parse(original) as Json;
	const { document, changes } = run(parsed);
	const next = `${JSON.stringify(document, null, "\t")}\n`;

	if (wantsCheck) {
		if (changes.length > 0) {
			console.error(`${target}: 需要迁移（${changes.length} 处），例如：`);
			for (const change of changes.slice(0, 8)) console.error(`  ${change}`);
			process.exit(1);
		}
		console.log(`${target}: 已是最新写法（shell_commands / cline_tools 分组）`);
		return;
	}

	if (args.includes("--write")) {
		if (changes.length === 0) {
			console.log(`${target}: 无需改动`);
			return;
		}
		writeFileSync(path, next, "utf8");
		console.log(`${target}: 已迁移 ${changes.length} 处`);
		return;
	}

	console.log(changes.length === 0 ? `${target}: 无需改动` : next);
}

if (import.meta.main) {
	main();
}
