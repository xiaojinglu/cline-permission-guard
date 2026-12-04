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

function orderedGroup(group: Json): Json {
	const out: Json = {};
	for (const key of ["id", "path", "description"]) {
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
	if (!target && (wantsWrite || wantsCheck)) {
		console.error("usage: bun scripts/migrate-policy.ts <file> [--write|--check]");
		console.error("       cat policy.json | bun scripts/migrate-policy.ts   # stdin -> stdout");
		process.exit(2);
	}
	if (!target) {
		// stdin -> stdout，避免把策略文件当成脚本参数传给解释器
		const input = readFileSync(0, "utf8");
		const parsed = JSON.parse(input) as Json;
		const { document, changes } = migratePolicy(parsed);
		if (changes.length > 0) {
			console.error(`stdin: 迁移 ${changes.length} 处`);
		}
		process.stdout.write(`${JSON.stringify(document, null, "\t")}\n`);
		return;
	}
	const path = resolve(target);
	const original = readFileSync(path, "utf8");
	const parsed = JSON.parse(original) as Json;
	const { document, changes } = migratePolicy(parsed);
	const next = `${JSON.stringify(document, null, "\t")}\n`;

	if (args.includes("--check")) {
		if (changes.length > 0) {
			console.error(`${target}: 需要迁移（${changes.length} 处），例如：`);
			for (const change of changes.slice(0, 5)) console.error(`  ${change}`);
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
