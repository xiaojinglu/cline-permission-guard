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
		const entries = group.commands;
		if (!Array.isArray(entries)) return group;
		group.commands = entries.map((rawEntry, entryIndex) => {
			if (!isObject(rawEntry)) return rawEntry;
			const entry: Json = { ...rawEntry };
			if ("command" in entry) {
				entry.shell_command = entry.command;
				delete entry.command;
				changes.push(`paths[${groupIndex}].commands[${entryIndex}]: command -> shell_command`);
			}
			if ("tools" in entry) {
				entry.cline_tools = entry.tools;
				delete entry.tools;
				changes.push(`paths[${groupIndex}].commands[${entryIndex}]: tools -> cline_tools`);
			}
			if (entry.shell_command === undefined) {
				entry.shell_command = "*";
				changes.push(`paths[${groupIndex}].commands[${entryIndex}]: 补 shell_command: "*"`);
			}
			if (entry.cline_tools === undefined) {
				entry.cline_tools = "*";
				changes.push(`paths[${groupIndex}].commands[${entryIndex}]: 补 cline_tools: "*"`);
			}
			return orderedEntry(entry);
		});
		return group;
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
		console.log(`${target}: 已是新键名`);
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
