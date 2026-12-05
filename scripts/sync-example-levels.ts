/**
 * 把 examples/permission-policy.json 里的 `levels` 同步成 src/levels.ts 的**完整合集**
 * （四档逐档写全，不是增量），避免手抄清单漂移。
 *
 *   bun scripts/sync-example-levels.ts            # 写入
 *   bun scripts/sync-example-levels.ts --check    # 不同步则退出码 1（CI 用）
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { BUILTIN_LEVELS } from "../src/levels";

const path = resolve("examples/permission-policy.json");
const original = readFileSync(path, "utf8");
const document = JSON.parse(original) as Record<string, unknown>;

const levels: Record<string, unknown> = {};
for (const [name, definition] of Object.entries(BUILTIN_LEVELS)) {
	levels[name] = {
		"// 说明": definition.description,
		shell_commands: { allow: definition.shellCommands.allow },
		cline_tools: { allow: definition.clineTools.allow },
		apis: { allowKinds: definition.apis?.allowKinds ?? [] },
	};
}
document.levels = levels;

const next = `${JSON.stringify(document, null, "\t")}\n`;
if (process.argv.includes("--check")) {
	if (next !== original) {
		console.error(
			"examples/permission-policy.json 的 levels 与 src/levels.ts 不同步：跑 bun scripts/sync-example-levels.ts",
		);
		process.exit(1);
	}
	console.log("examples/permission-policy.json: levels 已同步");
	process.exit(0);
}
writeFileSync(path, next, "utf8");
console.log(
	`examples/permission-policy.json: levels 已写入（${Object.keys(levels).join(", ")}）`,
);
