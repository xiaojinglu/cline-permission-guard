#!/usr/bin/env bun
/**
 * Self-check: is the guard actually wired up?
 *
 *   bun scripts/check.ts [workspace]
 *
 * Prints:
 *   1. where Cline keeps its config (CLINE_DIR / ~/.cline)
 *   2. which plugin files Cline would discover (same rules as
 *      @cline/shared `discoverPluginModulePaths`)
 *   3. which policy files were loaded and whether they parsed
 *   4. what a handful of representative tool calls would decide
 */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
	loadPolicySync,
	resolveClineConfigDir,
	resolveConfigPaths,
} from "../src/config";
import { PermissionGuard } from "../src/guard";

const env = process.env as Record<string, string | undefined>;
const home = env.HOME ?? homedir();
const clineDir = resolveClineConfigDir(env, home);
const workspace = resolve(process.argv[2] ?? process.cwd());

function readManifestEntries(packageJsonPath: string): string[] {
	try {
		const manifest = JSON.parse(readFileSync(packageJsonPath, "utf8")) as {
			cline?: { plugins?: Array<string | { paths?: string[] }> };
		};
		const entries = manifest.cline?.plugins ?? [];
		const out: string[] = [];
		for (const entry of entries) {
			const paths = typeof entry === "string" ? [entry] : (entry.paths ?? []);
			for (const path of paths) {
				const absolute = resolve(packageJsonPath, "..", path);
				if (existsSync(absolute)) {
					out.push(absolute);
				}
			}
		}
		return out;
	} catch {
		return [];
	}
}

/** Replica of `discoverPluginModulePaths()` (recursive, symlinks ignored). */
function discover(root: string): string[] {
	const found: string[] = [];
	const stack = [root];
	while (stack.length > 0) {
		const dir = stack.pop();
		if (!dir) continue;
		let entries: ReturnType<typeof readdirSync>;
		try {
			entries = readdirSync(dir, { withFileTypes: true });
		} catch {
			continue;
		}
		for (const entry of entries) {
			const candidate = join(dir, entry.name);
			if (entry.isDirectory()) {
				const packageJsonPath = join(candidate, "package.json");
				if (existsSync(packageJsonPath)) {
					const declared = readManifestEntries(packageJsonPath);
					if (declared.length > 0) {
						found.push(...declared);
						continue;
					}
				}
				stack.push(candidate);
				continue;
			}
			if (entry.name.startsWith(".")) continue;
			if (entry.isFile() && /\.(ts|js)$/.test(entry.name)) {
				found.push(candidate);
			}
		}
	}
	return found.sort();
}

console.log("\n1) 环境");
console.log("   HOME            :", home);
console.log("   CLINE_DIR       :", env.CLINE_DIR?.trim() || "(未设置 → 用 ~/.cline)");
console.log("   cline 目录      :", clineDir);
console.log("   workspace       :", workspace);

console.log("\n2) 插件发现（Cline 会扫描这三个目录）");
const roots = [
	...new Set(
		[
			join(workspace, ".cline", "plugins"),
			join(clineDir, "plugins"),
			join(home, "Documents", "Cline", "Plugins"),
		].map((root) => resolve(root)),
	),
];
const discovered: string[] = [];
for (const root of roots) {
	// Cline dedupes the search roots (`resolvePluginConfigSearchPaths`); when the
	// workspace is the home dir two roots collapse into one.
	const hits = discover(root).filter((hit) => !discovered.includes(hit));
	discovered.push(...hits);
	console.log(
		`   ${existsSync(root) ? "✔" : "·"} ${root} → ${hits.length} 个入口`,
	);
	for (const hit of hits) {
		console.log(`       ${hit}`);
	}
}
if (discovered.length === 0) {
	console.log("   ⚠️ 没找到插件：请先 cline plugin install 或 bash scripts/install-desktop.sh");
}

console.log("\n3) 策略文件");
for (const candidate of resolveConfigPaths({ workspaceRoot: workspace, home, env })) {
	console.log(
		`   ${existsSync(candidate.path) ? "✔" : "·"} ${candidate.path} (rank ${candidate.sourceRank})`,
	);
}
const { policy } = loadPolicySync({ workspaceRoot: workspace, home, cwd: workspace, env });
console.log("   已加载           :", policy.sources.length > 0 ? policy.sources.join(", ") : "(无 → 插件不介入)");
console.log("   解析错误         :", policy.errors.length === 0 ? "无" : policy.errors);
console.log(
	"   默认/无法解析时  :",
	`${policy.defaults.decision} / ${policy.defaults.unanalyzable}`,
	"| allow_auto_approve:",
	policy.allowAutoApprove,
	"| 规则:",
	`${policy.rules.length} 条`,
);

if (discovered.length > 0) {
	console.log("\n4) 样例判定（用你现在的策略）");
	const guard = new PermissionGuard({
		workspaceRoot: workspace,
		home,
		env,
		identity: { osUser: env.USER, email: env.CLINE_PERMISSION_GUARD_USER_EMAIL },
	});
	const samples: Array<[string, unknown]> = [
		["read_files", { files: [{ path: join(home, ".ssh/id_rsa") }] }],
		["read_files", { files: [{ path: join(workspace, "README.md") }] }],
		["editor", { path: join(workspace, "src/demo.ts"), new_text: "x" }],
		["run_commands", "cat .env"],
		["run_commands", "git push origin main"],
		["run_commands", "python -c 'print(1)'"],
		["run_commands", "rm -rf /etc/nginx"],
	];
	for (const [toolName, input] of samples) {
		const evaluation = guard.evaluate({ toolName, input });
		const { decision, ruleId, reason } = evaluation.result;
		const label =
			typeof input === "string"
				? input
				: JSON.stringify(input).replaceAll(workspace, "$WS").slice(0, 46);
		console.log(
			`   ${decision.padEnd(6)}${(ruleId ?? "-").padEnd(24)}${label}${reason ? `  (${reason})` : ""}`,
		);
	}
}

console.log("\n结论");
if (discovered.length === 0) {
	console.log("   ✗ 插件未安装，先跑安装命令");
} else if (policy.sources.length === 0) {
	console.log("   ✗ 插件已安装但没有策略文件 → 插件不介入");
} else if (policy.errors.length > 0) {
	console.log("   ✗ 策略有解析错误（默认 fail-closed，会全部 deny）");
} else {
	console.log("   ✔ 已就绪：重启 Cline Desktop 后生效");
	console.log("   审计日志:", join(clineDir, "permission-audit.jsonl"));
}
console.log();
