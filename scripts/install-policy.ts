/**
 * 把策略装到 live 位置，**并在写入前确认运行中的插件认识这份策略的语法**。
 *
 *   bun scripts/install-policy.ts                       # 用 examples/permission-policy.json（推荐模板）
 *   bun scripts/install-policy.ts examples/permission-policy.machine.json  # 用「本机布局」实配示例
 *   bun scripts/install-policy.ts /path/to/policy.json  # 指定来源
 *   bun scripts/install-policy.ts --force               # 跳过 schema 检查（不建议）
 *   bun scripts/install-policy.ts --dry-run             # 只检查，不写
 *
 * 为什么需要这一步：策略文件是热加载的，插件代码只在启动时加载。把 live 策略换成
 * 运行中代码不认识的键（例如旧代码遇到 `shell_commands`），会触发
 * `on_config_error: "deny_all"` → 每条命令都被 `__config_error__` 拒，
 * 连"把策略改回去"这条命令都执行不了，只能人工进终端救。
 */
import {
	copyFileSync,
	existsSync,
	readFileSync,
	readdirSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { loadPolicySync } from "../src/config";

const args = process.argv.slice(2);
const force = args.includes("--force");
const dryRun = args.includes("--dry-run");
const source = resolve(
	args.find((arg) => !arg.startsWith("-")) ?? "examples/permission-policy.json",
);

if (!existsSync(source)) {
	console.error(`✗ 找不到策略文件：${source}`);
	process.exit(1);
}

const clineDir = process.env.CLINE_DIR ?? join(homedir(), ".cline");
const target = join(clineDir, "permission-policy.json");
const text = readFileSync(source, "utf8");
const wantsSplit = /"(shell_commands|cline_tools)"\s*:/.test(text);

/** 找到 Cline 真正会加载的那份插件代码。 */
function findInstalledConfig(): string | undefined {
	const roots = [
		join(clineDir, "plugins", "_installed", "local"),
		join(clineDir, "plugins"),
	];
	for (const root of roots) {
		if (!existsSync(root)) continue;
		for (const name of readdirSync(root)) {
			const candidate = join(root, name, "package", "src", "config.ts");
			if (existsSync(candidate)) return candidate;
			const flat = join(root, name, "src", "config.ts");
			if (existsSync(flat)) return flat;
		}
	}
	return undefined;
}

const installed = findInstalledConfig();
const supportsSplit = installed
	? /shell_commands/.test(readFileSync(installed, "utf8"))
	: false;
/** 插件文件刚被改过 → 运行中的进程很可能还是旧代码。 */
const installedFresh = installed
	? Date.now() - statSync(installed).mtimeMs < 30 * 60 * 1000
	: false;

// ① 先让引擎自己解析一遍：语法/键名/decision 全部合法才继续。
const env = process.env as Record<string, string | undefined>;
const { policy } = loadPolicySync({
	workspaceRoot: process.cwd(),
	home: env.HOME ?? homedir(),
	cwd: process.cwd(),
	env,
	configPaths: [{ path: source, sourceRank: 100 }],
});
if (policy.errors.length > 0) {
	console.error(`✗ ${source} 解析失败，拒绝写入：`);
	for (const error of policy.errors) console.error(`    ${error}`);
	process.exit(1);
}

// ② 再确认"正在跑的代码"认识这份策略的语法。
if (wantsSplit && !supportsSplit && !force) {
	console.error("✗ 运行中的插件不认识 shell_commands / cline_tools。");
	console.error(`    已安装插件：${installed ?? "（没找到，可能还没装）"}`);
	console.error("");
	console.error("策略是热加载的，但插件代码只在启动时加载。请按这个顺序来：");
	console.error("  ① 把新代码装进插件目录（scripts/install-desktop.sh 或 cline plugin install）");
	console.error("  ② 重启 Cline Desktop");
	console.error("  ③ 再执行本命令");
	console.error("");
	console.error("（确实要跳过检查：--force，但重启前所有工具都会被拒）");
	process.exit(1);
}

const summary = `${policy.rules.length} 条规则`;

if (dryRun) {
	console.log(`✓ ${source} — ${summary}，无解析错误`);
	console.log(`  目标：${target}`);
	console.log(`  已安装插件支持${supportsSplit ? "新" : "旧"}语法${installedFresh ? "（但文件刚刚更新过）" : ""}`);
	if (installedFresh) {
		console.log(
			"  ⚠ 插件文件是最近 30 分钟内改的：运行中的进程很可能还是旧代码，确认重启过再写入。",
		);
	}
	console.log("  --dry-run：没有写入");
	process.exit(0);
}

if (existsSync(target)) {
	const stamp = new Date().toISOString().replace(/[:.]/g, "-");
	const backup = `${target}.bak-${stamp}`;
	copyFileSync(target, backup);
	console.log(`备份旧策略 → ${backup}`);
}

writeFileSync(target, text, "utf8");
console.log(`✓ 已写入 ${target} — ${summary}`);
console.log(`  已安装插件支持${supportsSplit ? "新" : "旧"}语法`);
if (installedFresh) {
	console.log(
		"  ⚠ 插件文件是最近 30 分钟内改的：如果还没重启，先重启再接新语法（策略会在重启后生效）。",
	);
}
console.log("  策略热加载：下一次工具调用就会用新规则（不用重启）。");
