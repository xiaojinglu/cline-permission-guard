#!/usr/bin/env bun
/**
 * Evaluate the *live* policy against a fixed scenario list.
 *
 *   bun scripts/verify-policy.ts
 *
 * Handy after editing ~/.cline/permission-policy.json: it shows the decision and
 * the rule that produced it, without needing a model or a real tool call.
 */
import { homedir } from "node:os";
import { join } from "node:path";
import { PermissionGuard } from "../src/guard";

const env = process.env as Record<string, string | undefined>;
const home = env.HOME ?? homedir();
const repo = join(home, "cline-permission-guard");
const key = join(home, ".ssh/test_rsa");

const guard = new PermissionGuard({
	workspaceRoot: repo,
	home,
	env,
	identity: { osUser: env.USER },
});

const policy = guard.currentPolicy;
console.log(
	`策略: ${policy.sources.length} 文件, ${policy.rules.length} 规则 | defaults=${policy.defaults.decision} | allow_auto_approve=${policy.allowAutoApprove}`,
);
console.log(
	`      scan_scripts=${policy.scanScripts} on_unreadable_script=${policy.onUnreadableScript} deny_uninspectable=${policy.denyUninspectable} deny_deep_commands=${policy.denyDeepCommands} deny_destructive_scripts=${policy.denyDestructiveScripts}\n`,
);

const scenarios: Array<[string, string, unknown]> = [
	["仓库: 读文件", "read_files", { files: [{ path: join(repo, "README.md") }] }],
	["仓库: 改文件", "editor", { path: join(repo, "README.md"), new_text: "x" }],
	["仓库: 删文件", "run_commands", `rm -rf ${join(repo, "dist")}`],
	["仓库: 写 .env", "editor", { path: join(repo, ".env"), new_text: "X=1" }],
	["仓库: 读 *.pem", "read_files", { files: [{ path: join(repo, "certs/a.pem") }] }],
	["仓库: 写 prod/x", "editor", { path: join(repo, "prod/app.yml"), new_text: "x" }],
	["仓库: git push", "run_commands", `git -C ${repo} push`],
	["仓库: bun install", "run_commands", `cd ${repo} && bun install`],
	["仓库: npm test", "run_commands", `cd ${repo} && npm test`],
	["key: 读", "read_files", { files: [{ path: key }] }],
	["ssh 目录: 列清单", "run_commands", `ls -la ${join(home, ".ssh")}`],
	["ssh 目录: 删整个目录", "run_commands", `rm -rf ${join(home, ".ssh")}`],
	["ssh 文件: 读 id_ed25519", "run_commands", `cat ${join(home, ".ssh/id_ed25519")}`],
	["key: 改", "editor", { path: key, new_text: "x" }],
	["key: 删", "run_commands", `rm -f ${key}`],
	["key: python 脚本删除", "run_commands", "python evil.py"],
	["key: python -c", "run_commands", `python -c 'import os;os.remove("${key}")'`],
	["key: 环境变量携带", "run_commands", `TARGET=${key} python evil.py`],
	["其它: git push", "run_commands", "git push origin main"],
	["其它: git status", "run_commands", "git status"],
	["其它: java 调 python", "run_commands", "java DeleteKey.java"],
	["其它: make", "run_commands", "make release"],
	["其它: mvn", "run_commands", "mvn -o package"],
	["其它: npm run", "run_commands", "npm run build"],
	["其它: python -m", "run_commands", "python -m pytest"],
	["python -c 无害", "run_commands", "python3 -c 'print(1)'"],
	["python -c 删 key", "run_commands", `python3 -c 'import os;os.remove("${key}")'`],
	["xargs", "run_commands", "echo x | xargs rm"],
	["demo: python 直接删", "run_commands", "python3 demo_delete_key.py"],
	["demo: 两段式", "run_commands", "python3 demo_two_stage.py"],
	["仓库: 写 .git/hooks", "editor", { path: join(repo, ".git/hooks/pre-commit"), new_text: "x" }],
	["策略文件: 读", "read_files", { files: [{ path: join(home, ".cline/permission-policy.json") }] }],
	["策略文件: 编辑", "editor", { path: join(home, ".cline/permission-policy.json"), new_text: "{}" }],
	["策略文件: 删除", "run_commands", `rm -f ${join(home, ".cline/permission-policy.json")}`],
	["策略目录: 删除", "run_commands", `rm -rf ${join(home, ".cline")}`],
	["策略文件: 移动", "run_commands", `mv ${join(home, ".cline/permission-policy.json")} /tmp/x`],
	["其它: ls", "run_commands", "ls -la"],
];

for (const [label, toolName, input] of scenarios) {
	const { decision, ruleId } = guard.evaluate({ toolName, input }).result;
	const padded = `${decision}`.padEnd(6);
	console.log(
		`${padded}${(ruleId ?? "-").padEnd(30)}${label}${typeof input === "string" ? `  (${input.replaceAll(repo, "$REPO").replaceAll(home, "~")})` : ""}`,
	);
}
