import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { PermissionGuard } from "../src/guard";
import { evaluate, tempWorkspace, testEnv, writePolicy } from "./helpers";

/**
 * Regression test for the "single read-only file" policy shape:
 *   read  → allow
 *   write / delete / chmod / move / redirect → deny
 *   everything else in ~/.ssh → still denied by `deny-credentials`
 *
 * Rules are ordered by priority, so the two narrow `allow` rules must sit above
 * the catch-all `deny`, and all three above `deny-credentials`.
 */
const home = tempWorkspace("cpg-home-");
const workspace = tempWorkspace("cpg-ws-");
const KEY = join(home, ".ssh/test_rsa");
const OTHER = join(home, ".ssh/id_rsa");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

mkdirSync(join(home, ".ssh"), { recursive: true });
writeFileSync(KEY, "PRIVATE", "utf8");
writeFileSync(OTHER, "PRIVATE", "utf8");
mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(
	join(workspace, ".cline/permission-policy.json"),
	JSON.stringify({
		allow_auto_approve: true,
		defaults: { decision: "allow", unanalyzable: "ask" },
		rules: [
			{
				id: "test-key-read-tool",
				decision: "allow",
				priority: 300,
				tools: ["read_files"],
				path: ["~/.ssh/test_rsa"],
			},
			{
				id: "test-key-read-command",
				decision: "allow",
				priority: 290,
				command: ["cat", "head", "tail", "stat", "wc"],
				path: ["~/.ssh/test_rsa"],
			},
			{
				id: "test-key-readonly",
				decision: "deny",
				priority: 200,
				path: ["~/.ssh/test_rsa"],
				reason: "read-only file",
			},
			{
				id: "deny-credentials",
				decision: "deny",
				path: ["~/.ssh/**"],
			},
		],
	}),
	"utf8",
);

function decide(toolName: string, input: unknown) {
	return evaluate({ workspace, toolName, input, env }).result;
}

describe("read-only file policy", () => {
	test("allow_auto_approve is on, so allow never prompts", () => {
		const loaded = loadPolicySync({ workspaceRoot: workspace, home, env });
		expect(loaded.policy.allowAutoApprove).toBe(true);
	});

	test("reading the file is allowed", () => {
		expect(decide("read_files", { files: [{ path: KEY }] }).decision).toBe(
			"allow",
		);
		expect(decide("run_commands", `cat ${KEY}`).decision).toBe("allow");
		expect(decide("run_commands", `head -n 1 ${KEY}`).decision).toBe("allow");
	});

	test("editing / patching the file is denied", () => {
		expect(decide("editor", { path: KEY, new_text: "x" }).decision).toBe("deny");
		expect(
			decide("apply_patch", {
				input: `*** Begin Patch\n*** Update File: ${KEY}\n+x\n*** End Patch`,
			}).decision,
		).toBe("deny");
	});

	test("deleting / moving / overwriting / chmod is denied", () => {
		for (const command of [
			`rm -f ${KEY}`,
			`mv ${KEY} /tmp/x`,
			`echo pwned > ${KEY}`,
			`tee ${KEY} < /etc/hosts`,
			`truncate -s 0 ${KEY}`,
			`chmod 600 ${KEY}`,
			`ln -sf ${KEY} /tmp/leak`,
			`cp ${KEY} /tmp/leak`,
		]) {
			const result = decide("run_commands", command);
			expect({ command, decision: result.decision }).toEqual({
				command,
				decision: "deny",
			});
			expect(result.ruleId).toBe("test-key-readonly");
		}
	});

	test("other files under ~/.ssh stay fully denied", () => {
		expect(decide("read_files", { files: [{ path: OTHER }] }).decision).toBe(
			"deny",
		);
		expect(decide("run_commands", "ls ~/.ssh").decision).toBe("deny");
	});

	test("unrelated paths are unaffected", () => {
		expect(
			decide("read_files", { files: [{ path: join(workspace, "README.md") }] })
				.decision,
		).toBe("allow");
	});
});

/**
 * 同样的需求用 v4 档位写：3 条 paths 就够（`read_only` 档本身只允许读命令与 read_files，
 * cp/ln/rm/mv 这些压根不在该档的 allow 清单里）。这里把它钉住，保证两种写法等价。
 *
 * 注意：这一段必须走 **PermissionGuard**（而不是 decide()）—— `echo > file` 这种
 * 「纯重定向写入」是 guard 层按档位拦的（`<level>.redirect`），decide() 看不到。
 */
describe("v4 档位写法（推荐）：单文件只读", () => {
	const v4 = {
		version: 4,
		defaults: { decision: "ask", unanalyzable: "ask" },
		allow_auto_approve: true,
		paths: [
			{ id: "private-key", path: KEY, level: "read_only" },
			{ id: "ssh-dir", path: join(home, ".ssh/**"), level: "no_read" },
			{ id: "machine", path: "*", level: "read_only" },
		],
	};

	function v4Decide(toolName: string, input: unknown) {
		writePolicy(workspace, v4);
		const guard = new PermissionGuard({
			workspaceRoot: workspace,
			home,
			env,
			configPaths: [
				{
					path: join(workspace, ".cline/permission-policy.json"),
					sourceRank: 100,
				},
			],
		});
		return guard.evaluate({ toolName, input, cwd: workspace }).result;
	}

	test("读放行（read_files / cat / head / stat）", () => {
		expect(
			v4Decide("read_files", { files: [{ path: KEY }] }).decision,
		).toBe("allow");
		for (const command of [`cat ${KEY}`, `head -n 1 ${KEY}`, `stat ${KEY}`]) {
			expect({ command, decision: v4Decide("run_commands", command).decision })
				.toEqual({ command, decision: "allow" });
		}
	});

	test("改 / 删 / 移 / 覆盖 / chmod / 复制 / 硬链 全拒", () => {
		for (const command of [
			`rm -f ${KEY}`,
			`mv ${KEY} /tmp/x`,
			`echo pwned > ${KEY}`,
			`tee ${KEY} < /etc/hosts`,
			`truncate -s 0 ${KEY}`,
			`chmod 600 ${KEY}`,
			`ln -sf ${KEY} /tmp/leak`,
			`cp ${KEY} /tmp/leak`,
		]) {
			expect({ command, decision: v4Decide("run_commands", command).decision })
				.toEqual({ command, decision: "deny" });
		}
		expect(v4Decide("editor", { path: KEY, new_text: "x" }).decision).toBe("deny");
		expect(
			v4Decide("apply_patch", {
				input: `*** Begin Patch\n*** Update File: ${KEY}\n+x\n*** End Patch`,
			}).decision,
		).toBe("deny");
	});

	test("同目录其它文件仍不可读", () => {
		expect(
			v4Decide("read_files", { files: [{ path: OTHER }] }).decision,
		).toBe("deny");
		expect(v4Decide("run_commands", "ls ~/.ssh").decision).toBe("deny");
	});

	test("无关路径不受影响", () => {
		expect(
			v4Decide("read_files", { files: [{ path: join(workspace, "README.md") }] })
				.decision,
		).toBe("allow");
	});
});
