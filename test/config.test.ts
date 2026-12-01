import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { runHook } from "../src/hook";
import { tempWorkspace, testEnv } from "./helpers";

function writePolicy(workspace: string, config: unknown): string {
	const dir = join(workspace, ".cline");
	mkdirSync(dir, { recursive: true });
	const path = join(dir, "permission-policy.json");
	writeFileSync(path, JSON.stringify(config, null, 2), "utf8");
	return path;
}

describe("config loading", () => {
	test("project config overrides global config", () => {
		const home = tempWorkspace();
		const workspace = tempWorkspace();
		mkdirSync(join(home, ".cline"), { recursive: true });
		writeFileSync(
			join(home, ".cline", "permission-policy.json"),
			JSON.stringify({
				defaults: { decision: "deny" },
				rules: [{ id: "global-allow", decision: "allow", path: ["/tmp/**"] }],
			}),
			"utf8",
		);
		writePolicy(workspace, {
			defaults: { decision: "allow" },
			rules: [{ id: "project-deny", decision: "deny", path: ["/tmp/**"] }],
		});

		const loaded = loadPolicySync({
			workspaceRoot: workspace,
			home,
			env: testEnv,
		});
		expect(loaded.policy.sources).toHaveLength(2);
		expect(loaded.policy.rules.map((rule) => rule.id)).toEqual([
			"project-deny",
			"global-allow",
		]);
	});

	test("does not load the same file twice when Cline is opened on the home dir", () => {
		const home = tempWorkspace();
		mkdirSync(join(home, ".cline"), { recursive: true });
		writeFileSync(
			join(home, ".cline", "permission-policy.json"),
			JSON.stringify({
				defaults: { decision: "allow" },
				rules: [{ id: "r1", decision: "deny", path: ["/tmp/**"] }],
			}),
			"utf8",
		);
		// workspaceRoot === home is the common Desktop case ("open home folder").
		const loaded = loadPolicySync({ workspaceRoot: home, home, env: testEnv });
		expect(loaded.policy.sources).toHaveLength(1);
		expect(loaded.policy.rules).toHaveLength(1);
	});

	test("invalid config fails closed", () => {
		const workspace = tempWorkspace();
		const dir = join(workspace, ".cline");
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "permission-policy.json"), "{ nope", "utf8");
		const loaded = loadPolicySync({
			workspaceRoot: workspace,
			home: workspace,
			env: testEnv,
		});
		expect(loaded.policy.errors.length).toBeGreaterThan(0);
		expect(loaded.policy.defaults.decision).toBe("deny");
		expect(loaded.policy.rules[0]?.id).toBe("__config_error__");
	});
});

describe("file-based PreToolUse hook", () => {
	test("denies a file hook event by cancelling with a message", () => {
		const home = tempWorkspace();
		const workspace = tempWorkspace();
		writePolicy(workspace, {
			defaults: { decision: "allow" },
			rules: [
				{
					id: "deny-ssh",
					decision: "deny",
					path: [join(workspace, "secrets/**")],
					reason: "no secrets",
				},
			],
		});

		const denied = runHook(
			{
				hookName: "PreToolUse",
				taskId: "task-1",
				userId: "user-1",
				workspaceRoots: [workspace],
				preToolUse: {
					toolName: "read_files",
					parameters: {
						files: JSON.stringify([
							{ path: join(workspace, "secrets/key.pem") },
						]),
					},
				},
			},
			{ env: { ...testEnv, HOME: home } },
		);

		expect(denied.output.cancel).toBe(true);
		expect(denied.output.errorMessage).toContain("no secrets");
	});

	test("stays silent when the policy allows the call", () => {
		const home = tempWorkspace();
		const workspace = tempWorkspace();
		writePolicy(workspace, {
			defaults: { decision: "allow" },
			rules: [
				{
					id: "deny-ssh",
					decision: "deny",
					path: [join(workspace, "secrets/**")],
				},
			],
		});

		const allowed = runHook(
			{
				hookName: "PreToolUse",
				taskId: "task-2",
				workspaceRoots: [workspace],
				preToolUse: {
					toolName: "read_files",
					parameters: {
						files: JSON.stringify([{ path: join(workspace, "src/a.ts") }]),
					},
				},
			},
			{ env: { ...testEnv, HOME: home } },
		);
		expect(allowed.output).toEqual({});
	});

	test("no config file means the hook does not interfere", () => {
		const home = tempWorkspace();
		const workspace = tempWorkspace();
		const result = runHook(
			{
				hookName: "PreToolUse",
				workspaceRoots: [workspace],
				preToolUse: {
					toolName: "run_commands",
					parameters: { commands: "rm -rf /" },
				},
			},
			{ env: { ...testEnv, HOME: home } },
		);
		expect(result.output).toEqual({});
	});
});
