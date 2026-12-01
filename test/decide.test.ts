import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { decide } from "../src/decide";
import { extractSubjects } from "../src/extract";
import type { Identity } from "../src/types";
import { tempWorkspace, testEnv as env } from "./helpers";

function writePolicy(workspace: string, config: unknown): string {
	const dir = join(workspace, ".cline");
	mkdirSync(dir, { recursive: true });
	const path = join(dir, "permission-policy.json");
	writeFileSync(path, JSON.stringify(config, null, 2), "utf8");
	return path;
}

function evaluate(options: {
	workspace: string;
	toolName: string;
	input: unknown;
	identity?: Identity;
}) {
	const loaded = loadPolicySync({
		workspaceRoot: options.workspace,
		home: env.HOME ?? "/tmp",
		env,
	});
	const extraction = extractSubjects({
		toolName: options.toolName,
		input: options.input,
		cwd: options.workspace,
		workspaceRoots: [options.workspace],
		env,
	});
	return decide({
		toolName: options.toolName,
		subjects: extraction.subjects,
		identity: options.identity ?? {},
		opaque: extraction.opaque,
		policy: loaded.policy,
	});
}

describe("decision engine", () => {
	const workspace = tempWorkspace();
	writePolicy(workspace, {
		defaults: { decision: "allow", unanalyzable: "ask" },
		rules: [
			{
				id: "deny-secrets",
				decision: "deny",
				path: [join(workspace, "secrets/**")],
				reason: "secrets are off limits",
			},
			{
				id: "ask-prod-for-alice",
				decision: "ask",
				path: [join(workspace, "prod/**")],
				user: ["alice@corp.com"],
			},
		],
	});

	test("denies a protected file", () => {
		const result = evaluate({
			workspace,
			toolName: "read_files",
			input: { files: [{ path: join(workspace, "secrets/key.pem") }] },
		});
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("deny-secrets");
	});

	test("allows everything else inside the workspace", () => {
		const result = evaluate({
			workspace,
			toolName: "editor",
			input: { path: join(workspace, "src/index.ts"), new_text: "x" },
		});
		expect(result.decision).toBe("allow");
	});

	test("one denied path is enough to deny a multi-file read", () => {
		const result = evaluate({
			workspace,
			toolName: "read_files",
			input: {
				files: [
					{ path: join(workspace, "src/index.ts") },
					{ path: join(workspace, "secrets/key.pem") },
				],
			},
		});
		expect(result.decision).toBe("deny");
	});

	test("applies user scoped rules only to that user", () => {
		const asAlice = evaluate({
			workspace,
			toolName: "read_files",
			input: { files: [{ path: join(workspace, "prod/db.yml") }] },
			identity: { email: "alice@corp.com" },
		});
		expect(asAlice.decision).toBe("ask");

		const asBob = evaluate({
			workspace,
			toolName: "read_files",
			input: { files: [{ path: join(workspace, "prod/db.yml") }] },
			identity: { email: "bob@corp.com" },
		});
		expect(asBob.decision).toBe("allow");
	});

	test("denies a shell command that reads a protected file", () => {
		const result = evaluate({
			workspace,
			toolName: "run_commands",
			input: { commands: [`cat ${join(workspace, "secrets/key.pem")}`] },
		});
		expect(result.decision).toBe("deny");
	});

	test("asks for unanalyzable shell input", () => {
		const result = evaluate({
			workspace,
			toolName: "run_commands",
			input: { commands: ["python -c 'open(\"/etc/passwd\").read()'"] },
		});
		expect(result.decision).toBe("ask");
	});

	test("command + path form a combined rule", () => {
		const combined = tempWorkspace();
		writePolicy(combined, {
			defaults: { decision: "allow", unanalyzable: "ask" },
			rules: [
				{
					id: "no-rm-outside",
					decision: "deny",
					command: ["rm"],
					path: ["/etc/**", "/usr/**"],
				},
			],
		});
		expect(
			evaluate({
				workspace: combined,
				toolName: "run_commands",
				input: "rm -rf /etc/nginx",
			}).decision,
		).toBe("deny");
		expect(
			evaluate({
				workspace: combined,
				toolName: "run_commands",
				input: `rm -rf ${combined}/dist`,
			}).decision,
		).toBe("allow");
	});
});
