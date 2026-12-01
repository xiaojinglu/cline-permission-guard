/**
 * Manual smoke test for the plugin surface (no Cline process needed).
 * Run: bun scripts/smoke.ts
 */
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import plugin from "../src/plugin";

const workspace = realpathSync(mkdtempSync(join(tmpdir(), "cpg-smoke-")));
const home = realpathSync(mkdtempSync(join(tmpdir(), "cpg-home-")));
process.env.HOME = home;

mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(
	join(workspace, ".cline", "permission-policy.json"),
	JSON.stringify(
		{
			defaults: { decision: "allow", unanalyzable: "ask" },
			rules: [
				{
					id: "deny-secrets",
					decision: "deny",
					path: [join(workspace, "secrets/**")],
					reason: "secrets are off limits",
				},
				{
					id: "ask-db-for-alice",
					decision: "ask",
					path: [join(workspace, "prod/**")],
					user: ["alice@corp.com"],
				},
			],
		},
		null,
		2,
	),
);

const ctx = {
	workspaceInfo: { rootPath: workspace },
	user: { email: "alice@corp.com", distinctId: "user-1" },
} as never;

plugin.setup?.({} as never, ctx);

const snapshot = {
	agentId: "agent-1",
	conversationId: "conv-1",
	runId: "run-1",
} as never;

async function call(toolName: string, input: unknown) {
	return plugin.hooks?.beforeTool?.({
		toolCall: { toolName } as never,
		input,
		snapshot,
	} as never);
}

const cases: Array<[string, unknown]> = [
	["read_files", { files: [{ path: join(workspace, "secrets/key.pem") }] }],
	["editor", { path: join(workspace, "src/index.ts"), new_text: "x" }],
	["read_files", { files: [{ path: join(workspace, "prod/db.yml") }] }],
	["run_commands", { commands: [`cat ${join(workspace, "secrets/key.pem")}`] }],
	["run_commands", { commands: ["python -c 'print(1)'"] }],
];

for (const [toolName, input] of cases) {
	const result = await call(toolName, input);
	console.log(
		`\n${toolName} ${JSON.stringify(input).slice(0, 90)}\n  -> ${JSON.stringify(result)}`,
	);
}

console.log(`\naudit log: ${join(home, ".cline", "permission-audit.jsonl")}`);
