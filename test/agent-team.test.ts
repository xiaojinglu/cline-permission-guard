/**
 * agent team（teammate / `team_*` 编排工具）支持测试。
 *
 * 事实依据（已发布包 dist 里核对）：
 *   - team runtime 创建 delegated agent 时把 `extensions`（= 本插件）透传下去，
 *     所以 teammate 的每个工具调用同样会跑 `beforeTool`；
 *   - teammate 的 runtime 配置回落到 **lead session 的 cwd/workspaceRoot**，
 *     没有独立的 workspace 覆盖入口；
 *   - teammate 的 session metadata 带 `agentId / parentAgentId / isSubagent`；
 *     `agentRole` 由宿主填，可能为空 —— 能确定性区分的是前两者。
 */
import { afterAll, expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { extractSubjects } from "../src/extract";
import { plugin } from "../src/plugin";
import { tempWorkspace, testEnv } from "./helpers";

const workspace = tempWorkspace("team-ws-");
const SECRET = join(workspace, "team-secret.txt");
const EMAIL_SECRET = join(workspace, "team-email-secret.txt");
const NORMAL = join(workspace, "team-normal.txt");
const AUDIT = join(workspace, "audit.jsonl");
const POLICY = join(workspace, "policy.json");

mkdirSync(join(workspace, ".cline"), { recursive: true });
for (const file of [SECRET, EMAIL_SECRET, NORMAL]) {
	writeFileSync(file, "x", "utf8");
}

writeFileSync(
	POLICY,
	JSON.stringify({
		version: 3,
		defaults: { decision: "ask", unanalyzable: "ask" },
		audit: { enabled: true, path: AUDIT },
		rules: [
			{ id: "deny-team-secret", decision: "deny", path: [SECRET] },
			{
				id: "deny-team-email-secret",
				decision: "deny",
				path: [EMAIL_SECRET],
				user: ["lead@corp.com"],
			},
		],
	}),
	"utf8",
);

const env = { ...testEnv, HOME: workspace } as Record<string, string | undefined>;
const previousConfig = process.env.CLINE_PERMISSION_GUARD_CONFIG;
process.env.CLINE_PERMISSION_GUARD_CONFIG = POLICY;
afterAll(() => {
	if (previousConfig === undefined) {
		delete process.env.CLINE_PERMISSION_GUARD_CONFIG;
	} else {
		process.env.CLINE_PERMISSION_GUARD_CONFIG = previousConfig;
	}
});

type PluginShape = {
	setup(api: unknown, ctx: unknown): void;
	hooks: {
		beforeTool(arg: {
			toolCall: { toolName: string };
			input: unknown;
			snapshot: Record<string, unknown>;
		}): Promise<unknown>;
	};
};
const real = plugin as unknown as PluginShape;

const LEAD_CTX = {
	workspaceInfo: { rootPath: workspace },
	user: { email: "lead@corp.com", distinctId: "user-lead" },
};
const TEAMMATE_CTX = { agentId: "agent_tm_1", agentRole: "teammate" };

const BASE_SNAPSHOT = {
	agentId: "agent_lead",
	conversationId: "conv-team",
	runId: "run-team",
	status: "running",
	iteration: 1,
	messages: [],
	pendingToolCalls: [],
	usage: {},
};
const teammate = (agentId: string): Record<string, unknown> => ({
	...BASE_SNAPSHOT,
	agentId,
	parentAgentId: "agent_lead",
	agentRole: "teammate",
});

function call(toolName: string, input: unknown, snapshot: Record<string, unknown>) {
	return real.hooks.beforeTool({ toolCall: { toolName }, input, snapshot });
}

function auditLines(): Array<Record<string, unknown>> {
	try {
		return readFileSync(AUDIT, "utf8")
			.trim()
			.split("\n")
			.filter(Boolean)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
	} catch {
		return [];
	}
}

test("lead 先 setup，teammate 再 setup（上下文更稀薄）不覆盖 lead 的 workspace / 身份", () => {
	real.setup({}, LEAD_CTX);
	real.setup({}, TEAMMATE_CTX);
});

test("teammate 读受管绝对路径 → deny", async () => {
	const result = (await call(
		"read_files",
		{ files: [SECRET] },
		teammate("agent_tm_1"),
	)) as { skip?: boolean; reason?: string };
	expect(result.skip).toBe(true);
	expect(result.reason ?? "").toContain("deny-team-secret");
});

test("teammate 用相对路径仍按 lead workspace 解析", async () => {
	const result = (await call(
		"read_files",
		{ files: ["team-secret.txt"] },
		teammate("agent_tm_1"),
	)) as { skip?: boolean };
	expect(result.skip).toBe(true);
});

test("身份规则（user: lead@corp.com）对 teammate 仍生效", async () => {
	const result = (await call(
		"read_files",
		{ files: [EMAIL_SECRET] },
		teammate("agent_tm_1"),
	)) as { skip?: boolean };
	expect(result.skip).toBe(true);
});

test("普通文件不误拦", async () => {
	const result = (await call(
		"read_files",
		{ files: [NORMAL] },
		teammate("agent_tm_1"),
	)) as { skip?: boolean };
	expect(result.skip).toBeUndefined();
});

test("两个 teammate 交替调用：判定稳定，审计各自归属（无状态串扰）", async () => {
	await call("read_files", { files: [SECRET] }, teammate("agent_tm_1"));
	const first = (auditLines().at(-1)?.session ?? {}) as Record<string, unknown>;
	await call("read_files", { files: [SECRET] }, teammate("agent_tm_2"));
	const second = (auditLines().at(-1)?.session ?? {}) as Record<string, unknown>;

	expect(first.agentId).toBe("agent_tm_1");
	expect(second.agentId).toBe("agent_tm_2");
	for (const session of [first, second]) {
		expect(session.parentAgentId).toBe("agent_lead");
		expect(session.agentRole).toBe("teammate");
	}
});

test("`team_*` 编排工具的入参不会被当成路径/命令", () => {
	const cases: Array<[string, unknown]> = [
		["team_task", { action: "create", title: "t", description: `look at ${SECRET}` }],
		["team_mission_log", { kind: "progress", summary: `read ${SECRET}` }],
		["team_create_outcome", { title: `outcome ${SECRET}`, requiredSections: ["x"] }],
		[
			"team_attach_outcome_fragment",
			{ outcomeId: "o1", section: "current_state", content: `see ${SECRET}` },
		],
		["team_send_message", { toAgentId: "a", subject: "s", body: `path: ${SECRET}` }],
		["team_broadcast", { subject: "s", body: `path: ${SECRET}` }],
	];
	for (const [toolName, input] of cases) {
		const extraction = extractSubjects({
			toolName,
			input,
			cwd: workspace,
			workspaceRoots: [workspace],
			env,
		});
		expect(extraction.subjects).toEqual([]);
	}
});

test("`team_*` 没有匹配规则时落 defaults=ask（要静默需写 rules）", async () => {
	const cases: Array<[string, unknown]> = [
		["team_spawn_teammate", { agentId: "x", rolePrompt: "y" }],
		["team_run_task", { agentId: "x", task: "do it" }],
		["team_await_runs", {}],
		["team_cleanup", {}],
	];
	for (const [toolName, input] of cases) {
		const result = (await call(toolName, input, BASE_SNAPSHOT)) as {
			skip?: boolean;
			policy?: { autoApprove?: boolean };
		};
		expect(result.skip).toBeUndefined();
		expect(result.policy?.autoApprove).toBe(false);
	}
});
