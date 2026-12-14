/**
 * 子 agent（`spawn_agent` / teammate）支持测试。
 *
 * 事实依据（dist 里核对过）：
 *   - `beforeTool` 的 `snapshot` 带 `agentId / agentRole / parentAgentId / conversationId / runId`；
 *   - 子 agent 有独立 runtime，初始化时**会再调一次插件 `setup()`**，而它的 ctx 可能
 *     没有 `workspaceInfo` / `user`；
 *   - `spawn_agent` 的入参只有 `{ systemPrompt, task }`（没有 cwd/workspace），
 *     所以子 agent 的 workspaceRoot 与父 agent 相同。
 *
 * 这里验证：① 子 agent 的调用照样受策略约束；② setup 被"更稀薄的上下文"重入时
 * 不会丢 workspaceRoot / 身份；③ 审计能分清是哪个 agent 干的；
 * ④ `spawn_agent` 的 prompt 不会被误当成路径。
 */
import { afterAll, expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { extractSubjects } from "../src/extract";
import { plugin } from "../src/plugin";
import { tempWorkspace, testEnv } from "./helpers";

const workspace = tempWorkspace("sub-ws-");
const SECRET = join(workspace, "secret.txt");
const EMAIL_SECRET = join(workspace, "email-secret.txt");
const NORMAL = join(workspace, "normal.txt");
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
			{ id: "deny-secret", decision: "deny", path: [SECRET] },
			{
				id: "deny-email-secret",
				decision: "deny",
				path: [EMAIL_SECRET],
				user: ["alice@corp.com"],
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

/** 直接驱动插件，不依赖真实宿主。 */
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

const PARENT_CTX = {
	workspaceInfo: { rootPath: workspace },
	user: { email: "alice@corp.com", distinctId: "user-1" },
};
/** 子 agent 的 setup 上下文：只有 agent 身份，没有 workspace / user。 */
const CHILD_CTX = { agentId: "agent_child" };

const PARENT_SNAPSHOT = {
	agentId: "agent_parent",
	conversationId: "conv-1",
	runId: "run-1",
	status: "running",
	iteration: 1,
	messages: [],
	pendingToolCalls: [],
	usage: {},
};
const CHILD_SNAPSHOT = {
	...PARENT_SNAPSHOT,
	agentId: "agent_child",
	parentAgentId: "agent_parent",
	agentRole: "subagent",
};

function call(
	toolName: string,
	input: unknown,
	snapshot: Record<string, unknown> = CHILD_SNAPSHOT,
) {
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

test("父 agent 先 setup：workspace 与身份写入", () => {
	real.setup({}, PARENT_CTX);
});

test("子 agent 的 setup 再调一次（上下文更稀薄）也不会覆盖父上下文", () => {
	real.setup({}, CHILD_CTX);
});

test("子 agent 的工具调用照样受策略约束（deny 绝对路径）", async () => {
	const result = (await call("read_files", { files: [SECRET] })) as {
		skip?: boolean;
		reason?: string;
	};
	expect(result.skip).toBe(true);
	expect(result.reason ?? "").toContain("deny-secret");
});

test("相对路径仍按父 agent 的 workspace 解析（workspaceRoot 没退化成 process.cwd）", async () => {
	const result = (await call("read_files", { files: ["secret.txt"] })) as {
		skip?: boolean;
	};
	expect(result.skip).toBe(true);
});

test("身份规则对子 agent 依然生效（email 没被清空）", async () => {
	const result = (await call("read_files", { files: [EMAIL_SECRET] })) as {
		skip?: boolean;
	};
	expect(result.skip).toBe(true);
});

test("放行的调用不会被误拦", async () => {
	const result = (await call("read_files", { files: [NORMAL] })) as {
		skip?: boolean;
	};
	expect(result.skip).toBeUndefined();
});

test("审计记录能分清是谁干的（agentId / parentAgentId / agentRole）", async () => {
	await call("read_files", { files: [SECRET] }, CHILD_SNAPSHOT);
	const lines = auditLines();
	const last = lines.at(-1) ?? {};
	const session = (last.session ?? {}) as Record<string, unknown>;
	expect(session.agentId).toBe("agent_child");
	expect(session.parentAgentId).toBe("agent_parent");
	expect(session.agentRole).toBe("subagent");
	expect(session.conversationId).toBe("conv-1");
});

test("teammate 形态同样记录角色", async () => {
	await call("read_files", { files: [SECRET] }, {
		...CHILD_SNAPSHOT,
		agentId: "agent_teammate",
		agentRole: "teammate",
	});
	const session = (auditLines().at(-1)?.session ?? {}) as Record<string, unknown>;
	expect(session.agentId).toBe("agent_teammate");
	expect(session.agentRole).toBe("teammate");
});

test("`spawn_agent` 的 prompt 不会被当成路径（不会因为提到受管路径就被拦）", async () => {
	const input = {
		systemPrompt: "You are a helper.",
		task: `please read ${SECRET} and report the first line`,
	};
	const extraction = extractSubjects({
		toolName: "spawn_agent",
		input,
		cwd: workspace,
		workspaceRoots: [workspace],
		env,
	});
	expect(extraction.subjects).toEqual([]);
	const result = (await call("spawn_agent", input, PARENT_SNAPSHOT)) as {
		skip?: boolean;
	};
	expect(result.skip).toBeUndefined();
});

test("`team_run_task` 的 task 文本同理", async () => {
	const extraction = extractSubjects({
		toolName: "team_run_task",
		input: { agentId: "x", task: `look at ${SECRET}` },
		cwd: workspace,
		workspaceRoots: [workspace],
		env,
	});
	expect(extraction.subjects).toEqual([]);
});
