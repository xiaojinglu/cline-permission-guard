import { homedir } from "node:os";
import type { AgentPlugin } from "@cline/core";
import { resolveAuditPath } from "./audit";
import { resolveClineConfigDir } from "./config";
import { PermissionGuard } from "./guard";
import type { Identity, Policy, SessionInfo } from "./types";

let guard: PermissionGuard | undefined;
/**
 * `setup()` 会**按 agent runtime 各调一次**：`spawn_agent` 创建的子 agent 有自己
 * 的 runtime，初始化时同样会对插件调 `setup`（见 `@cline/agents` 的
 * `initialize()`）。子 agent 的上下文可能没有 `workspaceInfo` / `user`，所以
 * 这里只允许"更全的上下文补充进来"，绝不能被更稀薄的上下文覆盖 —— 否则
 * workspaceRoot 会退化成 `process.cwd()`、身份规则（`user:`）会对子 agent 失效。
 */
let workspaceRoot: string | undefined;
const identity: Identity = {};
const reported = new Set<string>();

function setIfEmpty<T extends keyof Identity>(key: T, value: Identity[T]): void {
	if (!identity[key] && value) {
		identity[key] = value;
	}
}

function homeDirectory(env: Record<string, string | undefined>): string {
	return env.HOME ?? env.USERPROFILE ?? homedir();
}

function reportOnce(policy: Policy): void {
	for (const error of policy.errors) {
		if (reported.has(error)) {
			continue;
		}
		reported.add(error);
		console.error(`[permission-guard] config error: ${error}`);
	}
	if (policy.sources.length === 0 && !reported.has("no-config")) {
		reported.add("no-config");
		console.error(
			"[permission-guard] no permission-policy.json found (looked in ~/.cline and <workspace>/.cline); guard is inactive",
		);
	}
}

function decideOnce(
	toolName: string,
	input: unknown,
	session: SessionInfo,
	env: Record<string, string | undefined>,
): { skip?: boolean; reason?: string; policy?: { enabled: boolean; autoApprove: boolean }; input?: unknown } | undefined {
	if (!guard) {
		return undefined;
	}
	const evaluation = guard.evaluate({ toolName, input, session });
	reportOnce(evaluation.policy);
	if (!evaluation.enabled) {
		return undefined;
	}

	guard.audit(
		{ toolName, input, session },
		evaluation,
		resolveAuditPath(
			evaluation.policy,
			homeDirectory(env),
			resolveClineConfigDir(env, homeDirectory(env)),
		),
	);

	const { decision, reason, ruleId } = evaluation.result;
	const label = `[permission-guard${ruleId ? ` ${ruleId}` : ""}]`;

	if (decision === "deny") {
		return {
			skip: true,
			reason: `${label} denied ${toolName}${reason ? `: ${reason}` : ""}. Do not retry; ask the user how to proceed.`,
		};
	}
	if (decision === "ask") {
		return { policy: { enabled: true, autoApprove: false } };
	}
	// allow: make what we checked match what runs (single-field file tools only).
	if (evaluation.policy.rewritePaths && toolName === "editor") {
		const record = input as Record<string, unknown> | undefined;
		const subject = evaluation.result.perSubject.find(
			(item) => item.subject.kind === "path",
		);
		if (
			record &&
			typeof record.path === "string" &&
			subject?.subject.kind === "path" &&
			subject.subject.realPath &&
			subject.subject.realPath !== record.path
		) {
			return {
				policy: { enabled: true, autoApprove: evaluation.policy.allowAutoApprove },
				input: { ...record, path: subject.subject.realPath },
			};
		}
	}
	return evaluation.policy.allowAutoApprove
		? { policy: { enabled: true, autoApprove: true } }
		: undefined;
}

const plugin: AgentPlugin = {
	name: "cline-permission-guard",
	manifest: {
		capabilities: ["hooks"],
	},

	setup(_api, ctx) {
		const env = process.env as Record<string, string | undefined>;
		// 子 agent 的 setup 可能没有 workspaceInfo：只在拿到了 path 时才更新。
		const rootPath = ctx.workspaceInfo?.rootPath?.trim();
		if (rootPath) {
			workspaceRoot = rootPath;
		}
		workspaceRoot ??= process.cwd();
		// 身份只补空，不用"没有 user 的上下文"把已有的 email/userId 抹掉。
		setIfEmpty("email", ctx.user?.email);
		setIfEmpty("userId", ctx.user?.distinctId);
		setIfEmpty("organizationId", ctx.user?.organizationId);
		setIfEmpty("osUser", env.USER ?? env.LOGNAME);
		guard = new PermissionGuard({
			workspaceRoot,
			home: homeDirectory(env),
			env,
			identity: { ...identity },
		});
		reportOnce(guard.refresh().policy);
	},

	hooks: {
		async beforeTool({ toolCall, input, snapshot }) {
			try {
				return decideOnce(
					toolCall.toolName,
					input,
					{
						agentId: snapshot.agentId,
						// 子 agent / teammate 才有：审计里能分清"谁干的"。
						parentAgentId: snapshot.parentAgentId ?? undefined,
						agentRole: snapshot.agentRole,
						conversationId: snapshot.conversationId,
						runId: snapshot.runId,
					},
					process.env as Record<string, string | undefined>,
				);
			} catch (error) {
				// A throwing hook aborts the whole run in the host, so never let one
				// escape. Degrading to "ask" keeps enforcement without breaking work.
				console.error(
					"[permission-guard] internal error, falling back to approval prompt:",
					error,
				);
				return { policy: { enabled: true, autoApprove: false } };
			}
		},

		async afterTool() {
			return undefined;
		},
	},
};

export { plugin };
export default plugin;
