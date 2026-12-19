import { homedir } from "node:os";
import type { AgentPlugin } from "@cline/core";
import { resolveAuditPath } from "./audit";
import { confirmAskResult, confirmMode } from "./confirm";
import { resolveClineConfigDir } from "./config";
import { PermissionGuard } from "./guard";
import type { Identity, Policy, SessionInfo } from "./types";

let guard: PermissionGuard | undefined;
/**
 * `setup()` 会**按 agent runtime 各调一次**：`spawn_agent` 的子 agent、agent team 的
 * teammate 都有各自的 runtime，初始化时同样会对插件调 `setup`（见 `@cline/agents`
 * 的 `initialize()`）。它们的 ctx 可能没有 `workspaceInfo` / `user`，所以：
 *   - workspaceRoot 只在拿到 `rootPath` 时才更新；
 *   - identity 只在拿到**非空值**时更新（undefined / 空串不覆盖）。
 * 否则 workspaceRoot 会退化成 `process.cwd()`、`user:` 规则会对子 agent 失效。
 */
let workspaceRoot: string | undefined;
const identity: Identity = {};
const reported = new Set<string>();

function setIfPresent<T extends keyof Identity>(key: T, value: Identity[T]): void {
	// undefined / 空串（子 agent 的稀薄 ctx）不覆盖；有值就以最新为准
	// （同一进程里多个 agent 共用这份状态，最后设置的非空身份生效）。
	if (value) {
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
	// ask_approve 的 ask：宿主的审批面板在部分环境不出 / 等一个不会来的响应把会话挂住，
	// 所以由 guard 自己弹原生确认框。允许 → 放行本次；拒绝/超时 → skip；
	// 弹不出框（无 GUI 等）→ 回退宿主审批（policy.autoApprove=false）。
	let confirmedByDialog = false;
	if (decision === "ask") {
		if (evaluation.result.askApprove && confirmMode(env) === "dialog") {
			const outcome = confirmAskResult(evaluation.result, toolName, env);
			if (outcome === "approve") {
				confirmedByDialog = true;
			} else if (outcome === "reject" || outcome === "timeout") {
				const why = outcome === "timeout" ? "确认超时未批准（按拒绝处理）" : "用户拒绝";
				return {
					skip: true,
					reason: `${label} ${why}: ${toolName}${reason ? `: ${reason}` : ""}. Do not retry; ask the user how to proceed.`,
				};
			}
		}
		if (!confirmedByDialog) {
			return { policy: { enabled: true, autoApprove: false } };
		}
	}
	const autoApprove = confirmedByDialog ? true : evaluation.policy.allowAutoApprove;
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
				policy: { enabled: true, autoApprove },
				input: { ...record, path: subject.subject.realPath },
			};
		}
	}
	return autoApprove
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
		setIfPresent("email", ctx.user?.email);
		setIfPresent("userId", ctx.user?.distinctId);
		setIfPresent("organizationId", ctx.user?.organizationId);
		setIfPresent("osUser", env.USER ?? env.LOGNAME);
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
