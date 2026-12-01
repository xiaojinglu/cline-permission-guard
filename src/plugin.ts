import { homedir } from "node:os";
import type { AgentPlugin } from "@cline/core";
import { resolveAuditPath } from "./audit";
import { resolveClineConfigDir } from "./config";
import { PermissionGuard } from "./guard";
import type { Policy } from "./types";

let guard: PermissionGuard | undefined;
const reported = new Set<string>();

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
	session: { agentId?: string; conversationId?: string; runId?: string },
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
		guard = new PermissionGuard({
			workspaceRoot: ctx.workspaceInfo?.rootPath ?? process.cwd(),
			home: homeDirectory(env),
			env,
			identity: {
				email: ctx.user?.email,
				userId: ctx.user?.distinctId,
				organizationId: ctx.user?.organizationId,
				osUser: env.USER ?? env.LOGNAME,
			},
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
