#!/usr/bin/env bun
/**
 * Standalone PreToolUse hook runner.
 *
 * Cline's *plugins* are only loaded by the SDK / CLI / Kanban. The VS Code and
 * JetBrains extensions load file-based hook scripts instead, passing a JSON
 * event on stdin and reading a JSON `HookOutput` from stdout. This runner
 * reuses the very same policy engine so both surfaces behave identically.
 *
 * Install: copy (or symlink) this file to `~/.cline/hooks/PreToolUse.ts`
 *          and `chmod +x` it.
 */

import { homedir } from "node:os";
import { resolveAuditPath } from "./audit";
import { resolveClineConfigDir } from "./config";
import { PermissionGuard } from "./guard";
import type { DecisionResult, Identity } from "./types";

interface HookInput {
	clineVersion?: string;
	hookName?: string;
	timestamp?: string;
	taskId?: string;
	userId?: string;
	workspaceRoots?: string[];
	workspaceInfo?: { rootPath?: string };
	preToolUse?: {
		toolName?: string;
		parameters?: Record<string, unknown>;
	};
}

/** VS Code stringifies every parameter value; undo that where possible. */
export function rehydrateParameters(
	parameters: Record<string, unknown> | undefined,
): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(parameters ?? {})) {
		if (typeof value !== "string") {
			out[key] = value;
			continue;
		}
		const trimmed = value.trim();
		if (
			(trimmed.startsWith("{") && trimmed.endsWith("}")) ||
			(trimmed.startsWith("[") && trimmed.endsWith("]"))
		) {
			try {
				out[key] = JSON.parse(trimmed) as unknown;
				continue;
			} catch {
				// keep the raw string
			}
		}
		out[key] = value;
	}
	return out;
}

export interface HookRunResult {
	output: { cancel?: boolean; errorMessage?: string; contextModification?: string };
	evaluation?: { decision: DecisionResult["decision"]; result: DecisionResult };
}

export function runHook(
	payload: HookInput,
	options: { env?: Record<string, string | undefined>; explain?: boolean } = {},
): HookRunResult {
	const env = options.env ?? (process.env as Record<string, string | undefined>);
	const toolName = payload.preToolUse?.toolName;
	if (!toolName) {
		return { output: {} };
	}

	const workspaceRoot =
		payload.workspaceInfo?.rootPath ??
		payload.workspaceRoots?.[0] ??
		env.PWD ??
		process.cwd();
	const home = env.HOME ?? env.USERPROFILE ?? homedir();
	const identity: Identity = {
		userId: payload.userId,
		email: env.CLINE_PERMISSION_GUARD_USER_EMAIL,
		osUser: env.USER ?? env.LOGNAME,
	};

	const guard = new PermissionGuard({ workspaceRoot, home, env, identity });
	const input = rehydrateParameters(payload.preToolUse?.parameters);
	const evaluation = guard.evaluate({
		toolName,
		input,
		cwd: workspaceRoot,
		session: { conversationId: payload.taskId },
	});

	if (!evaluation.enabled) {
		return { output: {} };
	}

	guard.audit(
		{ toolName, input, session: { conversationId: payload.taskId } },
		evaluation,
		resolveAuditPath(
			evaluation.policy,
			home,
			resolveClineConfigDir(env, home),
		),
	);

	const { decision, reason, ruleId } = evaluation.result;
	if (decision === "deny") {
		return {
			output: {
				cancel: true,
				errorMessage: `[permission-guard${ruleId ? ` ${ruleId}` : ""}] blocked ${toolName}: ${reason ?? "denied by policy"}`,
			},
			evaluation: { decision, result: evaluation.result },
		};
	}
	// `ask` is the extension's default behaviour, so there is nothing to emit.
	// (A file hook cannot force an approval prompt when auto-approve is on.)
	return { output: {}, evaluation: { decision, result: evaluation.result } };
}

async function main(): Promise<void> {
	const explain = process.argv.includes("--explain");
	let raw = "";
	for await (const chunk of Bun.stdin.stream()) {
		raw += new TextDecoder().decode(chunk);
	}
	let payload: HookInput = {};
	try {
		payload = raw.trim().length > 0 ? (JSON.parse(raw) as HookInput) : {};
	} catch (error) {
		// Fail closed: never silently allow on a malformed event.
		console.log(
			JSON.stringify({
				cancel: true,
				errorMessage: `[permission-guard] could not parse hook input: ${
					error instanceof Error ? error.message : String(error)
				}`,
			}),
		);
		return;
	}

	const result = runHook(payload, { explain });
	if (explain && result.evaluation) {
		console.error(
			`[permission-guard] ${result.evaluation.decision}\n${JSON.stringify(result.evaluation.result, null, 2)}`,
		);
	}
	console.log(JSON.stringify(result.output));
}

if (import.meta.main) {
	await main();
}
