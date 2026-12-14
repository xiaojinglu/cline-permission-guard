import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { explain } from "./decide";
import type { DecisionResult, Policy, SessionInfo } from "./types";

export interface AuditEntry {
	toolName: string;
	result: DecisionResult;
	identity: Record<string, string | undefined>;
	/** 谁调的（主 agent / 子 agent）。子 agent 会带 `parentAgentId`。 */
	session?: SessionInfo;
	sources: string[];
}

function truncate(value: string, limit: number): string {
	return value.length <= limit ? value : `${value.slice(0, limit)}…(${value.length})`;
}

/** Append-only JSONL audit trail. Never throws: auditing must not break enforcement. */
export function resolveAuditPath(
	policy: Policy,
	home: string,
	clineDir?: string,
): string {
	const configured = policy.audit.path;
	if (!configured) {
		return join(clineDir ?? join(home, ".cline"), "permission-audit.jsonl");
	}
	if (configured === "~") {
		return home;
	}
	if (configured.startsWith("~/")) {
		return join(home, configured.slice(2));
	}
	return configured;
}

export function auditLog(
	policy: Policy,
	path: string | undefined,
	entry: AuditEntry,
): void {
	if (policy.audit.enabled === false || !path) {
		return;
	}
	const limit = policy.audit.maxFieldLength ?? 2000;
	const record = {
		ts: new Date().toISOString(),
		tool: entry.toolName,
		decision: entry.result.decision,
		rule: entry.result.ruleId,
		reason: entry.result.reason,
		subject: entry.result.perSubject
			.filter((item) => item.subject.kind !== "tool")
			.map((item) => ({
				what: truncate(explain(item.subject), limit),
				decision: item.decision,
				rule: item.ruleId,
			})),
		unanalyzable: entry.result.unanalyzable.slice(0, 10),
		identity: entry.identity,
		session: entry.session,
		config: entry.sources,
	};
	try {
		mkdirSync(dirname(path), { recursive: true });
		appendFileSync(path, `${JSON.stringify(record)}\n`, "utf8");
	} catch {
		// best effort
	}
}
