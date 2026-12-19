/**
 * Shared types for the permission guard policy engine.
 *
 * The engine is deliberately dependency-free so the same code can run:
 *   - inside a Cline SDK plugin (CLI / Kanban / SDK apps) via `beforeTool`
 *   - inside a file-based PreToolUse hook (VS Code / JetBrains) via a subprocess
 */

export type Decision = "allow" | "ask" | "deny";

export const DECISION_RANK: Record<Decision, number> = {
	allow: 0,
	ask: 1,
	deny: 2,
};

/** Most restrictive decision wins. */
export function stricter(a: Decision, b: Decision): Decision {
	return DECISION_RANK[a] >= DECISION_RANK[b] ? a : b;
}

export interface Rule {
	/** Stable id, surfaced in the audit log and in the reason text shown to the model. */
	id?: string;
	decision: Decision;
	/** Glob patterns matched against every identity we know about (email / userId / os user). */
	user?: string[];
	/** Absolute glob patterns matched against canonical absolute paths. */
	path?: string[];
	/**
	 * Command matchers. Supported forms:
	 *   "git status"        -> argv prefix match (also matches the raw string prefix)
	 *   "git"               -> program (basename) match
	 *   "/^git (push|pull)/" -> regex on the raw command string
	 */
	command?: string[];
	/** Tool-name globs (`read_files`, `editor`, `run_commands`, `mcp_*`, `*`). */
	tools?: string[];
	/** 这条规则只作用于哪类主体（`shell_commands` / `cline_tools` 生成时使用）。 */
	subjectKind?: "path" | "command";
	/** 这条规则来自哪个档位（v4 档位制；`undefined` = v3 内联规则 / custom）。 */
	level?: string;
	/**
	 * v4 `paths[]` 组的 `ask_approve: true`：命中该组规则且结果是 deny 时改成 ask
	 * （权限升级的唯一口子；不写 = 默认 deny）。
	 */
	askApprove?: boolean;
	/** Higher wins. Ties are broken by source (project config beats global) then by order. */
	priority?: number;
	/** Human readable reason, shown to the model when the rule denies. */
	reason?: string;
	/** Extra note for humans (audit log only). */
	description?: string;
}

export interface PolicyDefaults {
	/** Decision applied to a subject no rule matched. */
	decision: Decision;
	/**
	 * Decision applied when the input cannot be analysed safely
	 * (shell code strings, `find -exec`, dynamic paths...).
	 */
	unanalyzable: Decision;
	/** Treat paths case-insensitively. `auto` = true on macOS/Windows. */
	caseInsensitive?: boolean | "auto";
}

export interface AuditConfig {
	enabled?: boolean;
	/** File path; `~` is expanded. Default `~/.cline/permission-audit.jsonl`. */
	path?: string;
	/** Truncate long commands/paths in the log. Default 2000. */
	maxFieldLength?: number;
}

/**
 * v4「档位」定义：只描述"允许什么"，不允许写 decision（I1：四档默认只产出 allow/deny；
 * 组级 `"ask_approve": true` 见 Rule.askApprove，默认关）。
 * 展开时自动补一层 `match: "*" → deny`（I2：全覆盖）。
 */
/** 脚本里一个文件操作属于哪一类（档位据此放行）。 */
export type ApiKind = "read" | "write" | "delete";

export interface LevelDefinition {
	description?: string;
	/** 允许的 shell 命令 pattern（与 v3 `match` 同构）。 */
	shellCommands: { allow: string[] };
	/** 允许的 Cline 工具名（glob）。 */
	clineTools: { allow: string[] };
	/**
	 * 脚本内容里允许的 API（Phase 2，白名单语义）。
	 *   allowKinds：允许的操作类别；默认由档位决定（read_only=read …）
	 *   allow：额外放行的 API 正则
	 *   deny：额外禁止的 API 正则（优先级最高）
	 * `opaque`（exec/eval/base64/命令替换…）任何档位都拒，不受这里影响。
	 */
	apis?: {
		allowKinds?: ApiKind[];
		allow?: string[];
		deny?: string[];
	};
}

export interface Policy {
	version: number;
	defaults: PolicyDefaults;
	rules: Rule[];
	audit: AuditConfig;
	/** Whether an `allow` decision also auto-approves the tool call. Default true (CLI default is auto-approve). */
	allowAutoApprove: boolean;
	/**
	 * What to do when a config file fails to parse/validate.
	 * `deny_all` (default) fails closed; `defaults` degrades to `defaults.decision`.
	 */
	onConfigError: "deny_all" | "defaults";
	/** Rewrite file-tool inputs to the canonicalised absolute path. Default false. */
	rewritePaths: boolean;
	/** Read the content of scripts about to be executed and look for protected paths. Default true. */
	scanScripts: boolean;
	/** Decision when a script that will be executed cannot be read (fail-closed by default). */
	onUnreadableScript: Decision;
	/** Deny constructs that cannot be analysed at all (`python -c`, `xargs`, `find -exec`, dynamic `sh -c`). */
	denyUninspectable: boolean;
	/** Programs exempt from `denyUninspectable` (`["python", "python3"]`); their inline code is still scanned. */
	uninspectableAllowlist: string[];
	/** Deny "deep" commands whose real payload lives elsewhere (`make`, `npm run`, `docker`, binaries). */
	denyDeepCommands: boolean;
	/** Deny any executed script that contains a destructive API plus dynamic path building (no needle needed). */
	denyDestructiveScripts: boolean;
	/** Deny direct execution of files that are not readable text (compiled binaries, build artefacts). */
	denyUnscannedExecution: boolean;
	/** v4：合并后的档位表（内置 + 用户覆盖）。 */
	levels?: Record<string, LevelDefinition>;
	/** v4：档位名 → 该档位是否允许删除（apply_patch 的 Delete/Move 用）。 */
	levelAllowsDelete?: Record<string, boolean>;
	/** When `denyDeepCommands` is on, these command matchers stay allowed (`["git status", "git diff"]`). */
	deepCommandAllowlist: string[];
	/** Path globs whose scripts are not content-scanned (trusted/vendored code, this repo). */
	scanIgnore: string[];
	/** Deny executing any script that is not matched by `scriptAllowlist`. */
	denyUnlistedScripts: boolean;
	/** Script globs that are allowed to run at all (only used when `denyUnlistedScripts`). */
	scriptAllowlist: string[];
	sources: string[];
	errors: string[];
}

export interface Identity {
	email?: string;
	userId?: string;
	organizationId?: string;
	/** OS account that runs the agent. Not spoofable by the model, but shared by everyone on this account. */
	osUser?: string;
}

/**
 * 谁在调这个工具。**只进审计，不参与规则匹配**（目前策略无法区分主/子 agent）。
 * 子 agent 的字段来自 `beforeTool` 的 `snapshot`（`AgentRuntimeStateSnapshot`）。
 */
export interface SessionInfo {
	agentId?: string;
	/** 子 agent / teammate 才有：创建它的父 agent。 */
	parentAgentId?: string | null;
	/** 宿主给的角色（`spawn_agent` 的子 agent 通常是 undefined 或自定义值）。 */
	agentRole?: string;
	conversationId?: string;
	runId?: string;
}

/** A unit of authority the policy is evaluated against. */
export type Subject =
	| { kind: "path"; path: string; realPath: string; origin: string }
	| {
			kind: "command";
			raw: string;
			program: string;
			argv: string[];
			cwd: string;
			paths: Array<{ path: string; realPath: string; origin: string }>;
			deep: boolean;
	  }
	| { kind: "tool"; name: string };

export interface SubjectDecision {
	subject: Subject;
	decision: Decision;
	ruleId?: string;
	reason?: string;
}

export interface DecisionResult {
	decision: Decision;
	ruleId?: string;
	reason?: string;
	/**
	 * 这个 `ask` 来自 path 组 `ask_approve: true` 的降级（不是 defaults/custom 的 ask）。
	 * 宿主：plugin / hook 据此由 guard 自己弹原生确认框；普通 ask 仍走宿主审批。
	 */
	askApprove?: boolean;
	perSubject: SubjectDecision[];
	unanalyzable: string[];
}
