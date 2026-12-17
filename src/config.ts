import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { BUILTIN_LEVELS, CUSTOM_LEVEL, LEVEL_ALIASES, LEVEL_API_KINDS } from "./levels";
import { canonicalizePattern } from "./paths";
import type { ApiKind, Decision, LevelDefinition, Policy, Rule } from "./types";

const GLOBAL_CONFIG_FILENAME = "permission-policy.json";
export const CONFIG_ENV_VAR = "CLINE_PERMISSION_GUARD_CONFIG";

const DECISIONS: readonly Decision[] = ["allow", "ask", "deny"];

interface RawRule extends Record<string, unknown> {
	decision?: unknown;
	user?: unknown;
	path?: unknown;
	command?: unknown;
	tools?: unknown;
	priority?: unknown;
	reason?: unknown;
}

function toArray(value: unknown): string[] | undefined {
	if (typeof value === "string") {
		return [value];
	}
	if (Array.isArray(value)) {
		return value.filter((entry): entry is string => typeof entry === "string");
	}
	return undefined;
}

export interface ConfigFile {
	path: string;
	sourceRank: number;
	data: Record<string, unknown>;
	error?: string;
}

function readConfigFile(
	path: string,
	sourceRank: number,
): ConfigFile | undefined {
	if (!existsSync(path)) {
		return undefined;
	}
	try {
		const text = readFileSync(path, "utf8");
		const data = JSON.parse(text) as unknown;
		if (typeof data !== "object" || data === null || Array.isArray(data)) {
			return { path, sourceRank, data: {}, error: "root must be an object" };
		}
		return { path, sourceRank, data: data as Record<string, unknown> };
	} catch (error) {
		return {
			path,
			sourceRank,
			data: {},
			error: error instanceof Error ? error.message : String(error),
		};
	}
}

export interface CandidateConfigFile {
	path: string;
	sourceRank: number;
}

/**
 * Mirror `resolveClineDir()` from `@cline/shared/storage`, so the guard finds the
 * same `~/.cline` that every Cline app (IDE plugin, CLI, Kanban) uses, including
 * a `CLINE_DIR` override.
 */
export function resolveClineConfigDir(
	env: Record<string, string | undefined>,
	home: string,
): string {
	const override = env.CLINE_DIR?.trim();
	if (override && override.length > 0) {
		return override;
	}
	return join(home, ".cline");
}

/** Global config first, project config second (project wins on ties). */
export function resolveConfigPaths(options: {
	workspaceRoot?: string;
	home: string;
	env: Record<string, string | undefined>;
}): CandidateConfigFile[] {
	const explicit = options.env[CONFIG_ENV_VAR];
	if (explicit && explicit.trim().length > 0) {
		return [{ path: explicit.trim(), sourceRank: 100 }];
	}
	const candidates: CandidateConfigFile[] = [
		{
			path: join(
				resolveClineConfigDir(options.env, options.home),
				GLOBAL_CONFIG_FILENAME,
			),
			sourceRank: 0,
		},
	];
	if (options.workspaceRoot) {
		candidates.push({
			path: join(options.workspaceRoot, ".cline", GLOBAL_CONFIG_FILENAME),
			sourceRank: 1,
		});
	}
	return candidates;
}

export function normalizeRule(
	raw: RawRule,
	index: number,
	file: ConfigFile,
	cwd: string,
	env: Record<string, string | undefined>,
	errors: string[],
): Rule | undefined {
	const decision = raw.decision;
	if (
		typeof decision !== "string" ||
		!DECISIONS.includes(decision as Decision)
	) {
		errors.push(
			`${file.path}: rule #${index} has invalid decision ${JSON.stringify(decision)}`,
		);
		return undefined;
	}
	const pathPatterns = toArray(raw.path);
	const commandPatterns = toArray(raw.command);
	const tools = toArray(raw.tools);
	const users = toArray(raw.user);
	if (!pathPatterns && !commandPatterns && !tools) {
		errors.push(
			`${file.path}: rule #${index} must specify at least one of path/command/tools`,
		);
		return undefined;
	}
	return {
		id:
			typeof raw.id === "string" && raw.id.length > 0
				? raw.id
				: `${file.path.split("/").pop()}#${index}`,
		decision: decision as Decision,
		user: users,
		path: pathPatterns?.map((pattern) =>
			canonicalizePattern(pattern, { cwd, env }),
		),
		command: commandPatterns,
		tools,
		priority: typeof raw.priority === "number" ? raw.priority : 0,
		reason: typeof raw.reason === "string" ? raw.reason : undefined,
		description:
			typeof raw.description === "string" ? raw.description : undefined,
	};
}

export function asBoolean(value: unknown, fallback: boolean): boolean {
	return typeof value === "boolean" ? value : fallback;
}

export function defaultPolicy(): Policy {
	return {
		version: 1,
		defaults: { decision: "ask", unanalyzable: "ask", caseInsensitive: "auto" },
		rules: [],
		audit: { enabled: true, path: undefined, maxFieldLength: 2000 },
		allowAutoApprove: true,
		onConfigError: "deny_all",
		rewritePaths: false,
		scanScripts: true,
		onUnreadableScript: "deny",
		denyUninspectable: false,
		uninspectableAllowlist: [],
		denyDeepCommands: false,
		denyDestructiveScripts: false,
		denyUnscannedExecution: false,
		deepCommandAllowlist: [],
		scanIgnore: [],
		denyUnlistedScripts: false,
		scriptAllowlist: [],
		sources: [],
		errors: [],
	};
}

/** New format: rules get a synthetic priority so file order == evaluation order. */
const PATH_GROUP_BASE_PRIORITY = 1_000_000;

/** Explicit wildcard: "any path" / "any shell command" / "any Cline tool". */
const ANY = "*";

function normalizeMatchers(value: unknown): string[] | undefined {
	const list = toArray(value);
	if (!list || list.length === 0) {
		return undefined;
	}
	if (list.some((entry) => entry === ANY || entry === "any")) {
		return undefined;
	}
	return list;
}

/**
 * `paths: [{ path, commands: [{ shell_command, cline_tools, decision }] }]`
 *
 * - `path` 在前，再列权限组合；数组顺序就是优先级，从上往下第一个命中的生效。
 * - 三个维度都建议**显式写** `"*"` 表示"任意"（省略等价于 `*`，仅为兼容保留）：
 *   `path: "*"` = 不限路径；`shell_command: "*"` = 任意 shell 命令；
 *   `cline_tools: "*"` = 任意 Cline 工具。
 * - `shell_command` 匹配 shell 命令（旧名 `command` 仍兼容）。
 * - `cline_tools` 匹配 Cline 工具名（旧名 `tools` 仍兼容）。
 */
/** 档位里的 allow 列表：字符串 / 数组 / `"*"`（= 空，交给兜底 deny）。 */
function asAllowList(value: unknown): string[] | undefined {
	if (value === undefined) {
		return [];
	}
	if (typeof value === "string") {
		return value === ANY ? [] : [value];
	}
	if (!Array.isArray(value)) {
		return undefined;
	}
	const out = value.filter((entry): entry is string => typeof entry === "string");
	return out.includes(ANY) ? [] : out;
}

/**
 * 合并用户自定义的 `levels`（C1：允许覆盖内置档位）。
 * 缺 `shell_commands`/`cline_tools` 时继承内置同名档位；写 `decision`/`ask` 直接报错（I1）。
 */
function mergeLevels(
	raw: unknown,
	file: ConfigFile,
	errors: string[],
	out: Record<string, LevelDefinition>,
): void {
	if (raw === undefined) {
		return;
	}
	if (typeof raw !== "object" || raw === null) {
		errors.push(`${file.path}: "levels" 必须是对象`);
		return;
	}
	for (const [name, value] of Object.entries(raw as Record<string, unknown>)) {
		if (name === CUSTOM_LEVEL) {
			errors.push(
				`${file.path}: "custom" 是保留名，不要定义（它表示"用内联规则"）`,
			);
			continue;
		}
		if (typeof value !== "object" || value === null) {
			errors.push(`${file.path}: levels.${name} 必须是对象`);
			continue;
		}
		const record = value as Record<string, unknown>;
		if ("decision" in record || "ask" in record) {
			errors.push(
				`${file.path}: levels.${name} 不能写 decision / ask —— 四档只产出 allow/deny（要 ask 请在 path 组上写 "ask_approve": true，或用 level: "custom"）`,
			);
			continue;
		}
		const key = LEVEL_ALIASES[name] ?? name;
		const base = out[key] ?? BUILTIN_LEVELS[key];
		// 允许 `"shell_commands": ["cat"]` 和 `"shell_commands": { "allow": ["cat"] }` 两种写法。
		const pickAllow = (value: unknown): unknown => {
			if (Array.isArray(value) || typeof value === "string") {
				return value;
			}
			if (typeof value === "object" && value !== null) {
				return (value as Record<string, unknown>).allow;
			}
			return value;
		};
		const shellRaw = record.shell_commands;
		const toolsRaw = record.cline_tools;
		const shell = asAllowList(pickAllow(shellRaw));
		const tools = asAllowList(pickAllow(toolsRaw));
		if (shell === undefined || tools === undefined) {
			errors.push(
				`${file.path}: levels.${name} 的 shell_commands/cline_tools 必须是字符串数组（或 { allow: [...] }）`,
			);
			continue;
		}
		out[key] = {
			description:
				typeof record.description === "string"
					? record.description
					: base?.description,
			shellCommands: {
				allow: shellRaw === undefined ? (base?.shellCommands.allow ?? []) : shell,
			},
			clineTools: {
				allow: toolsRaw === undefined ? (base?.clineTools.allow ?? []) : tools,
			},
			apis: parseApis(record.apis, base, key),
		};
	}
}

/**
 * 粗判某档位是否允许 `rm`：apply_patch 的 Delete/Move 需要"可删"能力。
 * 只用来做这一处判定，真正的命令匹配仍走引擎。
 */
function allowsRm(patterns: readonly string[]): boolean {
	const probe = "rm -f probe";
	for (const pattern of patterns) {
		if (pattern === "rm" || pattern.startsWith("rm ")) {
			return true;
		}
		if (pattern.startsWith("/") && pattern.endsWith("/")) {
			try {
				if (new RegExp(pattern.slice(1, -1), "i").test(probe)) {
					return true;
				}
			} catch {
				// 坏正则会由规则匹配阶段报错
			}
		}
	}
	return false;
}

/** 解析档位的 `apis` 段（Phase 2）：allowKinds / allow / deny。 */
function parseApis(
	raw: unknown,
	base: LevelDefinition | undefined,
	level: string,
): LevelDefinition["apis"] {
	const inherited = base?.apis;
	const fallback: ApiKind[] =
		inherited?.allowKinds ?? LEVEL_API_KINDS[level] ?? [];
	if (raw === undefined) {
		return {
			allowKinds: fallback,
			allow: inherited?.allow,
			deny: inherited?.deny,
		};
	}
	if (typeof raw !== "object" || raw === null) {
		return inherited;
	}
	const record = raw as Record<string, unknown>;
	const kinds = Array.isArray(record.allowKinds)
		? record.allowKinds.filter(
				(entry): entry is ApiKind =>
					entry === "read" || entry === "write" || entry === "delete",
			)
		: fallback;
	return {
		allowKinds: kinds,
		allow: toArray(record.allow) ?? inherited?.allow,
		deny: toArray(record.deny) ?? inherited?.deny,
	};
}

export function normalizePathGroups(
	groups: unknown,
	file: ConfigFile,
	cwd: string,
	env: Record<string, string | undefined>,
	errors: string[],
	levels: Record<string, LevelDefinition> = BUILTIN_LEVELS,
): Array<Rule & { sourceRank: number; order: number }> {
	if (groups === undefined) {
		return [];
	}
	if (!Array.isArray(groups)) {
		errors.push(`${file.path}: "paths" must be an array`);
		return [];
	}

	const out: Array<Rule & { sourceRank: number; order: number }> = [];
	let cursor = 0;

	groups.forEach((rawGroup, groupIndex) => {
		if (typeof rawGroup !== "object" || rawGroup === null) {
			return;
		}
		const group = rawGroup as Record<string, unknown>;
		const groupId =
			typeof group.id === "string" && group.id.length > 0
				? group.id
				: `path#${groupIndex}`;
		// ask_approve：默认不写 = deny；写 true 才把该组的 deny 降级为 ask。
		const rawAskApprove = group.ask_approve;
		if (rawAskApprove !== undefined && typeof rawAskApprove !== "boolean") {
			errors.push(
				`${file.path}: ${groupId} 的 ask_approve 必须是 true / false（收到 ${JSON.stringify(rawAskApprove)}）`,
			);
			return;
		}
		const askApprove = rawAskApprove === true;
		/** 把 ask_approve 挂到该组展开出的每条规则上（deny 降级具有归因用）。 */
		const askFlag = askApprove ? { askApprove: true } : {};
		const rawPaths = toArray(group.path ?? group.paths ?? ANY);
		const anyPath = !rawPaths || rawPaths.includes(ANY);
		const pathPatterns = anyPath
			? undefined
			: rawPaths.map((pattern) => canonicalizePattern(pattern, { cwd, env }));

		// ── v4 档位：`path` + `level` 一行搞定，不再抄命令/工具列表 ────────────
		const levelName = typeof group.level === "string" ? group.level : undefined;
		const hasInlineRules =
			Array.isArray(group.shell_commands) ||
			Array.isArray(group.cline_tools) ||
			Array.isArray(group.commands);
		if (levelName && levelName !== CUSTOM_LEVEL) {
			if (hasInlineRules) {
				errors.push(
					`${file.path}: ${groupId} 不能同时写 "level" 和内联规则（要自定义请用 level: "custom"）`,
				);
				return;
			}
			const canonicalName = levels[levelName]
				? levelName
				: LEVEL_ALIASES[levelName];
			const definition = canonicalName ? levels[canonicalName] : undefined;
			if (!definition) {
				errors.push(
					`${file.path}: ${groupId} 引用了未定义的档位 "${levelName}"（可用：${Object.keys(levels).join(", ")}）`,
				);
				return;
			}
			const levelKey = canonicalName ?? levelName;
			const reason = typeof group.reason === "string" ? group.reason : undefined;
			const description =
				typeof group.description === "string" ? group.description : undefined;
			const users = toArray(group.user);
			const emitLevel = (
				kind: "shell" | "tool",
				allow: readonly string[],
			): void => {
				if (allow.length > 0) {
					out.push({
						id: `${groupId}.${kind}[0]`,
						decision: "allow",
						user: users,
						path: pathPatterns,
						command: kind === "shell" ? [...allow] : undefined,
						tools: kind === "tool" ? [...allow] : undefined,
						subjectKind: kind === "shell" ? "command" : "path",
						level: levelKey,
						...askFlag,
						priority: PATH_GROUP_BASE_PRIORITY - cursor,
						description,
						sourceRank: file.sourceRank,
						order: cursor,
					});
					cursor += 1;
				}
				// I2：档位必须全覆盖 —— 没进 allow 的一律 deny。
				out.push({
					id: `${groupId}.${kind}[${allow.length > 0 ? 1 : 0}]`,
					decision: "deny",
					user: users,
					path: pathPatterns,
					subjectKind: kind === "shell" ? "command" : "path",
					level: levelKey,
					...askFlag,
					priority: PATH_GROUP_BASE_PRIORITY - cursor,
					reason,
					description,
					sourceRank: file.sourceRank,
					order: cursor,
				});
				cursor += 1;
			};
			emitLevel("shell", definition.shellCommands.allow);
			emitLevel("tool", definition.clineTools.allow);
			return;
		}
		if (levelName === CUSTOM_LEVEL && !hasInlineRules) {
			errors.push(
				`${file.path}: ${groupId} 用了 level: "custom"，就必须自己写 shell_commands / cline_tools`,
			);
			return;
		}

		const splitShell = Array.isArray(group.shell_commands)
			? (group.shell_commands as unknown[])
			: undefined;
		const splitTools = Array.isArray(group.cline_tools)
			? (group.cline_tools as unknown[])
			: undefined;
		const legacy = Array.isArray(group.commands)
			? (group.commands as unknown[])
			: [];

		if ((splitShell || splitTools) && legacy.length > 0) {
			errors.push(
				`${file.path}: ${groupId} 不能同时使用 commands 与 shell_commands/cline_tools`,
			);
			return;
		}

		const emit = (
			kind: "shell" | "tool" | "legacy",
			rawEntry: unknown,
			entryIndex: number,
		): void => {
			if (typeof rawEntry !== "object" || rawEntry === null) {
				return;
			}
			const entry = rawEntry as Record<string, unknown>;
			const decision = entry.decision;
			if (
				typeof decision !== "string" ||
				!DECISIONS.includes(decision as Decision)
			) {
				errors.push(
					`${file.path}: ${groupId} entry #${entryIndex} has invalid decision ${JSON.stringify(decision)}`,
				);
				return;
			}

			// 每个条目只属于一个维度：shell 命令 或 Cline 工具。
			// `"*"` 表示该维度不限；`match` 是新写法，其余为旧键名兼容。
			let shellCommands: string[] | undefined;
			let toolNames: string[] | undefined;
			if (kind === "shell") {
				shellCommands = normalizeMatchers(entry.match ?? entry.command ?? ANY);
			} else if (kind === "tool") {
				toolNames = normalizeMatchers(
					entry.match ?? entry.tool ?? entry.tools ?? ANY,
				);
			} else {
				shellCommands = normalizeMatchers(
					entry.shell_command ?? entry.command ?? ANY,
				);
				toolNames = normalizeMatchers(entry.cline_tools ?? entry.tools ?? ANY);
				if (shellCommands && toolNames) {
					errors.push(
						`${file.path}: ${groupId} entry #${entryIndex} 同时给了 shell_command 和 cline_tools 的具体列表 —— 这样的规则永远不会命中（文件工具走不到 command 分支），请拆成两条`,
					);
					return;
				}
			}

			out.push({
				id:
					typeof entry.id === "string" && entry.id.length > 0
						? entry.id
						: kind === "legacy"
							? `${groupId}[${entryIndex}]`
							: `${groupId}.${kind}[${entryIndex}]`,
				decision: decision as Decision,
				user: toArray(entry.user),
				path: pathPatterns,
				command: shellCommands,
				tools: toolNames,
				subjectKind:
					kind === "shell" ? "command" : kind === "tool" ? "path" : undefined,
				...askFlag,
				// File order is the evaluation order.
				priority: PATH_GROUP_BASE_PRIORITY - cursor,
				reason: typeof entry.reason === "string" ? entry.reason : undefined,
				description:
					typeof entry.description === "string"
						? entry.description
						: typeof group.description === "string"
							? group.description
							: undefined,
				sourceRank: file.sourceRank,
				order: cursor,
			});
			cursor += 1;
		};

		if (splitShell || splitTools) {
			(splitShell ?? []).forEach((entry, index) => emit("shell", entry, index));
			(splitTools ?? []).forEach((entry, index) => emit("tool", entry, index));
			return;
		}

		if (legacy.length === 0) {
			errors.push(
				`${file.path}: ${groupId} 需要 "shell_commands" / "cline_tools"（或旧写法 "commands"）并且非空`,
			);
			return;
		}
		legacy.forEach((entry, index) => emit("legacy", entry, index));
	});

	return out;
}

export interface LoadPolicyOptions {
	workspaceRoot?: string;
	home: string;
	cwd?: string;
	env: Record<string, string | undefined>;
	/** Override search paths (tests). */
	configPaths?: CandidateConfigFile[];
}

export interface LoadedPolicy {
	policy: Policy;
	/** Changes when any config file changes; used to invalidate the cache. */
	signature: string;
}

function fileSignature(path: string): string {
	try {
		const stat = statSync(path);
		return `${stat.mtimeMs}:${stat.size}`;
	} catch {
		return "missing";
	}
}

export function loadPolicySync(options: LoadPolicyOptions): LoadedPolicy {
	const env = options.env;
	const cwd = options.cwd ?? options.workspaceRoot ?? options.home;
	const policy = defaultPolicy();
	const levels: Record<string, LevelDefinition> = { ...BUILTIN_LEVELS };
	const signatureParts: string[] = [];
	const staged: Array<Rule & { sourceRank: number; order: number }> = [];
	const seenPaths = new Set<string>();
	let order = 0;

	const candidates =
		options.configPaths ??
		resolveConfigPaths({
			workspaceRoot: options.workspaceRoot,
			home: options.home,
			env,
		});

	for (const candidate of candidates) {
		// `<workspace>/.cline/…` and `~/.cline/…` are the same file when Cline is
		// opened on the home directory: load it once, not twice.
		if (seenPaths.has(resolve(candidate.path))) {
			continue;
		}
		seenPaths.add(resolve(candidate.path));
		const file = readConfigFile(candidate.path, candidate.sourceRank);
		if (!file) {
			continue;
		}
		signatureParts.push(`${file.path}:${fileSignature(file.path)}`);
		policy.sources.push(file.path);
		if (file.error) {
			policy.errors.push(`${file.path}: ${file.error}`);
			continue;
		}

		const data = file.data;
		const defaults = data.defaults;
		if (typeof defaults === "object" && defaults !== null) {
			const record = defaults as Record<string, unknown>;
			if (DECISIONS.includes(record.decision as Decision)) {
				policy.defaults.decision = record.decision as Decision;
			}
			if (DECISIONS.includes(record.unanalyzable as Decision)) {
				policy.defaults.unanalyzable = record.unanalyzable as Decision;
			}
			if (typeof record.case_insensitive === "boolean") {
				policy.defaults.caseInsensitive = record.case_insensitive;
			}
		}
		policy.allowAutoApprove = asBoolean(
			data.allow_auto_approve,
			policy.allowAutoApprove,
		);
		policy.rewritePaths = asBoolean(data.rewrite_paths, policy.rewritePaths);
		policy.scanScripts = asBoolean(data.scan_scripts, policy.scanScripts);
		policy.denyUninspectable = asBoolean(
			data.deny_uninspectable,
			policy.denyUninspectable,
		);
		const uninspectableAllowlist = toArray(data.uninspectable_allowlist);
		if (uninspectableAllowlist) {
			policy.uninspectableAllowlist = uninspectableAllowlist;
		}
		policy.denyDeepCommands = asBoolean(
			data.deny_deep_commands,
			policy.denyDeepCommands,
		);
		policy.denyDestructiveScripts = asBoolean(
			data.deny_destructive_scripts,
			policy.denyDestructiveScripts,
		);
		policy.denyUnscannedExecution = asBoolean(
			data.deny_unscanned_execution,
			policy.denyUnscannedExecution,
		);
		const deepAllowlist = toArray(data.deep_command_allowlist);
		if (deepAllowlist) {
			policy.deepCommandAllowlist = deepAllowlist;
		}
		const scanIgnore = toArray(data.scan_ignore);
		if (scanIgnore) {
			policy.scanIgnore = scanIgnore.map((pattern) =>
				canonicalizePattern(pattern, { cwd, env }),
			);
		}
		policy.denyUnlistedScripts = asBoolean(
			data.deny_unlisted_scripts,
			policy.denyUnlistedScripts,
		);
		const scriptAllowlist = toArray(data.script_allowlist);
		if (scriptAllowlist) {
			policy.scriptAllowlist = scriptAllowlist.map((pattern) =>
				canonicalizePattern(pattern, { cwd, env }),
			);
		}
		if (
			data.on_unreadable_script === "deny" ||
			data.on_unreadable_script === "ask" ||
			data.on_unreadable_script === "allow"
		) {
			policy.onUnreadableScript = data.on_unreadable_script;
		}
		if (
			data.on_config_error === "defaults" ||
			data.on_config_error === "deny_all"
		) {
			policy.onConfigError = data.on_config_error;
		}
		const audit = data.audit;
		if (typeof audit === "object" && audit !== null) {
			const record = audit as Record<string, unknown>;
			policy.audit.enabled = asBoolean(
				record.enabled,
				policy.audit.enabled ?? true,
			);
			if (typeof record.path === "string") {
				policy.audit.path = record.path;
			}
			if (typeof record.max_field_length === "number") {
				policy.audit.maxFieldLength = record.max_field_length;
			}
		}

		// v4 档位：内置 + 用户覆盖（后面的文件覆盖前面的）
		mergeLevels(data.levels, file, policy.errors, levels);

		const rawRules = Array.isArray(data.rules) ? data.rules : [];
		rawRules.forEach((raw, index) => {
			if (typeof raw !== "object" || raw === null) {
				return;
			}
			const rule = normalizeRule(
				raw as RawRule,
				index,
				file,
				cwd,
				env,
				policy.errors,
			);
			if (rule) {
				staged.push({ ...rule, sourceRank: file.sourceRank, order: order++ });
			}
		});

		// New, path-centric format. Its rules always outrank legacy `rules`
		// (their synthetic priority is far above any hand-written number).
		for (const rule of normalizePathGroups(
			data.paths,
			file,
			cwd,
			env,
			policy.errors,
			levels,
		)) {
			staged.push({ ...rule, order: order++ });
		}
	}

	staged.sort(
		(a, b) =>
			(b.priority ?? 0) - (a.priority ?? 0) ||
			b.sourceRank - a.sourceRank ||
			a.order - b.order,
	);
	policy.rules = staged.map((entry) => {
		const clone: Rule & { sourceRank?: number; order?: number } = { ...entry };
		clone.sourceRank = undefined;
		clone.order = undefined;
		return clone as Rule;
	});

	// v4：把最终档位表挂到 policy 上（apply_patch 的 Delete/Move 判定要用）
	policy.levels = levels;
	policy.levelAllowsDelete = Object.fromEntries(
		Object.entries(levels).map(([name, definition]) => [
			name,
			allowsRm(definition.shellCommands.allow),
		]),
	);

	if (policy.errors.length > 0 && policy.onConfigError === "deny_all") {
		policy.defaults.decision = "deny";
		policy.defaults.unanalyzable = "deny";
		policy.rules = [
			{
				id: "__config_error__",
				decision: "deny",
				tools: ["*"],
				reason: `permission-policy invalid: ${policy.errors.join("; ")}`,
			},
			...policy.rules,
		];
	}

	return { policy, signature: signatureParts.join("|") };
}

