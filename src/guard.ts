import { auditLog } from "./audit";
import {
	type CandidateConfigFile,
	loadPolicySync,
} from "./config";
import { matchGlob } from "./glob";
import {
	decide,
	deriveNeedles,
	evaluateContentPaths,
	isCaseInsensitive,
	matchesCommand,
	type Violation,
} from "./decide";
import { extractSubjects } from "./extract";
import {
	classifyExecutable,
	isDestructiveAndDynamic,
	moduleCandidates,
	OPAQUE_EXT,
	scanInlineCode,
	scanScriptFiles,
} from "./scan";
import type { DecisionResult, Identity, Policy } from "./types";

export interface GuardOptions {
	workspaceRoot: string;
	home: string;
	env?: Record<string, string | undefined>;
	identity?: Identity;
	configPaths?: CandidateConfigFile[];
}

export interface EvaluateOptions {
	toolName: string;
	input: unknown;
	session?: { agentId?: string; conversationId?: string; runId?: string };
	cwd?: string;
}

export interface Evaluation {
	result: DecisionResult;
	policy: Policy;
	enabled: boolean;
}

/** `apply_patch` 的补丁正文（两种入参形态）。 */
function patchTextOf(input: unknown): string {
	if (typeof input === "string") {
		return input;
	}
	const record =
		input && typeof input === "object"
			? (input as Record<string, unknown>)
			: undefined;
	return typeof record?.input === "string" ? record.input : "";
}

/**
 * 该规则所属档位是否允许删除。
 * 没有 `level`（v3 内联规则 / custom）= 用户自己负责，视为允许。
 */
function ruleAllowsDelete(policy: Policy, ruleId?: string): boolean {
	if (!ruleId) {
		return false;
	}
	const rule = policy.rules.find((entry) => entry.id === ruleId);
	if (!rule?.level) {
		return true;
	}
	return policy.levelAllowsDelete?.[rule.level] ?? false;
}


/**
 * The policy engine facade shared by the SDK plugin and the file-based hook.
 * Re-reads the config whenever a config file's mtime/size changes.
 */
export class PermissionGuard {
	private policy: Policy | undefined;
	private signature = "";

	constructor(private readonly options: GuardOptions) {}

	get env(): Record<string, string | undefined> {
		return this.options.env ?? (process.env as Record<string, string | undefined>);
	}

	get currentPolicy(): Policy {
		return this.refresh().policy;
	}

	refresh(): { policy: Policy; changed: boolean } {
		const loaded = loadPolicySync({
			workspaceRoot: this.options.workspaceRoot,
			home: this.options.home,
			cwd: this.options.workspaceRoot,
			env: this.env,
			configPaths: this.options.configPaths,
		});
		const changed = loaded.signature !== this.signature;
		if (changed || !this.policy) {
			this.policy = loaded.policy;
			this.signature = loaded.signature;
		}
		return { policy: this.policy, changed };
	}

	evaluate(options: EvaluateOptions): Evaluation {
		const { policy } = this.refresh();
		const cwd = options.cwd ?? this.options.workspaceRoot;
		const extraction = extractSubjects({
			toolName: options.toolName,
			input: options.input,
			cwd,
			workspaceRoots: [this.options.workspaceRoot],
			env: this.env,
		});

		const violations: Violation[] = [];
		const caseInsensitive = isCaseInsensitive(policy);
		const isIgnored = (file: string): boolean =>
			policy.scanIgnore.some((pattern) =>
				matchGlob(pattern, file, { caseInsensitive }),
			);

		// 1) Nothing static can be derived from `python -c`, `xargs`, `find -exec`...
		if (policy.denyUninspectable) {
			const exempt = (reason: string): boolean => {
				const firstToken = reason.split(/\s+/)[0] ?? "";
				return policy.uninspectableAllowlist.some((entry) => {
					const pattern = entry.trim();
					if (!pattern) {
						return false;
					}
					return (
						matchGlob(pattern, firstToken, { caseInsensitive }) ||
						reason.includes(`\`${pattern}\``)
					);
				});
			};
			for (const reason of extraction.opaque) {
				if (exempt(reason)) {
					continue;
				}
				violations.push({
					decision: "deny",
					ruleId: "uninspectable",
					reason: `无法静态分析的执行（deny_uninspectable）: ${reason}`,
				});
			}
		}

		// 1b) Inline code (`python -c "…"`) is exempt from the gate above only for
		//     allowlisted programs, so its text is scanned like a script file.
		if (policy.scanScripts && extraction.inlineCode.length > 0) {
			const needles = deriveNeedles(policy);
			for (const code of extraction.inlineCode) {
				for (const finding of scanInlineCode(code, { needles })) {
					violations.push({
						decision: "deny",
						ruleId: "script-scan",
						reason: `内联代码引用了受保护路径 "${finding.needle}"，且包含${
							finding.kind === "destructive" ? "写/删操作" : "动态路径构造"
						}`,
					});
				}
				// 没有 needle 也要判：`python -c 'exec(base64.b64decode(...))'`
				// 这类载荷里根本不会出现明文路径。
				if (
					policy.denyDestructiveScripts &&
					isDestructiveAndDynamic(code)
				) {
					violations.push({
						decision: "deny",
						ruleId: "script-risky",
						reason:
							"内联代码含写/删或代码执行操作，且路径为动态构造（deny_destructive_scripts）",
					});
				}
			}
		}

		// 2) `make` / `npm run` / binaries: the payload lives in another file.
		if (policy.denyDeepCommands) {
			for (const subject of extraction.subjects) {
				if (subject.kind !== "command" || !subject.deep) {
					continue;
				}
				const allowed = policy.deepCommandAllowlist.some((pattern) =>
					matchesCommand(pattern, subject, caseInsensitive),
				);
				if (!allowed) {
					violations.push({
						decision: "deny",
						ruleId: "deep-command",
						reason: `无法静态分析的深层命令（deny_deep_commands）: ${subject.raw}`,
					});
				}
			}
		}

		// 3) Anything executed *by path*: text scripts get scanned, compiled
		//    artefacts are opaque and can be denied outright.
		const scanTargets = new Set<string>();
		for (const file of extraction.scriptPaths) {
			if (isIgnored(file)) {
				continue;
			}
			// `python evil.pyc` / `java Foo.class`：脚本槽里也可能是编译产物。
			if (OPAQUE_EXT.test(file) || classifyExecutable(file) === "binary") {
				if (policy.denyUnscannedExecution) {
					violations.push({
						decision: "deny",
						ruleId: "unscanned-binary",
						reason: `直接执行了无法静态检查的二进制/编译产物（deny_unscanned_execution）: ${file}`,
					});
				}
				continue;
			}
			scanTargets.add(file);
		}
		for (const file of extraction.directExecPaths) {
			if (scanTargets.has(file) || isIgnored(file)) {
				continue;
			}
			const kind = classifyExecutable(file);
			if (kind === "text") {
				scanTargets.add(file);
			} else if (kind === "binary" && policy.denyUnscannedExecution) {
				violations.push({
					decision: "deny",
					ruleId: "unscanned-binary",
					reason: `直接执行了无法静态检查的二进制/编译产物（deny_unscanned_execution）: ${file}`,
				});
			}
		}
		// `python -m pkg`：模块入口不在 argv 的文件槽里，按命令的 cwd 找。
		for (const subject of extraction.subjects) {
			if (subject.kind !== "command") {
				continue;
			}
			const dashM = subject.argv.indexOf("-m");
			if (dashM === -1 || !/^(?:python[\d.]*|node|nodejs)$/.test(subject.program)) {
				continue;
			}
			const module = subject.argv[dashM + 1];
			if (!module || module.startsWith("-")) {
				continue;
			}
			for (const candidate of moduleCandidates(module, subject.cwd ?? cwd)) {
				if (!isIgnored(candidate) && classifyExecutable(candidate) === "text") {
					scanTargets.add(candidate);
					break;
				}
			}
		}

		// 4) Scripts + build configs: read the content, look for protected paths
		//    and destructive operations.
		if (
			policy.scanScripts &&
			(scanTargets.size > 0 || extraction.inspectPaths.length > 0)
		) {
			// Only *executed* scripts go through the allowlist; pom.xml/package.json
			// / .git/config are inspected regardless of it.
			if (policy.denyUnlistedScripts) {
				for (const file of scanTargets) {
					const listed = policy.scriptAllowlist.some((pattern) =>
						matchGlob(pattern, file, { caseInsensitive }),
					);
					if (!listed) {
						violations.push({
							decision: "deny",
							ruleId: "unlisted-script",
							reason: `脚本不在 script_allowlist 里（deny_unlisted_scripts）: ${file}`,
						});
					}
				}
			}
			const allTargets = new Set(scanTargets);
			for (const file of extraction.inspectPaths) {
				if (!isIgnored(file)) {
					allTargets.add(file);
				}
			}
			const scan = scanScriptFiles([...allTargets], {
				needles: deriveNeedles(policy),
				cwd,
				env: this.env,
				shouldSkip: isIgnored,
			});
			for (const finding of scan.findings) {
				violations.push({
					decision: "deny",
					ruleId: "script-scan",
					reason: `脚本 ${finding.file}:${finding.line} 引用了受保护路径 "${finding.needle}"，且包含${
						finding.kind === "destructive" ? "写/删操作" : "动态路径构造"
					}`,
				});
			}
			for (const file of scan.unreadable) {
				violations.push({
					decision: policy.onUnreadableScript,
					ruleId: "script-unreadable",
					reason: `要执行的脚本无法读取: ${file}`,
				});
			}
			if (policy.denyDestructiveScripts) {
				for (const item of scan.risky) {
					violations.push({
						decision: "deny",
						ruleId: "script-risky",
						reason: `脚本 ${item.file}:${item.line} 含写/删操作且路径为动态构造（deny_destructive_scripts）`,
					});
				}
			}
			// Paths that appear inside the content are judged by the real path
			// rules (not just the needle prefilter).
			for (const violation of evaluateContentPaths(scan.contentPaths, {
				policy,
				identity: this.options.identity ?? {},
				toolName: options.toolName,
			})) {
				violations.push(violation);
			}
		}

		let result = decide({
			toolName: options.toolName,
			subjects: extraction.subjects,
			identity: this.options.identity ?? {},
			opaque: extraction.opaque,
			policy,
			violations,
		});

		// v4：`apply_patch` 的 Delete File / Move to 需要"可删"档位 —— 否则 write 档
		// 只要用 apply_patch 就能删文件，档位形同虚设。
		if (
			options.toolName === "apply_patch" &&
			/\*\*\*\s*(?:Delete File|Move to)\s*:/.test(patchTextOf(options.input))
		) {
			const offending = result.perSubject.some(
				(entry) =>
					entry.subject.kind === "path" &&
					!ruleAllowsDelete(policy, entry.ruleId),
			);
			if (offending) {
				violations.push({
					decision: "deny",
					ruleId: "patch-needs-delete-level",
					reason:
						"apply_patch 的 Delete File / Move to 需要「可删」档位（delete），当前档位只能写",
				});
				result = decide({
					toolName: options.toolName,
					subjects: extraction.subjects,
					identity: this.options.identity ?? {},
					opaque: extraction.opaque,
					policy,
					violations,
				});
			}
		}

		return {
			result,
			policy,
			// No config file at all => stay out of the way.
			enabled: policy.sources.length > 0,
		};
	}

	audit(options: EvaluateOptions, evaluation: Evaluation, logPath: string): void {
		auditLog(evaluation.policy, logPath, {
			toolName: options.toolName,
			result: evaluation.result,
			identity: {
				email: this.options.identity?.email,
				userId: this.options.identity?.userId,
				organizationId: this.options.identity?.organizationId,
				osUser: this.options.identity?.osUser,
			},
			session: options.session,
			sources: evaluation.policy.sources,
		});
	}
}
