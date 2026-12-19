import { readFileSync } from "node:fs";
import { basename } from "node:path";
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
	ruleMatches,
	type Violation,
} from "./decide";
import { extractSubjects } from "./extract";
import { LEVEL_API_KINDS, type ApiRule } from "./levels";
import { makeTargetsFromArgv, maskMakefile, type MakeSelection } from "./makefile";
import { canonicalize } from "./paths";
import {
	barePathTokens,
	classifyExecutable,
	detectLangs,
	isDestructiveAndDynamic,
	isMakefile,
	moduleCandidates,
	OPAQUE_EXT,
	scanApis,
	scanInlineCode,
	scanScriptFiles,
} from "./scan";
import type {
	ApiKind,
	DecisionResult,
	Identity,
	Policy,
	SessionInfo,
	Subject,
} from "./types";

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
	session?: SessionInfo;
	cwd?: string;
}

export interface Evaluation {
	result: DecisionResult;
	policy: Policy;
	enabled: boolean;
}

/** 某档位允许的 API 类别（未配置则用内置默认）。 */
function apiKindsOf(policy: Policy, level: string): readonly ApiKind[] {
	return policy.levels?.[level]?.apis?.allowKinds ?? LEVEL_API_KINDS[level] ?? [];
}

/** 本次调用涉及的最严档位（允许的类别最少者）。 */
function strictestOf(policy: Policy, levels: Set<string>): string | undefined {
	let best: string | undefined;
	let bestKinds = Number.POSITIVE_INFINITY;
	for (const name of levels) {
		const kinds = apiKindsOf(policy, name);
		if (kinds.length < bestKinds) {
			bestKinds = kinds.length;
			best = name;
		}
	}
	return best;
}

function compileAll(patterns?: readonly string[]): RegExp[] {
	const out: RegExp[] = [];
	for (const pattern of patterns ?? []) {
		try {
			out.push(new RegExp(pattern));
		} catch {
			// 坏正则在配置校验阶段已报错
		}
	}
	return out;
}

/** 路径字面量（与 scan.extractPathLiterals 同口径：带分隔符/`~`，无空白）。 */
function isPathLiteral(value: string): boolean {
	return (value.includes("/") || value.startsWith("~")) && !/\s/.test(value);
}

/**
 * 4b：按行算「这一行允许的类别」。
 *
 * 设计原则是「path - 档位 - command」的配对：一个脚本同时碰 write_no_delete 的路径
 * 和 delete 的路径时，**每一行只按它自己引用的路径**判（多条路径取交集），而不是
 * 整份文件套「最严档位」。行里没有任何可解析的路径字面量 / 唯一赋值的变量时返回
 * undefined → 调用方回退到整份文件的最严档位（fail-closed）。
 */
function buildAllowedKindsAt(
	text: string,
	kindsForLiteral: (literal: string) => readonly ApiKind[] | null,
	barePaths = false,
): (line: number) => readonly ApiKind[] | undefined {
	const lines = text.split("\n");
	const varLits = new Map<string, string[]>();
	for (const line of lines) {
		for (const match of line.matchAll(
			/\b([A-Za-z_]\w*)\s*=\s*["']([^"'\n]+)["']/g,
		)) {
			const name = match[1] ?? "";
			const literal = match[2] ?? "";
			if (!name || !isPathLiteral(literal)) {
				continue;
			}
			const list = varLits.get(name) ?? [];
			if (!list.includes(literal)) {
				list.push(literal);
			}
			varLits.set(name, list);
		}
	}
	const bound = [...varLits.entries()].map(([name, literals]) => ({
		pattern: new RegExp(`\\b${name}\\b`),
		literals,
	}));
	return (line: number) => {
		const lineText = lines[line - 1] ?? "";
		const literals = new Set<string>();
		for (const match of lineText.matchAll(/["']([^"'\n]+)["']/g)) {
			const literal = match[1] ?? "";
			if (isPathLiteral(literal)) {
				literals.add(literal);
			}
		}
		if (barePaths) {
			// Makefile recipe 的路径一般不加引号（`rm -rf /abs/x`）。
			for (const token of barePathTokens(lineText)) {
				literals.add(token);
			}
		}
		for (const entry of bound) {
			// 只认「唯一赋值」的变量：多次赋值说明可能是动态的，不据此放宽。
			if (entry.literals.length === 1 && entry.pattern.test(lineText)) {
				literals.add(entry.literals[0] ?? "");
			}
		}
		let allowed: ApiKind[] | undefined;
		for (const literal of literals) {
			const kinds = kindsForLiteral(literal);
			if (!kinds) {
				continue;
			}
			allowed =
				allowed === undefined
					? [...kinds]
					: allowed.filter((kind) => kinds.includes(kind));
		}
		return allowed;
	};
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

/** 该规则是否来自 `ask_approve: true` 的 path 组（deny → ask 的口子）。 */
function ruleAskApprove(policy: Policy, ruleId?: string): boolean {
	if (!ruleId) {
		return false;
	}
	return policy.rules.find((entry) => entry.id === ruleId)?.askApprove === true;
}

/** 本次调用里 `make` 命令请求的 target（Makefile 只扫对应 recipe）；没跑 make → undefined。 */
function makeSelectionOf(subjects: readonly Subject[]): MakeSelection | undefined {
	let saw = false;
	let includeDefault = false;
	const targets: string[] = [];
	for (const subject of subjects) {
		if (subject.kind !== "command") continue;
		if (subject.program !== "make" && subject.program !== "gmake") continue;
		saw = true;
		const index = subject.argv.findIndex(
			(entry) => basename(entry) === subject.program,
		);
		const args = subject.argv.slice(index >= 0 ? index + 1 : 1);
		const selection = makeTargetsFromArgv(args);
		if (selection.targets) {
			targets.push(...selection.targets);
		}
		if (selection.includeDefault) {
			includeDefault = true;
		}
	}
	if (!saw) {
		return undefined;
	}
	return {
		...(targets.length > 0 ? { targets: [...new Set(targets)] } : {}),
		...(includeDefault ? { includeDefault: true } : {}),
	};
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

		// ── Phase 2：先看这次调用直接碰到的路径命中哪些档位（决定脚本内容怎么判）──
		const levelsInPlay = new Set<string>();
		/** 本次调用是否涉及开了 `ask_approve: true` 的 path 组（deny → ask 的口子）。 */
		let askApproveInPlay = false;
		/** 某个路径命中的档位（顺带记进 levelsInPlay）。 */
		const levelOfPath = (path: string): string | undefined => {
			const subject: Subject = {
				kind: "path",
				path,
				realPath: path,
				origin: "level",
			};
			for (const rule of policy.rules) {
				if (
					!ruleMatches(
						rule,
						subject,
						options.toolName,
						this.options.identity ?? {},
						caseInsensitive,
					)
				) {
					continue;
				}
				if (rule.level) {
					levelsInPlay.add(rule.level);
					if (rule.askApprove === true) {
						askApproveInPlay = true;
					}
					return rule.level;
				}
				return undefined;
			}
			return undefined;
		};
		for (const subject of extraction.subjects) {
			if (subject.kind === "path") {
				levelOfPath(subject.realPath || subject.path);
			}
		}
		// 命令主体：命中的规则 / 它带的路径只要落在 ask_approve 组里，就算开了口子。
		for (const subject of extraction.subjects) {
			if (subject.kind !== "command") {
				continue;
			}
			const identity = this.options.identity ?? {};
			const hit = policy.rules.find((rule) =>
				ruleMatches(rule, subject, options.toolName, identity, caseInsensitive),
			);
			if (hit?.level) {
				// make 的 recipe 里可能是静态归因不到的 `$(VAR)`：档位按命令主体命中的那个组
				// （`make -C dir` → dir 的组）来，否则会掉到 read_only 兜底。
				if (subject.program === "make" || subject.program === "gmake") {
					levelsInPlay.add(hit.level);
				}
			}
			if (hit?.askApprove === true) {
				askApproveInPlay = true;
			}
			for (const entry of subject.paths) {
				const path = entry.realPath || entry.path;
				const pathSubject: Subject = {
					kind: "path",
					path,
					realPath: path,
					origin: "ask",
				};
				const pathHit = policy.rules.find((rule) =>
					ruleMatches(rule, pathSubject, options.toolName, identity, caseInsensitive),
				);
				if (pathHit?.askApprove === true) {
					askApproveInPlay = true;
				}
			}
		}
		let strictestLevel = strictestOf(policy, levelsInPlay);
		const levelActive = (): boolean => strictestLevel !== undefined;

		// 重定向写入（`> file` / `>> file`）需要目标路径的档位允许 write ——
		// 否则 read_only 档只要 `cat a > 目标` 就能改内容。
		for (const subject of extraction.subjects) {
			if (subject.kind !== "command") {
				continue;
			}
			for (const path of subject.paths) {
				if (path.origin !== "redirect-write") {
					continue;
				}
				const level = levelOfPath(path.realPath || path.path);
				if (!level) {
					continue;
				}
				if (!apiKindsOf(policy, level).includes("write")) {
					violations.push({
						decision: "deny",
						ruleId: `${level}.redirect`,
						reason: `重定向写入 ${path.path} 需要「可写」档位，当前档位 ${level} 不允许`,
					});
				}
			}
		}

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
		//     档位生效时改由 API 白名单判（见 4b），旧的 needle/destructive 判断不再单独否决。
		if (policy.scanScripts && extraction.inlineCode.length > 0 && !levelActive()) {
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

		// 有脚本/内联代码，但**没有任何档位命中**（例如 `bash <<EOF … EOF` 的命令
		// 自己不带路径）→ 按 read_only 扫内容。否则 v4 策略下这种 payload 会
		// 因为"没档位进 play"直接放行（v3 的 needle 判据对 `**/id_rsa` 这类
		// 通配规则也提不出 needle）。
		if (
			!strictestLevel &&
			(scanTargets.size > 0 || extraction.inlineCode.length > 0) &&
			policy.rules.some((rule) => rule.level)
		) {
			strictestLevel = "read_only";
		}

		// 4) Scripts + build configs: read the content, look for protected paths
		//    and destructive operations.
		if (
			policy.scanScripts &&
			(scanTargets.size > 0 ||
				extraction.inspectPaths.length > 0 ||
				// `bash <<EOF … EOF` / `python3 -c "…"`：payload 不在文件里，
				// 但一样要按档位的 apis 白名单扫（否则 v4 下 heredoc 直接放行）。
				extraction.inlineCode.length > 0)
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
			const makeSelection = makeSelectionOf(extraction.subjects);
			const scan = scanScriptFiles([...allTargets], {
				needles: deriveNeedles(policy),
				cwd,
				env: this.env,
				shouldSkip: isIgnored,
				...(makeSelection ? { makeSelection } : {}),
			});
			// 4a) 脚本内容里出现的路径也会引入档位（例如脚本里写了受管路径）
			for (const path of scan.contentPaths) {
				levelOfPath(path);
			}
			strictestLevel = strictestOf(policy, levelsInPlay) ?? strictestLevel;

			// 4b) 档位生效：用该档位的 API 白名单判脚本内容（Phase 2）
			if (strictestLevel) {
				const levelName = strictestLevel;
				const definition = policy.levels?.[levelName];
				const apiPolicy = {
					allowKinds: apiKindsOf(policy, levelName),
					allow: compileAll(definition?.apis?.allow),
					deny: compileAll(definition?.apis?.deny),
				};
				const texts: Array<{
					file: string;
					text: string;
					langs?: Array<ApiRule["lang"]>;
				}> = [];
				for (const file of scan.scanned) {
					try {
						const raw = readFileSync(file, "utf8");
						// Makefile：只看被请求 target 的 recipe（与 scanOne 同一口径）。
						const text = isMakefile(file)
							? maskMakefile(raw, makeSelection)
							: raw;
						texts.push({ file, text, langs: detectLangs(file, text) });
					} catch {
						// 读不到就交给下面的 script-unreadable
					}
				}
				// 内联代码（python -c / node -e / sh -c …）按解释器判断语言
				const programs = new Set(
					extraction.subjects
						.filter((subject) => subject.kind === "command")
						.map((subject) => (subject.kind === "command" ? subject.program : "")),
				);
				const inlineLangs = new Set<ApiRule["lang"]>();
				for (const program of programs) {
					if (/^python/.test(program)) inlineLangs.add("python");
					else if (/^(?:node|bun|deno)/.test(program)) inlineLangs.add("node");
					else if (/^java/.test(program)) inlineLangs.add("java");
					else if (/^(?:sh|bash|zsh|ksh|dash|fish)$/.test(program)) inlineLangs.add("shell");
				}
				extraction.inlineCode.forEach((code, index) => {
					texts.push({
						file: `inline#${index + 1}`,
						text: code,
						langs: inlineLangs.size > 0 ? [...inlineLangs] : undefined,
					});
				});
				const kindsCache = new Map<string, readonly ApiKind[] | null>();
				const kindsForLiteral = (
					literal: string,
				): readonly ApiKind[] | null => {
					if (kindsCache.has(literal)) {
						return kindsCache.get(literal) ?? null;
					}
					const resolved = canonicalize(literal, {
						cwd,
						env: this.env,
					});
					let kinds: readonly ApiKind[] | null = null;
					if (resolved.resolvable) {
						const level = levelOfPath(resolved.realPath || resolved.absolute);
						if (level) {
							kinds = apiKindsOf(policy, level);
						}
					}
					kindsCache.set(literal, kinds);
					return kinds;
				};
				for (const { file, text, langs } of texts) {
					// 按「path - command」配对：每行按自己提到的路径所在的档位判
					// （多条路径取交集）；该行没有可用路径信息时回退最严档位。
					const allowedKindsAt = buildAllowedKindsAt(
						text,
						kindsForLiteral,
						isMakefile(file),
					);
					for (const finding of scanApis(text, {
						...apiPolicy,
						langs,
						allowedKindsAt,
					})) {
						violations.push({
							decision: "deny",
							ruleId: `${levelName}.api`,
							reason: `档位 ${levelName} 不允许脚本里的 ${finding.note}（${file}:${finding.line}）`,
						});
					}
				}
			} else {
				// 没有档位介入 → 保持 v3 的 needle / destructive 判断
				for (const finding of scan.findings) {
					violations.push({
						decision: "deny",
						ruleId: "script-scan",
						reason: `脚本 ${finding.file}:${finding.line} 引用了受保护路径 "${finding.needle}"，且包含${
							finding.kind === "destructive" ? "写/删操作" : "动态路径构造"
						}`,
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
			}
			for (const file of scan.unreadable) {
				violations.push({
					decision: policy.onUnreadableScript,
					ruleId: "script-unreadable",
					reason: `要执行的脚本无法读取: ${file}`,
				});
			}
			// Paths that appear inside the content are judged by the real path
			// rules (not just the needle prefilter). 档位路径除外 —— 它们由上面的
			// API 白名单判定，否则工具维度的兜底 deny 会压过档位。
			for (const violation of evaluateContentPaths(scan.contentPaths, {
				policy,
				identity: this.options.identity ?? {},
				toolName: options.toolName,
			})) {
				const rule = policy.rules.find((entry) => entry.id === violation.ruleId);
				if (rule?.level) {
					continue;
				}
				violations.push(violation);
			}
		}

		// ask_approve：本次调用涉及开了口子的组 → guard 层产生的 deny 违规降级为 ask。
		// 没开的组的 deny 由 decide 里的 per-subject 规则命中产生，不受影响（仍 deny）。
		if (askApproveInPlay) {
			for (const violation of violations) {
				if (violation.decision === "deny") {
					violation.askApprove = true;
				}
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
			const offending = result.perSubject.filter(
				(entry) =>
					entry.subject.kind === "path" &&
					!ruleAllowsDelete(policy, entry.ruleId),
			);
			if (offending.length > 0) {
				// 只有「所有冒犯的路径」都来自 ask_approve 组才降级为 ask（混合 → 仍 deny）。
				const askable = offending.every((entry) =>
					ruleAskApprove(policy, entry.ruleId),
				);
				violations.push({
					decision: "deny",
					ruleId: "patch-needs-delete-level",
					reason:
						"apply_patch 的 Delete File / Move to 需要「可删」档位（delete），当前档位只能写",
					...(askable ? { askApprove: true } : {}),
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

		// background-terminal：`deleteLogs: true` 会 `rm -rf <job 目录>`，
		// 和 apply_patch 的 Delete 一样，必须要求"可删"档位。
		const backgroundDelete =
			options.toolName === "delete_background_command" &&
			typeof options.input === "object" &&
			options.input !== null &&
			(options.input as Record<string, unknown>).deleteLogs === true;
		if (backgroundDelete) {
			const offending = result.perSubject.filter(
				(entry) =>
					entry.subject.kind === "path" &&
					entry.subject.origin === "job-delete" &&
					!ruleAllowsDelete(policy, entry.ruleId),
			);
			if (offending.length > 0) {
				const askable = offending.every((entry) =>
					ruleAskApprove(policy, entry.ruleId),
				);
				violations.push({
					decision: "deny",
					ruleId: "background-delete-needs-delete-level",
					reason:
						"delete_background_command 的 deleteLogs=true 会删除 job 目录，需要「可删」档位（delete）",
					...(askable ? { askApprove: true } : {}),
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
