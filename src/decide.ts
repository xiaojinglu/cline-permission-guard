import { basename } from "node:path";
import { matchGlob } from "./glob";
import type {
	Decision,
	DecisionResult,
	Identity,
	Policy,
	Rule,
	Subject,
	SubjectDecision,
} from "./types";
import { DECISION_RANK, stricter } from "./types";

export interface DecideOptions {
	toolName: string;
	subjects: Subject[];
	identity: Identity;
	opaque?: string[];
	policy: Policy;
	/** Findings from content-level checks (script scan, uninspectable execution). */
	violations?: Violation[];
}

export interface Violation {
	decision: Decision;
	reason: string;
	ruleId?: string;
	/** 来自开了 `ask_approve: true` 的 path 组：deny 时降级为 ask。 */
	askApprove?: boolean;
}

/**
 * Literal fragments that identify protected things, used to scan the content of
 * scripts the agent wants to run. Derived from every `deny`/`ask` path rule:
 *   `/Users/x/.ssh/test_rsa` -> ["/Users/x/.ssh/test_rsa", ".ssh/test_rsa"]      (exact rule)
 *   `**\/*.pem`              -> [".pem"]                                          (glob rule)
 *
 * Bare file names are only emitted for *glob* rules: an exact path is already
 * matched precisely by `evaluateContentPaths`, and a bare name like
 * `permission-policy.json` would also match unrelated source code that merely
 * mentions the file.
 */
export function deriveNeedles(policy: Policy): string[] {
	const needles = new Set<string>();
	for (const rule of policy.rules) {
		if (rule.decision === "allow") {
			continue;
		}
		for (const pattern of rule.path ?? []) {
			const hasGlob = /[*?[]/.test(pattern);
			const withoutLeadingGlob = pattern.replace(/^(\*\*\/)+/, "");
			const literal = (withoutLeadingGlob.split(/[*?[]/)[0] ?? "").replace(
				/\/+$/,
				"",
			);
			if (literal.length >= 4 && (literal.includes("/") || literal.startsWith("."))) {
				needles.add(literal);
			}
			const segments = literal.split("/").filter(Boolean);
			const lastTwo = segments.slice(-2).join("/");
			if (segments.length >= 2 && lastTwo.length >= 4) {
				needles.add(lastTwo);
			}
			const base = segments.at(-1);
			// 精确路径规则的裸文件名：`test_rsa` / `id_rsa` / `prod.key` 这种名字
			// 出现在脚本里往往就是"要用它"。为避免 `README.md` 之类泛名误伤，
			// 要求"够长 + 带下划线/数字/敏感词"。
			if (
				!hasGlob &&
				base &&
				base.length >= 6 &&
				(base.includes("_") ||
					/\d/.test(base) ||
					/(?:secret|token|credential|passwd|password|id_rsa|id_ed25519|keystore|\.pem$|\.key$|\.p12$)/i.test(
						base,
					))
			) {
				needles.add(base);
			}
			if (hasGlob && base && base.length >= 4 && base.startsWith(".")) {
				// 只保留 `.env` / `.ssh` 这类点开头的前缀；`Desktop` / `prod` 这种
				// 目录名太泛（代码里随便一句注释就会命中），精确匹配交给
				// `evaluateContentPaths` 做。
				needles.add(base);
			}
			if (hasGlob) {
				const lastSegment = (pattern.split("/").filter(Boolean).at(-1) ?? "")
					.replace(/[*?[\]]/g, "")
					.replace(/^\.+$/, "");
				if (lastSegment.length >= 4 && lastSegment.startsWith(".")) {
					needles.add(lastSegment);
				}
			}
		}
	}
	return [...needles];
}


export function isCaseInsensitive(policy: Policy): boolean {
	const value = policy.defaults.caseInsensitive;
	if (typeof value === "boolean") {
		return value;
	}
	return process.platform === "darwin" || process.platform === "win32";
}

export function identityValues(identity: Identity): string[] {
	return [
		identity.email,
		identity.userId,
		identity.organizationId,
		identity.osUser,
	].filter((value): value is string => typeof value === "string" && value.length > 0);
}

function matchesUser(rule: Rule, identity: Identity, ci: boolean): boolean {
	if (!rule.user || rule.user.length === 0) {
		return true;
	}
	if (rule.user.includes("*")) {
		return true;
	}
	const values = identityValues(identity);
	return rule.user.some((pattern) =>
		values.some((value) => matchGlob(pattern, value, { caseInsensitive: ci })),
	);
}

function matchesTool(rule: Rule, toolName: string, ci: boolean): boolean {
	if (!rule.tools || rule.tools.length === 0) {
		return true;
	}
	return rule.tools.some((pattern) =>
		matchGlob(pattern, toolName, { caseInsensitive: ci }),
	);
}

/** 常见长选项 → 短选项（只用于"选项顺序无关"的宽松匹配）。 */
const FLAG_ALIASES: Record<string, string> = {
	"--recursive": "-r",
	"--force": "-f",
	"--interactive": "-i",
	"--verbose": "-v",
	"--all": "-a",
	"--quiet": "-q",
	"--dir": "-d",
};

/** `-fr` → `-f`,`-r`；`--force` → `-f`；其它原样。 */
function expandFlagToken(token: string): string[] {
	if (token.startsWith("--")) {
		const name = token.split("=")[0] ?? token;
		return [FLAG_ALIASES[name] ?? name];
	}
	if (/^-[A-Za-z]{2,}$/.test(token)) {
		return token
			.slice(1)
			.split("")
			.sort()
			.map((ch) => `-${ch}`);
	}
	return [token];
}

/**
 * Drop `git` global options that sit before the subcommand:
 * `git -C <dir> push` / `git -c k=v push` / `git --no-pager push`.
 */
function stripGitGlobalOptions(tail: string[]): string[] {
	if (basename(tail[0] ?? "") !== "git") {
		return tail;
	}
	const withValue = new Set([
		"-C",
		"-c",
		"--git-dir",
		"--work-tree",
		"--namespace",
		"--exec-path",
	]);
	let index = 1;
	while (index < tail.length) {
		const token = tail[index] ?? "";
		if (withValue.has(token)) {
			index += 2;
			continue;
		}
		if (
			/^(?:--git-dir=|--work-tree=|--namespace=|--exec-path=|-C.+)/.test(token) ||
			token === "--no-pager" ||
			token === "--paginate" ||
			token === "-P"
		) {
			index += 1;
			continue;
		}
		break;
	}
	return [tail[0] ?? "git", ...tail.slice(index)];
}

export function matchesCommand(
	pattern: string,
	subject: Extract<Subject, { kind: "command" }>,
	ci: boolean,
): boolean {
	// `/regex/flags`
	if (pattern.startsWith("/") && pattern.lastIndexOf("/") > 0) {
		const lastSlash = pattern.lastIndexOf("/");
		const body = pattern.slice(1, lastSlash);
		const flags = pattern.slice(lastSlash + 1);
		try {
			const regex = new RegExp(
				body,
				flags.replace(/[gy]/g, "") || (ci ? "i" : ""),
			);
			return regex.test(subject.raw) || regex.test(subject.argv.join(" "));
		} catch {
			return false;
		}
	}

	const parts = pattern.trim().split(/\s+/).filter(Boolean);
	const programIndex = subject.argv.findIndex(
		(entry) => basename(entry) === subject.program,
	);
	const rawTail =
		programIndex >= 0 ? subject.argv.slice(programIndex) : subject.argv;
	// `git -C <dir> push` / `git -c k=v push` / `git --no-pager push`: the global
	// options sit between the program and the subcommand, so a rule written as
	// "git push" would never match the real command.
	const tail = stripGitGlobalOptions(rawTail);

	if (parts.length === 1) {
		const single = parts[0] ?? "";
		if (matchGlob(single, subject.program, { caseInsensitive: ci })) {
			return true;
		}
		// `sudo`/`env`/`nohup` wrappers get unwrapped into `program`, so compare
		// against the literal first word as well.
		const firstWord = subject.argv[0] ?? "";
		if (
			matchGlob(single, firstWord, { caseInsensitive: ci }) ||
			matchGlob(single, basename(firstWord), { caseInsensitive: ci })
		) {
			return true;
		}
		const head = tail[0] ?? "";
		return (
			matchGlob(single, head, { caseInsensitive: ci }) ||
			matchGlob(single, basename(head), { caseInsensitive: ci })
		);
	}

	if (parts.length <= tail.length) {
		let matched = true;
		for (let index = 0; index < parts.length; index += 1) {
			if (
				!matchGlob(parts[index] ?? "", tail[index] ?? "", {
					caseInsensitive: ci,
				})
			) {
				matched = false;
				break;
			}
		}
		if (matched) {
			return true;
		}
	}

	// Option order / spelling: `rm -fr` vs `rm -rf`, `rm --recursive --force` vs
	// `rm -rf`, `chmod -R 777` vs `chmod 777`. Only *option-like* tokens (and
	// numeric modes) are compared order-insensitively, so subcommand patterns
	// like "git push" keep their exact-prefix semantics.
	if (
		parts.length > 1 &&
		parts.slice(1).every((part) => part.startsWith("-") || /^\d+$/.test(part))
	) {
		const available = new Set(tail.slice(1).flatMap(expandFlagToken));
		const hit = parts
			.slice(1)
			.every((part) => expandFlagToken(part).every((flag) => available.has(flag)));
		if (hit) {
			return true;
		}
	}

	return subject.raw.includes(pattern);
}

export function ruleMatches(
	rule: Rule,
	subject: Subject,
	toolName: string,
	identity: Identity,
	ci: boolean,
): boolean {
	if (!matchesUser(rule, identity, ci)) {
		return false;
	}
	if (!matchesTool(rule, toolName, ci)) {
		return false;
	}

	const pathPatterns = rule.path;
	const commandPatterns = rule.command;
	const hasPath = Array.isArray(pathPatterns) && pathPatterns.length > 0;
	const hasCommand =
		Array.isArray(commandPatterns) && commandPatterns.length > 0;

	// `shell_commands` / `cline_tools` 生成的规则只在各自维度生效：
	// 否则 `match: "*"` 归一化成"无约束"后会连另一维度也吃掉。
	if (rule.subjectKind && rule.subjectKind !== subject.kind) {
		return false;
	}

	if (subject.kind === "path") {
		if (hasCommand) {
			return false;
		}
		if (!hasPath) {
			return true;
		}
		return pathPatterns.some((pattern) =>
			matchGlob(pattern, subject.path, { caseInsensitive: ci }),
		);
	}

	if (subject.kind === "command") {
		if (hasCommand) {
			const hit = commandPatterns.some((pattern) =>
				matchesCommand(pattern, subject, ci),
			);
			if (!hit) {
				return false;
			}
		}
		if (hasPath) {
			if (subject.paths.length === 0) {
				return false;
			}
			const hit = subject.paths.some((entry) =>
				pathPatterns.some((pattern) =>
					matchGlob(pattern, entry.path, { caseInsensitive: ci }),
				),
			);
			if (!hit) {
				return false;
			}
		}
		return true;
	}

	// Tool subject: only tool-level rules apply.
	return !hasPath && !hasCommand;
}

/**
 * Evaluate every subject independently (first matching rule wins per subject),
 * then combine with "most restrictive wins".
 *
 * Per-subject evaluation is what makes `read_files` with two paths safe:
 * one allowed file cannot whitelist a second, denied one.
 */
export function decide(options: DecideOptions): DecisionResult {
	const { policy, toolName, identity } = options;
	const ci = isCaseInsensitive(policy);
	const hasContent = options.subjects.length > 0;
	// 一条命令带多个路径时，按「path - 档位 - command」配对拆成每个路径一份再判
	// （跨份取最严）。否则 `ruleMatches` 的 `paths.some(...)` 会让规则只要命中
	// **任一**路径就套用整组档位 —— `rm ro/x dl/y` 会被 delete 组放行。
	// 没命中任何规则的路径按「中性」处理（保持旧行为）：不会因为命令里顺带提到
	// 一个策略没覆盖的路径，就把本来命中的命令拖到 defaults。
	const units: Array<{ copies: Subject[]; split: boolean }> = [];
	for (const subject of options.subjects) {
		if (subject.kind === "command" && subject.paths.length > 1) {
			units.push({
				copies: subject.paths.map((path) => ({ ...subject, paths: [path] })),
				split: true,
			});
		} else {
			units.push({ copies: [subject], split: false });
		}
	}
	units.push({ copies: [{ kind: "tool", name: toolName }], split: false });
	const perSubject: SubjectDecision[] = [];
	/** 本次调用命中的规则是否来自某档位（v4：档位内 unanalyzable 强制 deny）。 */
	let matchedLevel: string | undefined;
	/** 命中的档位规则是否来自 `ask_approve: true` 的组（deny 降级为 ask 的口子）。 */
	let matchedAskApprove = false;
	/** 最终这个 ask 是否由 `ask_approve` 降级而来（供 plugin/hook 弹原生确认框）。 */
	let askApproveConverted = false;

	for (const unit of units) {
		const hits: Array<Rule | undefined> = [];
		for (const subject of unit.copies) {
			let hit: Rule | undefined;
			for (const rule of policy.rules) {
				if (ruleMatches(rule, subject, toolName, identity, ci)) {
					hit = rule;
					break;
				}
			}
			hits.push(hit);
		}
		const anyHit = hits.some((hit) => hit !== undefined);
		unit.copies.forEach((subject, index) => {
			const hit = hits[index];
			if (hit?.level) {
				matchedLevel ??= hit.level;
				if (hit.askApprove === true) {
					matchedAskApprove = true;
				}
			}
			// ask_approve：该组的 deny 降级为 ask（默认没有这个标记 → 保持 deny）。
			const convertedAsk = hit?.decision === "deny" && hit.askApprove === true;
			const hitDecision: Decision | undefined = hit
				? convertedAsk
					? "ask"
					: hit.decision
				: undefined;
			if (convertedAsk) {
				askApproveConverted = true;
			}
			// The implicit tool subject is neutral when we already evaluated the
			// concrete paths/commands, otherwise it carries the default decision.
			const fallback: Decision =
				subject.kind === "tool" && hasContent
					? "allow"
					: unit.split && anyHit
						? "allow"
						: policy.defaults.decision;
			perSubject.push({
				subject,
				decision: hitDecision ?? fallback,
				ruleId: hit?.id,
				reason: hit?.reason,
			});
		});
	}

	let decision: Decision = "allow";
	for (const entry of perSubject) {
		decision = stricter(decision, entry.decision);
	}

	const opaque = options.opaque ?? [];
	// I3：档位内不允许用 ask 穿透 —— 看不透的输入在档位里一律 deny；
	// 唯一例外：该组显式开了 `ask_approve: true`（用户自己选的升级口子）。
	const unanalyzableDecision: Decision = matchedLevel
		? matchedAskApprove
			? "ask"
			: "deny"
		: policy.defaults.unanalyzable;
	if (opaque.length > 0) {
		decision = stricter(decision, unanalyzableDecision);
	}

	// Content-level findings (script scan / uninspectable execution) are hard
	// constraints: they can only make the decision stricter, never looser.
	// `askApprove` 的违规（来自 ask_approve 组）把 deny 降级为 ask 后再排序。
	const violations = [...(options.violations ?? [])]
		.map((entry): Violation => {
			if (entry.decision === "deny" && entry.askApprove === true) {
				askApproveConverted = true;
				return { ...entry, decision: "ask" };
			}
			return entry;
		})
		.sort((a, b) => DECISION_RANK[b.decision] - DECISION_RANK[a.decision]);
	const forced = violations[0];
	if (forced) {
		decision = stricter(decision, forced.decision);
	}
	const effectiveForced = forced?.decision === decision ? forced : undefined;

	const decisive = perSubject.find(
		(entry) => entry.decision === decision && (entry.reason || entry.ruleId),
	);
	const reasons: string[] = [];
	if (effectiveForced) {
		reasons.push(effectiveForced.reason);
	}
	if (decisive?.reason) {
		reasons.push(decisive.reason);
	}
	if (opaque.length > 0 && unanalyzableDecision === decision) {
		reasons.push(
			`unanalyzable input (${opaque.join("; ")})${matchedLevel ? (unanalyzableDecision === "ask" ? ` — 档位 ${matchedLevel} 内按 ask_approve 降级为 ask` : ` — 档位 ${matchedLevel} 内强制 deny`) : ""}`,
		);
	}

	// ask 是否来自 ask_approve 的降级（而不是 defaults/custom 的普通 ask）。
	const askApprove =
		decision === "ask" &&
		(askApproveConverted ||
			(opaque.length > 0 && matchedAskApprove && unanalyzableDecision === "ask"));

	return {
		decision,
		ruleId: effectiveForced?.ruleId ?? decisive?.ruleId,
		reason: reasons.length > 0 ? reasons.join(" | ") : undefined,
		...(askApprove ? { askApprove: true } : {}),
		perSubject,
		unanalyzable: opaque,
	};
}

/**
 * Evaluate path literals found inside a script/build file with the *real* rules.
 * Unmatched paths produce no opinion (they fall back to nothing), so merely
 * mentioning an unrelated path never turns into a deny.
 */
export function evaluateContentPaths(
	paths: readonly string[],
	options: { policy: Policy; identity: Identity; toolName: string },
): Violation[] {
	const caseInsensitive = isCaseInsensitive(options.policy);
	const violations: Violation[] = [];
	for (const path of paths) {
		if (!path) {
			continue;
		}
		const subject: Subject = {
			kind: "path",
			path,
			realPath: path,
			origin: "content",
		};
		let hit: Rule | undefined;
		for (const rule of options.policy.rules) {
			if (
				ruleMatches(rule, subject, options.toolName, options.identity, caseInsensitive)
			) {
				hit = rule;
				break;
			}
		}
		if (!hit || hit.decision === "allow") {
			continue;
		}
		violations.push({
			decision: hit.decision,
			ruleId: hit.id,
			reason: `脚本内容里出现了受策略限制的路径: ${path}${hit.reason ? `（${hit.reason}）` : ""}`,
		});
	}
	return violations;
}

/** One-line explanation used by the audit log and `hook.ts --explain`. */
export function explain(subject: Subject): string {
	if (subject.kind === "tool") {
		return `tool:${subject.name}`;
	}
	if (subject.kind === "path") {
		return `path:${subject.path}`;
	}
	return `cmd:${subject.raw}${subject.paths.length > 0 ? ` -> ${subject.paths.map((entry) => entry.path).join(",")}` : ""}`;
}

