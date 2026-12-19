/**
 * Makefile 的静态解析（只做判定用，不执行 make）。
 *
 * `make clean` 的载荷在 Makefile 的 recipe 里（`rm -rf …`）。不解析它等于留一个
 * "写个 Makefile 再 make" 的绕过口子；但整份 Makefile 一律扫又会误伤——
 * `make build` 只跑 build 的 recipe，别的 target（clean）里的 `rm -rf` 不该算账。
 *
 * 这里只解析到「target → recipe 行号 + prerequisites」这一层；
 * 解析不到目标时调用方回退到整份文件（fail-closed）。
 */

export interface MakeSelection {
	/** 显式请求的 target（`make clean test`）。 */
	targets?: readonly string[];
	/** 没给 target：跑 `.DEFAULT_GOAL` / 第一个 target。 */
	includeDefault?: boolean;
}

export interface MakeRule {
	targets: string[];
	prereqs: string[];
	/** 1-based 物理行号（含续行）。 */
	recipeLines: number[];
}

export interface ParsedMakefile {
	rules: MakeRule[];
	defaultGoal?: string;
}

const MAKE_ASSIGN = /^([A-Za-z_][\w.!-]*)\s*(?::=|\+=|\?=|!=|=)/;
const MAKE_SPECIAL =
	/^(?:\.\S*|include|s?include|vpath|define|endef|if(?:eq|neq|def|ndef)?|else|endif|export|unexport|override|undefine|private|debug)\b/;

function isSpecialTarget(name: string): boolean {
	return name.startsWith(".") || name.includes("%") || name.includes("$");
}

/** 解析 target / prerequisites / recipe 行号。 */
export function parseMakefile(text: string): ParsedMakefile {
	const lines = text.split("\n");
	const rules: MakeRule[] = [];
	let current: MakeRule | undefined;
	let defaultGoal: string | undefined;
	let i = 0;
	while (i < lines.length) {
		const raw = lines[i] ?? "";
		if (raw.startsWith("\t")) {
			if (current) {
				current.recipeLines.push(i + 1);
				while (/\\\s*$/.test(lines[i] ?? "") && i + 1 < lines.length) {
					i += 1;
					current.recipeLines.push(i + 1);
				}
			}
			i += 1;
			continue;
		}
		const trimmed = raw.trim();
		if (trimmed === "" || trimmed.startsWith("#")) {
			i += 1;
			continue;
		}
		// 续行：把头行拼成一条逻辑行（行号仍按起始物理行算）。
		let logical = raw;
		while (/\\\s*$/.test(logical) && i + 1 < lines.length) {
			i += 1;
			logical = `${logical.replace(/\\\s*$/, " ")}${lines[i] ?? ""}`;
		}
		const line = logical.trim();
		i += 1;
		if (MAKE_SPECIAL.test(line)) {
			const goal = /^(?:\.DEFAULT_GOAL|DEFAULT_GOAL)\s*(?::=|=|\?=)\s*(\S+)/.exec(line);
			if (/^\.DEFAULT_GOAL\s*(?::=|=)/.test(line) && goal?.[1]) {
				defaultGoal = goal[1];
			}
			current = undefined;
			continue;
		}
		const assign = MAKE_ASSIGN.exec(line);
		if (assign && !line.includes(":")) {
			current = undefined;
			continue;
		}
		const colon = line.indexOf(":");
		if (colon <= 0 || line[colon + 1] === "=") {
			current = undefined;
			continue;
		}
		const left = line.slice(0, colon).trim();
		if (!left || left.includes("=")) {
			current = undefined;
			continue;
		}
		const targets = left.split(/\s+/).filter(Boolean);
		if (targets.length === 0) {
			current = undefined;
			continue;
		}
		let right = line.slice(colon + 1).trim();
		// 去掉前置 `:`（双冒号规则）。
		if (right.startsWith(":")) {
			right = right.slice(1).trim();
		}
		let inlineRecipe = "";
		const semicolon = right.indexOf(";");
		if (semicolon >= 0) {
			inlineRecipe = right.slice(semicolon + 1).trim();
			right = right.slice(0, semicolon).trim();
		}
		const prereqs = right
			.split(/\s+/)
			.map((token) => token.replace(/^\|+/, ""))
			.filter((token) => token.length > 0);
		const rule: MakeRule = {
			targets,
			prereqs,
			recipeLines: inlineRecipe.length > 0 ? [i] : [],
		};
		rules.push(rule);
		current = rule;
		if (!defaultGoal) {
			const first = targets.find((target) => !isSpecialTarget(target));
			if (first) {
				defaultGoal = first;
			}
		}
	}
	return { rules, defaultGoal };
}

/** 把 Makefile 的 `$(VAR)` 变量引用替换成占位符，保留 `$(shell …)` / `$(eval …)`（真执行）。 */
export function scrubMakeVars(line: string): string {
	let out = "";
	let i = 0;
	while (i < line.length) {
		const ch = line[i];
		if (ch === "$" && line[i + 1] === "$") {
			out += "$$";
			i += 2;
			continue;
		}
		if (ch === "$" && (line[i + 1] === "(" || line[i + 1] === "{")) {
			const open = line[i + 1] as string;
			const close = open === "(" ? ")" : "}";
			let depth = 1;
			let j = i + 2;
			while (j < line.length && depth > 0) {
				if (line[j] === open) depth += 1;
				else if (line[j] === close) depth -= 1;
				if (depth > 0) j += 1;
			}
			if (depth !== 0) {
				out += ch;
				i += 1;
				continue;
			}
			const inner = line.slice(i + 2, j);
			const name = inner.trim().split(/[\s,]/)[0] ?? "";
			if (/^(?:shell|eval)$/i.test(name)) {
				out += line.slice(i, j + 1);
			} else {
				out += "__MAKEVAR__";
			}
			i = j + 1;
			continue;
		}
		out += ch;
		i += 1;
	}
	return out;
}

function patternMatches(pattern: string, target: string): boolean {
	if (!pattern.includes("%")) {
		return pattern === target;
	}
	const [head = "", tail = ""] = pattern.split("%");
	return (
		target.length >= head.length + tail.length &&
		target.startsWith(head) &&
		target.endsWith(tail)
	);
}

/**
 * 只保留被请求 target（含其 prerequisites 递归）的 recipe 行，其余行清空（保留换行，行号不变）。
 * 返回 undefined = 解析不到请求的 target → 调用方按整份文件扫（fail-closed）。
 */
export function maskMakefile(
	text: string,
	selection: MakeSelection | undefined,
): string {
	const whole = (): string =>
		text
			.split("\n")
			.map((line) => scrubMakeVars(line))
			.join("\n");
	if (
		!selection ||
		(!(selection.targets && selection.targets.length > 0) &&
			selection.includeDefault !== true)
	) {
		// 不知道 make 跑了什么 target（脚本里提到 Makefile 等）→ 整份都扫。
		return whole();
	}
	const parsed = parseMakefile(text);
	if (parsed.rules.length === 0) {
		return whole();
	}
	const roots = [...(selection.targets ?? [])];
	if (selection.includeDefault) {
		if (parsed.defaultGoal) {
			roots.push(parsed.defaultGoal);
		} else {
			return whole();
		}
	}
	if (roots.length === 0) {
		return whole();
	}
	const hasTarget = (name: string): boolean =>
		parsed.rules.some(
			(rule) => rule.targets.includes(name) || rule.targets.some((target) => patternMatches(target, name)),
		);
	// 请求的 target 解析不到（可能在 include 里定义）→ 不敢裁剪，整份扫。
	if (roots.some((name) => !hasTarget(name))) {
		return whole();
	}
	const keep = new Set<number>();
	const queue = [...roots];
	const visited = new Set<string>();
	while (queue.length > 0) {
		const name = queue.shift() ?? "";
		if (!name || visited.has(name)) {
			continue;
		}
		visited.add(name);
		for (const rule of parsed.rules) {
			const matched = rule.targets.some((target) => patternMatches(target, name));
			if (!matched) {
				continue;
			}
			for (const line of rule.recipeLines) {
				keep.add(line);
			}
			for (const prereq of rule.prereqs) {
				if (!prereq.includes("$") && !visited.has(prereq)) {
					queue.push(prereq);
				}
			}
		}
	}
	const lines = text.split("\n");
	const out = lines.map((line, index) => {
		if (!keep.has(index + 1)) {
			return "";
		}
		return scrubMakeVars(line);
	});
	return out.join("\n");
}

/** make 命令行里声明的 target（`-C dir -f mkfile` 等选项值不算 target）。 */
export function makeTargetsFromArgv(argv: readonly string[]): MakeSelection {
	const targets: string[] = [];
	const withValue = new Set([
		"-C",
		"--directory",
		"-f",
		"--file",
		"--makefile",
		"-I",
		"--include-dir",
		"-o",
		"--old-file",
		"--assume-old",
		"-W",
		"--what-if",
		"--new-file",
		"--assume-new",
		"-E",
		"--eval",
	]);
	for (let index = 0; index < argv.length; index += 1) {
		const token = argv[index] ?? "";
		if (token.length === 0) {
			continue;
		}
		if (token === "--") {
			targets.push(...argv.slice(index + 1).filter((entry) => entry.length > 0));
			break;
		}
		if (/^[A-Za-z_][\w.-]*[+?:!]?=/.test(token)) {
			continue; // VAR=value
		}
		if (token.startsWith("-")) {
			if (withValue.has(token)) {
				index += 1;
				continue;
			}
			if ((token === "-j" || token === "--jobs") && /^\d+$/.test(argv[index + 1] ?? "")) {
				index += 1;
			}
			continue;
		}
		targets.push(token);
	}
	if (targets.length === 0) {
		return { includeDefault: true };
	}
	return { targets };
}
