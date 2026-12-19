/**
 * Content-level scan for scripts that the agent is about to execute.
 *
 * `python evil.py` has no protected path in its argv: the path lives inside the
 * file. Once we know *which files* a command will execute, we can read them and
 * look for (a) protected path literals and (b) destructive APIs.
 *
 * This is still static analysis, so the rule is fail-closed:
 *   - protected path + destructive/write API  -> deny
 *   - protected path + dynamic path building  -> deny
 *   - script unreadable / too large           -> policy.onUnreadableScript
 *   - nothing found                           -> no opinion (other rules decide)
 */
import {
	closeSync,
	openSync,
	readFileSync,
	readSync,
	statSync,
} from "node:fs";
import { basename, dirname, extname, resolve } from "node:path";
import { API_RULES, type ApiKind, type ApiRule } from "./levels";
import { maskMakefile, type MakeSelection } from "./makefile";
import { canonicalize } from "./paths";

const MAX_BYTES = 256 * 1024;
const MAX_FILES = 16;
const MAX_DEPTH = 4;

/** APIs that can delete / modify a file. */
const DESTRUCTIVE = [
	/\bos\.remove\s*\(/,
	/\bos\.unlink\s*\(/,
	/\bos\.rmdir\s*\(/,
	/\bshutil\.rmtree\s*\(/,
	/\.unlink\s*\(/,
	/\.rmdir\s*\(/,
	/\bfs\.(?:unlink|rm|rmdir|truncate|writeFile|appendFile|rename|chmod|chown)\w*\s*\(/,
	/\bDeno\.(?:remove|rename|writeTextFile)\w*\s*\(/,
	/\bopen\s*\([^)]*["'][wax]\+?["']/,
	/\bPath\s*\([^)]*\)\s*\.\s*(?:write_text|write_bytes|unlink|rename|replace)\s*\(/,
	/\b(?:rm|unlink|rmdir|shred|truncate|chmod|chown|mv|dd|tee)\s+-?[a-zA-Z]*\s/,
	// Other languages / process spawning.
	/\.delete\s*\(\s*\)/,
	/\bFiles\.delete(?:IfExists)?\s*\(/,
	/\bos\.Remove(?:All)?\s*\(/,
	/\bshutil\.move\s*\(/,
	/\bProcessBuilder\b/,
	/\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\b/,
	/\bchild_process\b/,
	/\bexecSync\s*\(/,
	/\bspawnSync\s*\(/,
	// Java / build tooling
	/\bnew\s+FileOutputStream\b/,
	/\bnew\s+FileWriter\b/,
	/\bFiles\.(?:write|copy|move|newOutputStream)\b/,
	/\bFileChannel\.open\b[^;]*StandardOpenOption\.(?:WRITE|APPEND)/,
	/\bexec-maven-plugin\b/,
	/<\s*artifactId\s*>\s*exec-maven-plugin\s*</,
	/\b(?:doLast|doFirst)\s*\{/,
	/\bproject\.delete\s*\(/,
	/\bshell\s*\(/,
	// git aliases are shell commands when they start with `!`
	/=\s*!\s*\w/,
	// ── 攻防演练后补齐：改内容 / 改权限 / 改位置 ──────────────────────────
	/\bos\.(?:truncate|rename|replace|link|symlink|chmod|lchmod|chown|lchown|sendfile|utime|mknod|removexattr|setxattr)\s*\(/,
	/\bos\.open\s*\([^)]*O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)/,
	/\.(?:unlink|rmdir|rename|chmod|truncate|write_text|write_bytes|symlink_to|hardlink_to|touch)\s*\(/,
	/\bshutil\.(?:copy\w*|move|make_archive)\s*\(/,
	/\b(?:tarfile|zipfile|pyzipper)\b/,
	// node 的 *Sync 改名后不再命中 `fs.unlink(` 这类字面量
	/\b(?:unlink|rm|rmdir|writeFile|appendFile|rename|copyFile|truncate|chmod|chown|mkdtemp|cp)Sync\s*\(/,
	/\bcreateWriteStream\s*\(/,
	/\bfs\.promises\b/,
	// 代码执行等价于写删：载荷是字符串，静态看不见
	/(?<![\w.])exec\s*\(/,
	/(?<![\w.])eval\s*\(/,
	/\bnew\s+Function\s*\(/,
	/\bos\.(?:system|popen)\s*\(/,
	// find 的删除 / 执行形态
	/-delete\b/,
	/-exec\s+[^;\s]*(?:rm|shred|unlink|truncate)\b/,
];

/** Constructs that can synthesise a path at runtime. */
const DYNAMIC = [
	/\bos\.environ\b/,
	/\bos\.getenv\b/,
	/\bsys\.argv\b/,
	/\bprocess\.env\b/,
	/\bchr\s*\(/,
	/\bbase64\b/,
	/\bb64decode\b/,
	/\bcodecs\.decode\b/,
	/\bbytes\s*\(/,
	/["']\s*\.\s*join\s*\(/,
	/(?<![\w.])eval\s*\(/,
	// `re.exec(...)` is a regex call, not code execution — require no leading dot.
	/(?<![\w.])exec\s*\(/,
	/\b__import__\b/,
	/\bsubprocess\b/,
	/\bos\.system\b/,
	/\bos\.popen\b/,
	/\bgetattr\s*\(/,
	/\bglobals\s*\(\s*\)/,
	/\bString\.fromCharCode\b/,
	/\bBuffer\.from\b/,
	// Path coming from data rather than code: a file, stdin, a network read.
	/\.read_text\s*\(/,
	/\.read_bytes\s*\(/,
	/\.readlines\s*\(/,
	/\.read\s*\(\s*\)/,
	/\bsys\.stdin\b/,
	/\binput\s*\(\s*\)/,
	/\brequests\.(?:get|post)\b/,
	// Obfuscation: splitting a literal, joining segments, decoding a blob.
	/["']\s*\+\s*["']/,
	/\bos\.path\.join\s*\(/,
	/\bpath\.join\s*\(/,
	/\bos\.sep\b/,
	/\bpath\.sep\b/,
	/\b(?:binascii|zlib\.decompress|marshal\.loads|pickle\.loads|ctypes)\b/,
	/\bdecode\s*\(\s*["']/,
	// ── 攻防演练后补齐：更多「路径来自数据 / 解码 / 遍历」的信号 ────────────
	/\[::-1\]/,
	/\.fromhex\s*\(/,
	/\bunhexlify\b/,
	/\bint\s*\([^)]*,\s*16\s*\)/,
	/\bexpanduser\b/,
	/\bos\.(?:listdir|walk|scandir)\b/,
	/\bglob\b/,
	/\.glob\s*\(/,
	/\b(?:socket|urlopen|http\.client|requests)\b/,
	/\.encode\s*\(/,
	/\.decode\s*\(/,
	/\bos\.path\.expandvars\b/,
];

/** Local module references, used to follow imports one or two levels deep. */
const LOCAL_IMPORTS = [
	/^\s*from\s+(["']?)([.\w/]+)\1\s+import\b/m,
	/\brequire\s*\(\s*["'](\.{1,2}\/[^"']+)["']\s*\)/,
	/\bfrom\s+["'](\.{1,2}\/[^"']+)["']/,
	/^\s*import\s+(?:[\w*{},\s]+\s+from\s+)?["'](\.{1,2}\/[^"']+)["']/m,
];

/** Python 裸模块导入（`import a_helper` / `from a_helper import x`）。 */
const BARE_IMPORTS = [
	/^\s*from\s+([A-Za-z_][\w.]*)\s+import\b/m,
	/^\s*import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)/m,
];

/** `a.b` -> [a/b.py, a/b/__init__.py, a/b.js, a/b/index.js]（相对脚本目录）。 */
export function moduleCandidates(spec: string, fromDir: string): string[] {
	const dotted = spec.replaceAll(".", "/");
	return [
		resolve(fromDir, `${dotted}.py`),
		resolve(fromDir, dotted, "__init__.py"),
		resolve(fromDir, `${dotted}.js`),
		resolve(fromDir, `${dotted}.ts`),
		resolve(fromDir, dotted, "index.js"),
	];
}

export interface ScanFinding {
	file: string;
	line: number;
	needle: string;
	kind: "destructive" | "dynamic";
}

export interface ScanResult {
	scanned: string[];
	unreadable: string[];
	findings: ScanFinding[];
	/** Destructive API + dynamic path building, but no protected literal. */
	risky: Array<{ file: string; line: number }>;
	/** Path literals found in the scanned content, already canonicalised. */
	contentPaths: string[];
}

export interface ScanOptions {
	/** Literal substrings that identify protected things (paths, basenames). */
	needles: string[];
	maxFiles?: number;
	/** Base directory used to resolve path literals found in the content. */
	cwd: string;
	env: Record<string, string | undefined>;
	/** Files that must not be scanned (trusted source, policy, test fixtures). */
	shouldSkip?: (file: string) => boolean;
	/** `make` 请求的 target：Makefile 只扫对应 recipe（缺省 = 整份扫）。 */
	makeSelection?: MakeSelection;
}

/**
 * 逐字符切出字符串字面量。
 *
 * 之前用的是正则 `/(["'`])([^"'`\n]{2,300})/g`：它会把一个字符串的**结尾引号**当成
 * 下一个字符串的**开头**，于是 `f("a", "w").write("<路径>")` 里第三个字符串被整段吞掉，
 * 路径字面量抽取因此失效（攻防演练里 zipfile 打包就是这样漏的）。改成真正的分词。
 */
export function stringLiterals(text: string): string[] {
	const out: string[] = [];
	let i = 0;
	while (i < text.length) {
		const ch = text[i];
		if (ch !== '"' && ch !== "'" && ch !== "`") {
			i += 1;
			continue;
		}
		const quote = ch;
		let j = i + 1;
		let value = "";
		let closed = false;
		while (j < text.length) {
			const current = text[j] as string;
			if (current === "\\") {
				value += text.slice(j, j + 2);
				j += 2;
				continue;
			}
			if (current === quote) {
				closed = true;
				break;
			}
			if (current === "\n" || current === "\r") {
				break;
			}
			value += current;
			j += 1;
		}
		if (closed && value.length >= 2 && value.length <= 300) {
			out.push(value);
		}
		i = j + 1;
	}
	return out;
}

/** Files referenced from a script that we follow one level down. */
const CONFIG_REF = /(?:^|\/)(?:pom\.xml|package\.json|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|\.git\/config|Makefile)$/i;

/**
 * Local files a scanned script refers to (`ProcessBuilder("python3", "x.py")`,
 * `subprocess.run(["sh", "./deploy.sh"])`, `require("./lib")`).
 * Without this, allowing `java Foo.java` would allow whatever Foo spawns.
 */
function followTargets(
	text: string,
	options: ScanOptions,
	fromFile: string,
): string[] {
	const out: string[] = [];
	for (const raw of stringLiterals(text)) {
		if (!raw || /\s/.test(raw)) {
			continue;
		}
		if (!looksLikeScript(raw) && !CONFIG_REF.test(raw)) {
			continue;
		}
		for (const base of [options.cwd, dirname(fromFile)]) {
			const candidate = resolve(base, raw);
			try {
				if (statSync(candidate).isFile()) {
					if (!out.includes(candidate)) {
						out.push(candidate);
					}
					break;
				}
			} catch {
				// keep trying
			}
		}
		if (out.length >= 16) {
			break;
		}
	}
	return out;
}

/**
 * Path literals inside the file content (`"/Users/x/.ssh/x.pem"`, `'~/.aws/x'`).
 * They are canonicalised exactly like tool arguments, so they can be evaluated
 * with the real path rules instead of the approximate needle list.
 */
export function extractPathLiterals(
	text: string,
	options: ScanOptions,
): string[] {
	const out: string[] = [];
	for (const raw of stringLiterals(text)) {
		if (!raw.includes("/") && !raw.startsWith("~")) {
			continue;
		}
		if (/\s/.test(raw)) {
			continue;
		}
		const resolved = canonicalize(raw, { cwd: options.cwd, env: options.env });
		if (!resolved.resolvable) {
			continue;
		}
		const value = resolved.realPath || resolved.absolute;
		if (value && !out.includes(value)) {
			out.push(value);
		}
		if (out.length >= 200) {
			break;
		}
	}
	return out;
}

/** Makefile 文件名（GNUmakefile / makefile / Makefile / *.mk）。 */
export function isMakefile(file: string): boolean {
	const name = basename(file);
	return name === "GNUmakefile" || name === "makefile" || name === "Makefile" || /\.mk$/i.test(name);
}

const BARE_PATH_TOKEN = /(?:^|[\s=])((?:~\/|\/)[^\s"'`;|&<>()]+)/g;

/**
 * Makefile 里**不加引号**的绝对/家目录路径（recipe 里 `rm -rf /abs/x` 很常见）。
 * 普通字符串字面量提取只认引号，对 Makefile 完全失效。
 */
export function barePathTokens(text: string): string[] {
	const out: string[] = [];
	for (const match of text.matchAll(BARE_PATH_TOKEN)) {
		const token = (match[1] ?? "").replace(/[,.;:]+$/, "");
		if (token.length > 1 && !out.includes(token)) {
			out.push(token);
		}
	}
	return out;
}

function lineOf(text: string, index: number): number {
	return text.slice(0, index).split("\n").length;
}

/**
 * Needles must match on a token boundary: `.env` should hit `open(".env")` but
 * not `process.env`, and `test_rsa` should not hit `test_rsa_backup` reads of
 * unrelated code.
 */
function needlePattern(needle: string): RegExp {
	const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
	return new RegExp(`(^|[^A-Za-z0-9_.-])${escaped}(?![A-Za-z0-9_])`, "i");
}

function firstHit(text: string, patterns: RegExp[]): number | undefined {
	let best: number | undefined;
	for (const pattern of patterns) {
		const match = pattern.exec(text);
		if (match && (best === undefined || match.index < best)) {
			best = match.index;
		}
	}
	return best;
}

/**
 * `from pkg import helper` / `from . import helper`：真正被执行的子模块是
 * `pkg/helper.py`，只跟 `pkg/__init__.py` 会漏掉载荷。
 */
const FROM_IMPORT_NAMES =
	/^[ \t]*from[ \t]+([.A-Za-z_][\w.]*)[ \t]+import[ \t]+(.+)$/gm;

function submoduleImportsOf(text: string, fromFile: string): string[] {
	const out: string[] = [];
	const fromDir = dirname(fromFile);
	for (const match of text.matchAll(FROM_IMPORT_NAMES)) {
		const module = match[1] ?? "";
		const names = (match[2] ?? "").replace(/[()]/g, "").split(",");
		for (const rawName of names) {
			const name = rawName.trim().split(/\s+as\s+/)[0]?.trim() ?? "";
			if (!name || name === "*" || !/^[A-Za-z_]\w*$/.test(name)) {
				continue;
			}
			const base =
				module === "."
					? resolve(fromDir, name)
					: module.startsWith(".")
						? resolve(fromDir, module, name)
						: resolve(fromDir, module.replaceAll(".", "/"), name);
			for (const candidate of [base, `${base}.py`, resolve(base, "__init__.py")]) {
				try {
					if (statSync(candidate).isFile()) {
						out.push(candidate);
						break;
					}
				} catch {
					// keep looking
				}
			}
		}
	}
	return out;
}

function localImportsOf(text: string, fromFile: string): string[] {
	const out: string[] = [];
	for (const pattern of LOCAL_IMPORTS) {
		const global = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
		for (const match of text.matchAll(global)) {
			const spec = match[2] ?? match[1];
			if (!spec) continue;
			if (!spec.startsWith(".") && !/^[\w/]+$/.test(spec)) continue;
			const base = spec.startsWith(".") ? resolve(dirname(fromFile), spec) : resolve(dirname(fromFile), spec);
			for (const candidate of [base, `${base}.py`, `${base}.js`, `${base}.mjs`, `${base}.ts`]) {
				try {
					if (statSync(candidate).isFile()) {
						out.push(candidate);
						break;
					}
				} catch {
					// keep looking
				}
			}
		}
	}
	// 裸模块名：只有能解析到真实文件才跟随（`import os` 解析不到文件，天然跳过）。
	for (const pattern of BARE_IMPORTS) {
		const global = new RegExp(pattern.source, "gm");
		for (const match of text.matchAll(global)) {
			for (const name of (match[1] ?? "").split(",")) {
				const spec = name.trim();
				if (!spec) continue;
				for (const candidate of moduleCandidates(spec, dirname(fromFile))) {
					try {
						if (statSync(candidate).isFile()) {
							out.push(candidate);
							break;
						}
					} catch {
						// keep looking
					}
				}
			}
		}
	}
	return out;
}

function scanOne(
	file: string,
	options: ScanOptions,
	depth: number,
	visited: Set<string>,
	result: ScanResult,
): void {
	if (visited.has(file) || result.scanned.length >= (options.maxFiles ?? MAX_FILES)) {
		return;
	}
	if (options.shouldSkip?.(file)) {
		return;
	}
	visited.add(file);

	let text: string;
	try {
		const stat = statSync(file);
		if (!stat.isFile() || stat.size > MAX_BYTES) {
			result.unreadable.push(`${file} (not a file or > ${MAX_BYTES} bytes)`);
			return;
		}
		text = readFileSync(file, "utf8");
	} catch (error) {
		result.unreadable.push(
			`${file} (${error instanceof Error ? error.message : String(error)})`,
		);
		return;
	}
	// `#!/usr/bin/env python3` is an interpreter directive, not a path reference.
	// Blank it out (same length, so line numbers stay correct).
	text = text.replace(/^#![^\n]*/, (line) => " ".repeat(line.length));
	// Makefile：只留被请求 target 的 recipe（`$(VAR)` 抹成占位符，`$(shell …)` 保留）。
	if (isMakefile(file)) {
		text = maskMakefile(text, options.makeSelection);
	}
	result.scanned.push(file);

	for (const literal of extractPathLiterals(text, options)) {
		if (result.contentPaths.length >= 500) {
			break;
		}
		if (!result.contentPaths.includes(literal)) {
			result.contentPaths.push(literal);
		}
	}

	// Makefile 的 recipe 一般不加引号（`rm -rf /abs/x`）：补上绝对/家目录路径。
	if (isMakefile(file)) {
		for (const token of barePathTokens(text)) {
			if (result.contentPaths.length >= 500) {
				break;
			}
			const resolved = canonicalize(token, {
				cwd: options.cwd,
				env: options.env,
			});
			if (!resolved.resolvable) {
				continue;
			}
			const value = resolved.realPath || resolved.absolute;
			if (value && !result.contentPaths.includes(value)) {
				result.contentPaths.push(value);
			}
		}
	}

	let hit = false;
	for (const needle of options.needles) {
		const match = needlePattern(needle).exec(text);
		if (!match) {
			continue;
		}
		hit = true;
		const index = match.index + (match[1]?.length ?? 0);
		const destructive = firstHit(text, DESTRUCTIVE);
		if (destructive !== undefined) {
			result.findings.push({
				file,
				line: lineOf(text, index),
				needle,
				kind: "destructive",
			});
			continue;
		}
		if (firstHit(text, DYNAMIC) !== undefined) {
			result.findings.push({ file, line: lineOf(text, index), needle, kind: "dynamic" });
		}
	}

	if (!hit) {
		const destructive = firstHit(text, DESTRUCTIVE);
		if (destructive !== undefined && firstHit(text, DYNAMIC) !== undefined) {
			result.risky.push({ file, line: lineOf(text, destructive) });
		}
	}

	if (depth < MAX_DEPTH) {
		for (const imported of [
			...localImportsOf(text, file),
			...submoduleImportsOf(text, file),
		]) {
			scanOne(imported, options, depth + 1, visited, result);
		}
		// Only follow process references from actual scripts; a config file like
		// package.json points at library entry points, not at executed commands.
		if (looksLikeScript(file)) {
			for (const target of followTargets(text, options, file)) {
				scanOne(target, options, depth + 1, visited, result);
			}
		}
	}
}

/** 有写删 API 且路径是动态构造 —— 与文件扫描里的 `risky` 同一判据（内联代码也用）。 */
export function isDestructiveAndDynamic(text: string): boolean {
	return (
		firstHit(text, DESTRUCTIVE) !== undefined &&
		firstHit(text, DYNAMIC) !== undefined
	);
}

/** 一条 API 违规（Phase 2：按档位判定脚本内容）。 */
export interface ApiFinding {
	kind: ApiKind | "opaque" | "denied";
	note: string;
	line: number;
}

/**
 * 把「import 的别名」还原成模块名，返回一份**行号不变**的可扫描文本。
 *
 * 覆盖：
 *   Python  `import os as o` / `import os, sys as s` / `import os.path as p`
 *   JS/TS   `import * as fs from "node:fs"` / `const fs = require("fs")` / `let fs = require(...)`
 *
 * 只替换 `别名.` 这种成员访问（`o.remove(...)` → `os.remove(...)`），不会改普通变量。
 * 已知近似：别名后来被重新赋值给别的对象时可能误判（按不可信处理，宁可多判）。
 */
export function canonicalizeImportAliases(text: string): string {
	const aliases = new Map<string, string>();
	for (const match of text.matchAll(/^[ \t]*import[ \t]+([^;\n#]+)/gm)) {
		for (const part of (match[1] ?? "").split(",")) {
			const alias =
				/^[ \t]*([A-Za-z_][\w.]*)[ \t]+as[ \t]+([A-Za-z_]\w*)[ \t]*$/.exec(part);
			if (!alias) {
				continue;
			}
			const mod = (alias[1] ?? "").split(".").pop() ?? "";
			if (mod) {
				aliases.set(alias[2] ?? "", mod);
			}
		}
	}
	for (const match of text.matchAll(
		/import[ \t]+\*[ \t]+as[ \t]+(\w+)[ \t]+from[ \t]+["']([^"']+)["']/g,
	)) {
		aliases.set(match[1] ?? "", (match[2] ?? "").replace(/^node:/, ""));
	}
	for (const match of text.matchAll(
		/(?:const|let|var)[ \t]+(\w+)[ \t]*=[ \t]*require[ \t]*\([ \t]*["']([^"']+)["'][ \t]*\)/g,
	)) {
		aliases.set(match[1] ?? "", (match[2] ?? "").replace(/^node:/, ""));
	}
	let out = text;
	for (const [alias, mod] of aliases) {
		if (!alias || !mod || alias === mod || mod.includes("/")) {
			continue;
		}
		out = out.replace(new RegExp(`\\b${alias}\\.`, "g"), `${mod}.`);
	}
	return out;
}

/** 脚本内容属于哪种语言（按扩展名 / shebang / 解释器）；认不出来就返回全部。 */
export function detectLangs(file: string, text: string): Array<ApiRule["lang"]> {
	const ext = extname(file).toLowerCase();
	const byExt: Record<string, ApiRule["lang"]> = {
		".py": "python",
		".pyw": "python",
		".js": "node",
		".mjs": "node",
		".cjs": "node",
		".ts": "node",
		".mts": "node",
		".cts": "node",
		".jsx": "node",
		".tsx": "node",
		".java": "java",
		".kt": "java",
		".kts": "java",
		".groovy": "java",
		".sh": "shell",
		".bash": "shell",
		".zsh": "shell",
		".fish": "shell",
		".ksh": "shell",
		".dash": "shell",
	};
	const mapped = byExt[ext];
	if (mapped) {
		return [mapped];
	}
	const shebang = /^#![^\n]*?([\w.-]+)\s*$/m.exec(text);
	const interpreter = shebang?.[1] ?? "";
	if (/^python/.test(interpreter)) {
		return ["python"];
	}
	if (/^(?:node|bun|deno)/.test(interpreter)) {
		return ["node"];
	}
	if (/^java/.test(interpreter)) {
		return ["java"];
	}
	if (/^(?:sh|bash|zsh|ksh|dash|fish)/.test(interpreter)) {
		return ["shell"];
	}
	return ["python", "node", "java", "shell"];
}

/**
 * 按档位的 API 白名单检查脚本内容（Phase 2）。
 *   opaque（exec/eval/base64/命令替换…）→ 一律命中（任何档位都拒）
 *   其它 API：kind 不在 allowKinds 里 → 命中；命中 deny 正则 → 命中
 *   allow 正则可对个别 API 额外放行
 *   langs：只按这些语言的词表判（避免 JS 里的 `a > b` 命中 shell 重定向规则）
 */
export function scanApis(
	text: string,
	policy: {
		allowKinds: readonly ApiKind[];
		allow?: readonly RegExp[];
		deny?: readonly RegExp[];
		langs?: readonly ApiRule["lang"][];
		/**
		 * 按行返回该行允许的类别（多条路径按「path-command 配对」取交集）；
		 * 返回 undefined 表示该行没有可用路径信息 → 回退到 `allowKinds`。
		 */
		allowedKindsAt?: (line: number) => readonly ApiKind[] | undefined;
	},
): ApiFinding[] {
	const findings: ApiFinding[] = [];
	const seen = new Set<string>();
	const push = (finding: ApiFinding): void => {
		const key = `${finding.note}@${finding.line}`;
		if (seen.has(key)) {
			return;
		}
		seen.add(key);
		findings.push(finding);
	};
	const langs = policy.langs;
	const languageKnown = langs !== undefined && langs.length === 1;
	// `import os as o` / `const fs = require("fs")`：先把别名归一化再扫。
	const source = canonicalizeImportAliases(text);
	for (const rule of API_RULES) {
		if (langs && !langs.includes(rule.lang) && rule.lang !== "any") {
			continue;
		}
		if (rule.ambiguous && !languageKnown) {
			continue;
		}
		const pattern = new RegExp(rule.pattern, "g");
		let match: RegExpExecArray | null;
		let count = 0;
		while ((match = pattern.exec(source)) !== null && count < 200) {
			count += 1;
			const snippet = match[0] ?? "";
			if (snippet.length === 0) {
				pattern.lastIndex += 1;
				continue;
			}
			if (policy.allow?.some((allowed) => allowed.test(snippet))) {
				continue;
			}
			const line = lineOf(source, match.index);
			if (rule.kind === "opaque") {
				push({ kind: "opaque", note: rule.note, line });
				continue;
			}
			const kinds = policy.allowedKindsAt?.(line) ?? policy.allowKinds;
			if (!kinds.includes(rule.kind)) {
				push({ kind: rule.kind, note: rule.note, line });
			}
		}
	}
	for (const pattern of policy.deny ?? []) {
		const match = pattern.exec(source);
		if (match) {
			push({
				kind: "denied",
				note: `档位显式禁止: ${pattern.source}`,
				line: lineOf(source, match.index),
			});
		}
	}
	return findings;
}

export interface InlineFinding {
	needle: string;
	kind: "destructive" | "dynamic";
}

/**
 * Same checks as file content, applied to an argv code string (`python -c`,
 * `node -e`). Needed because those payloads never touch the filesystem.
 */
export function scanInlineCode(
	code: string,
	options: Pick<ScanOptions, "needles">,
): InlineFinding[] {
	const findings: InlineFinding[] = [];
	for (const needle of options.needles) {
		if (!needlePattern(needle).test(code)) {
			continue;
		}
		if (firstHit(code, DESTRUCTIVE) !== undefined) {
			findings.push({ needle, kind: "destructive" });
			continue;
		}
		if (firstHit(code, DYNAMIC) !== undefined) {
			findings.push({ needle, kind: "dynamic" });
		}
	}
	return findings;
}

/** Scan every script a command would execute. Never throws. */
export function scanScriptFiles(
	files: readonly string[],
	options: ScanOptions,
): ScanResult {
	const result: ScanResult = {
		scanned: [],
		unreadable: [],
		findings: [],
		risky: [],
		contentPaths: [],
	};
	const visited = new Set<string>();
	for (const file of files) {
		scanOne(file, options, 0, visited, result);
	}
	return result;
}

export const SCRIPT_EXTENSIONS = new Set([
	".py",
	".pyw",
	".js",
	".mjs",
	".cjs",
	".ts",
	".mts",
	".cts",
	".sh",
	".bash",
	".zsh",
	".fish",
	".rb",
	".pl",
	".php",
	".ps1",
	".scpt",
	".applescript",
	".rake",
	".mk",
	".java",
	".kt",
	".kts",
	".groovy",
	".go",
	".rs",
	".cs",
	".scala",
	".swift",
	".lua",
	".r",
	".pl",
	".tcl",
]);

export function looksLikeScript(path: string): boolean {
	return SCRIPT_EXTENSIONS.has(extname(path).toLowerCase());
}

export type ExecutableKind = "text" | "binary" | "missing";

/** 一看就是编译产物/二进制：即使字节里没有 NUL 也不做内容扫描。 */
export const OPAQUE_EXT =
	/\.(?:pyc|pyo|pyd|class|jar|war|o|so|dylib|dll|exe|wasm|node|bin)$/i;

/**
 * Decide whether a file we are about to execute can be inspected at all.
 * `#!` scripts and NUL-free files are text (we can scan them); Mach-O/ELF
 * binaries are opaque, and those are the ones `deny_unscanned_execution` blocks.
 */
export function classifyExecutable(file: string): ExecutableKind {
	let fd: number | undefined;
	try {
		const stat = statSync(file);
		if (!stat.isFile()) {
			return "missing";
		}
		fd = openSync(file, "r");
		const buffer = Buffer.alloc(512);
		const read = readSync(fd, buffer, 0, 512, 0);
		const bytes = buffer.subarray(0, read);
		if (bytes.length === 0) {
			return "text";
		}
		if (bytes[0] === 0x23 && bytes[1] === 0x21) {
			return "text"; // #!
		}
		for (const byte of bytes) {
			if (byte === 0) {
				return "binary";
			}
		}
		return "text";
	} catch {
		return "missing";
	} finally {
		if (fd !== undefined) {
			try {
				closeSync(fd);
			} catch {
				// ignore
			}
		}
	}
}
