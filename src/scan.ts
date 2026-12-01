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
import { dirname, extname, resolve } from "node:path";
import { canonicalize } from "./paths";

const MAX_BYTES = 256 * 1024;
const MAX_FILES = 16;
const MAX_DEPTH = 2;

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
];

/** Local module references, used to follow imports one or two levels deep. */
const LOCAL_IMPORTS = [
	/^\s*from\s+(["']?)([.\w/]+)\1\s+import\b/m,
	/\brequire\s*\(\s*["'](\.{1,2}\/[^"']+)["']\s*\)/,
	/\bfrom\s+["'](\.{1,2}\/[^"']+)["']/,
	/^\s*import\s+(?:[\w*{},\s]+\s+from\s+)?["'](\.{1,2}\/[^"']+)["']/m,
];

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
}

const STRING_LITERAL = /["'`]([^"'`\n\r]{2,300})["'`]/g;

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
	for (const match of text.matchAll(STRING_LITERAL)) {
		const raw = match[1] ?? "";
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
	for (const match of text.matchAll(STRING_LITERAL)) {
		const raw = match[1] ?? "";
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
	result.scanned.push(file);

	for (const literal of extractPathLiterals(text, options)) {
		if (result.contentPaths.length >= 500) {
			break;
		}
		if (!result.contentPaths.includes(literal)) {
			result.contentPaths.push(literal);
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
		for (const imported of localImportsOf(text, file)) {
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
