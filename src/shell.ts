import { basename } from "node:path";
import {
	ASSIGNMENT,
	DEEP_PROGRAMS,
	INTERPRETERS,
	newWord,
	type ParsedShell,
	type Redirect,
	SHELL_PROGRAMS,
	type ShellWord,
	type SimpleCommand,
	tokenize,
	WRAPPERS,
} from "./shell-tokenizer";

export * from "./shell-tokenizer";

/** Programs whose target cannot be derived from argv at all. */
const HARD_OPAQUE_PROGRAMS = new Set([
	"eval",
	"exec",
	"source",
	".",
	"xargs",
	"pushd",
	"popd",
	"trap",
	"alias",
	"typeset",
	"declare",
]);

const INTERPRETER_CODE_FLAGS = new Set([
	"-c",
	"-e",
	"--eval",
	"-E",
	"-r",
	"-m",
	"--module",
]);

/** Wrappers that consume one numeric argument before the real program. */
const WRAPPER_TAKES_COUNT = new Set(["timeout", "nice", "ionice", "stdbuf"]);

const MAX_DEPTH = 6;

function isRedirectOp(op: string): boolean {
	return /^[0-9]?(>>|>|<|<<|<<<|>\||>&|<&|&>>|&>)/.test(op);
}

function wordText(word: ShellWord): string {
	return word.quoted ? `"${word.value}"` : word.value;
}

export interface ParseShellOptions {
	cwd: string;
	env?: Record<string, string | undefined>;
}

/**
 * Pull `<<EOF … EOF` bodies out of the source before tokenising.
 *
 * Without this the body is parsed as ordinary arguments — and `bash <<EOF` would
 * execute it while the guard saw nothing. Bodies are returned so the caller can
 * scan them as code when the command reads stdin.
 */
export function extractHeredocs(src: string): {
	source: string;
	bodies: string[];
} {
	const lines = src.split("\n");
	const out: string[] = [];
	const bodies: string[] = [];

	for (let index = 0; index < lines.length; index += 1) {
		const line = lines[index] ?? "";
		const markers = [
			...line.matchAll(/<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g),
		];
		out.push(line);
		if (markers.length === 0) {
			continue;
		}
		for (const marker of markers) {
			const stripTabs = marker[1] === "-";
			const delimiter = marker[3] ?? "";
			const body: string[] = [];
			index += 1;
			while (index < lines.length) {
				const current = lines[index] ?? "";
				const candidate = stripTabs ? current.replace(/^\t+/, "") : current;
				if (candidate.trim() === delimiter) {
					break;
				}
				body.push(current);
				out.push("");
				index += 1;
			}
			bodies.push(body.join("\n"));
		}
	}

	return { source: out.join("\n"), bodies };
}

/**
 * Parse a shell command string into simple commands, tracking `cd` so that
 * relative paths resolve against the directory the command actually runs in.
 */
export function parseShell(
	src: string,
	options: ParseShellOptions,
): ParsedShell {
	const env = options.env ?? (process.env as Record<string, string | undefined>);
	const result: ParsedShell = { commands: [], opaque: [], heredocs: [] };
	const extracted = extractHeredocs(src);
	result.heredocs.push(...extracted.bodies);
	let cwd = options.cwd;

	const recurse = (text: string, depth: number): void => {
		if (depth > MAX_DEPTH) {
			result.opaque.push("nested shell too deep");
			return;
		}
		const inner = parseShell(text, { cwd, env });
		// Inner commands run in their own subshell, but their cwd starts at ours.
		result.commands.push(...inner.commands);
		result.opaque.push(...inner.opaque);
		result.heredocs.push(...inner.heredocs);
		if (depth === 0) {
			for (const command of inner.commands) {
				if (command.cwd !== cwd) {
					// subshell `cd` does not leak; nothing to do.
				}
			}
		}
	};

	const analyze = (
		argv: ShellWord[],
		redirects: Redirect[],
		depth: number,
	): void => {
		for (const word of argv) {
			for (const substitution of word.substitutions ?? []) {
				recurse(substitution, depth + 1);
			}
		}
		for (const redirect of redirects) {
			for (const substitution of redirect.target.substitutions ?? []) {
				recurse(substitution, depth + 1);
			}
		}

		let index = 0;
		while (index < argv.length && ASSIGNMENT.test(argv[index]?.value ?? "")) {
			index += 1;
		}
		let programWord: ShellWord | undefined = argv[index];
		let rest = argv.slice(index + 1);

		// `env -S "rm -f x"` / `env --split-string="rm -f x"`: the payload is a
		// whole command line hidden inside one argument.
		if (programWord && basename(programWord.value) === "env") {
			const splitIndex = rest.findIndex(
				(word) =>
					word.value === "-S" ||
					word.value === "--split-string" ||
					word.value.startsWith("--split-string="),
			);
			if (splitIndex !== -1) {
				const word = rest[splitIndex];
				const payload = word?.value.startsWith("--split-string=")
					? word.value.slice("--split-string=".length)
					: rest[splitIndex + 1]?.value;
				if (payload && payload.trim().length > 0) {
					if (depth < MAX_DEPTH) {
						recurse(payload, depth + 1);
					} else {
						result.opaque.push("nested shell too deep");
					}
					return;
				}
			}
		}

		// Unwrap `sudo`, `env FOO=1`, `time`, `nohup`... so the matched program is
		// the one that actually touches the filesystem.
		let guard = 0;
		while (
			programWord &&
			WRAPPERS.has(basename(programWord.value)) &&
			guard < 6
		) {
			guard += 1;
			const wrapper = basename(programWord.value);
			let next = 0;
			while (
				next < rest.length &&
				((rest[next]?.value ?? "").startsWith("-") ||
					ASSIGNMENT.test(rest[next]?.value ?? ""))
			) {
				next += 1;
			}
			// `timeout 5 rm …` / `nice -n 5 rm …`：包装器自己还吃一个数字参数。
			if (
				WRAPPER_TAKES_COUNT.has(wrapper) &&
				/^\d+(?:\.\d+)?[smhd]?$/.test(rest[next]?.value ?? "")
			) {
				next += 1;
			}
			programWord = rest[next];
			rest = rest.slice(next + 1);
		}
		if (!programWord) {
			// `> file` / `>> file` 单独成行：没有程序，但重定向本身会截断/覆盖文件，
			// 所以合成一条"只有重定向"的命令主体，让路径规则照常判。
			if (redirects.length > 0) {
				result.commands.push({
					argv: [],
					redirects,
					raw: redirects
						.map((redirect) => `${redirect.op} ${redirect.target.value}`.trim())
						.join(" "),
					program: "",
					cwd,
					deep: false,
				});
			}
			return;
		}
		// `rm$IFS-f x` / `$(echo rm) -f x`：程序名本身是动态的，无法判定。
		// 不 return —— 后面的参数里可能就写着真正要动的路径，仍要抽出来判。
		if (programWord.dynamic) {
			result.opaque.push(`动态程序名（无法静态解析）: ${programWord.value}`);
		}

		// Whole command arrived as one quoted string (`"rm -rf /etc"`), which some
		// models emit when they JSON-encode a shell line. Re-parse the payload.
		if (
			argv.length === 1 &&
			argv[0]?.quoted &&
			/\s/.test(argv[0].value) &&
			depth < MAX_DEPTH
		) {
			recurse(argv[0].value, depth + 1);
			return;
		}

		const program = basename(programWord.value);

		// `sh -c "<script>"` / `bash -lc "<script>"`: analyse the script, not the
		// wrapper. Combined short options (`-lc`, `-ec`, `-ic`) are common.
		if (SHELL_PROGRAMS.has(program)) {
			const flagIndex = argv.findIndex(
				(word) =>
					word.value === "-c" ||
					word.value === "--command" ||
					/^-[A-Za-z]*c[A-Za-z]*$/.test(word.value),
			);
			const script = flagIndex === -1 ? undefined : argv[flagIndex + 1];
			if (script) {
				if (script.dynamic) {
					result.opaque.push(`dynamic shell script: ${script.value}`);
				} else {
					recurse(script.value, depth + 1);
				}
				return;
			}
		}

		if (program === "cd") {
			const target = rest[0];
			if (!target) {
				cwd = env.HOME ?? cwd;
				return;
			}
			if (target.value === "-") {
				result.opaque.push("cd - (previous directory unknown)");
				return;
			}
			if (target.dynamic || target.glob) {
				result.opaque.push(`dynamic cd target: ${target.value}`);
				return;
			}
			// `cd ~/.ssh` / `cd ~`: the kernel expands a leading `~`, so a lexical
			// join would point at `<cwd>/~/.ssh` and hide the real directory.
			const expandedTarget = expandLeadingTilde(target.value, env.HOME);
			const resolved = expandedTarget.startsWith("/")
				? expandedTarget
				: `${cwd.replace(/\/+$/, "")}/${expandedTarget}`;
			cwd = normalizeDir(resolved);
			return;
		}

		if (HARD_OPAQUE_PROGRAMS.has(program)) {
			result.opaque.push(`cannot inspect \`${program}\` target`);
		}
		// `deno eval "<code>"` / `deno run -` execute inline code, like `node -e`.
		if (program === "deno" && rest[0]?.value === "eval") {
			result.opaque.push("deno eval inline code");
		}
		if (
			program === "find" &&
			rest.some((word) =>
				/^-(exec|execdir|ok|okdir|delete|fprint0?)$/.test(word.value),
			)
		) {
			result.opaque.push("find with -exec/-delete executes arbitrary commands");
		}
		if (
			INTERPRETERS.has(program) &&
			rest.some((word) => INTERPRETER_CODE_FLAGS.has(word.value))
		) {
			result.opaque.push(`${program} inline code`);
		}

		const command: SimpleCommand = {
			argv,
			redirects,
			raw: argv.map(wordText).join(" "),
			program,
			cwd,
			deep: DEEP_PROGRAMS.has(program),
		};

		result.commands.push(command);
	};

	let argv: ShellWord[] = [];
	let redirects: Redirect[] = [];
	let pendingRedirect: string | undefined;

	const finish = (depth: number): void => {
		if (pendingRedirect) {
			// Dangling redirect like `2>&1`: nothing to inspect.
			pendingRedirect = undefined;
		}
		if (argv.length > 0 || redirects.length > 0) {
			analyze(argv, redirects, depth);
		}
		argv = [];
		redirects = [];
	};

	for (const token of tokenize(extracted.source, env)) {
		if (token.type === "op") {
			if (isRedirectOp(token.value)) {
				pendingRedirect = token.value;
				continue;
			}
			finish(0);
			continue;
		}
		if (pendingRedirect) {
			redirects.push({ op: pendingRedirect, target: token.word });
			pendingRedirect = undefined;
			continue;
		}
		argv.push(token.word);
	}
	finish(0);

	return result;
}

function normalizeDir(path: string): string {
	const stack: string[] = [];
	for (const part of path.split("/")) {
		if (part === "" || part === ".") continue;
		if (part === "..") {
			stack.pop();
			continue;
		}
		stack.push(part);
	}
	return `/${stack.join("/")}`;
}

/** `~` / `~/x` → `$HOME` / `$HOME/x`（和内核一样，只认开头的 `~`）。 */
function expandLeadingTilde(value: string, home?: string): string {
	if (!home) {
		return value;
	}
	if (value === "~") {
		return home;
	}
	if (value.startsWith("~/")) {
		return `${home.replace(/\/+$/, "")}/${value.slice(2)}`;
	}
	return value;
}

export { newWord };
