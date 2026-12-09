/**
 * Dependency-free shell tokenizer + simple-command parser.
 *
 * Goal: turn a `run_commands` string into concrete simple commands with a
 * resolved working directory, so path rules can be applied to the arguments.
 * It is intentionally *not* a full POSIX shell: anything it cannot reason
 * about is reported in `opaque` and handled by `defaults.unanalyzable`.
 */

export interface ShellWord {
	value: string;
	/** Contains `$VAR` / `$(...)` we could not resolve statically. */
	dynamic: boolean;
	/** Contains unquoted `*` / `?`. */
	glob: boolean;
	quoted: boolean;
	/** Bodies of `$(...)` / backticks found in this word. */
	substitutions?: string[];
}

export interface Redirect {
	op: string;
	target: ShellWord;
}

export interface SimpleCommand {
	argv: ShellWord[];
	redirects: Redirect[];
	/** Reconstructed command text (used for regex rules). */
	raw: string;
	/** Basename of the program after unwrapping sudo/env/nohup... */
	program: string;
	cwd: string;
	/** Runs arbitrary code (package manager, make, docker...): the argv is only a hint. */
	deep: boolean;
}


export interface ParsedShell {
	commands: SimpleCommand[];
	/** Reasons the input cannot be analysed; drives `defaults.unanalyzable`. */
	opaque: string[];
	/** Bodies of `<<EOF … EOF` heredocs (they feed stdin, i.e. they are code). */
	heredocs: string[];
}

export type Token =
	| { type: "word"; word: ShellWord }
	| { type: "op"; value: string };

const OPERATORS = [
	"&&",
	"||",
	"<<<",
	"<<-",
	"<<",
	"&>>",
	"&>",
	">>",
	">|",
	">&",
	"<&",
	">",
	"<",
	"|",
	";",
	"&",
	"(",
	")",
	"{",
	"}",
];

export const SHELL_PROGRAMS = new Set([
	"sh",
	"bash",
	"zsh",
	"dash",
	"ksh",
	"fish",
	"csh",
	"tcsh",
]);

const DEEP_PROGRAMS = new Set([
	"npm",
	"npx",
	"yarn",
	"pnpm",
	"bun",
	"deno",
	"make",
	"cmake",
	"gradle",
	"mvn",
	"docker",
	"podman",
	"kubectl",
	"helm",
	"terraform",
	"ansible",
	"pip",
	"pip3",
	"brew",
	"apt",
	"apt-get",
	"yum",
	"dnf",
	"gem",
	"cargo",
	"go",
	"rustc",
	"gcc",
	"clang",
	"javac",
	"java",
	"systemctl",
	"launchctl",
	"curl",
	"wget",
	"ssh",
	"scp",
	"rsync",
	"tar",
	"git",
	"pbcopy",
]);

const INTERPRETERS = new Set([
	"python",
	"python3",
	"node",
	"bun",
	"deno",
	"bunx",
	"ruby",
	"perl",
	"php",
	"Rscript",
	"osascript",
	"pwsh",
	"powershell",
]);

const WRAPPERS = new Set([
	"sudo",
	"doas",
	"time",
	"nohup",
	"command",
	"builtin",
	"nice",
	"timeout",
	"env",
	"stdbuf",
	"arch",
	"!",
]);

export const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

export function newWord(): ShellWord {
	return { value: "", dynamic: false, glob: false, quoted: false };
}

export { DEEP_PROGRAMS, INTERPRETERS, WRAPPERS };

function readDollar(
	src: string,
	index: number,
	env: Record<string, string | undefined>,
	word: ShellWord,
): number {
	const next = src[index + 1];
	// `$1` / `$@` / `$*` / `$?` / `$$`: positional/special parameters cannot be
	// resolved statically — mark the word dynamic so callers fail closed.
	if (next && /[0-9@*#?$!-]/.test(next)) {
		word.value += `$${next}`;
		word.dynamic = true;
		return index + 2;
	}
	if (next === "(") {
		let depth = 0;
		let i = index + 1;
		for (; i < src.length; i += 1) {
			if (src[i] === "(") depth += 1;
			else if (src[i] === ")") {
				depth -= 1;
				if (depth === 0) break;
			}
		}
		const inner = src.slice(index + 2, i);
		word.value += `$(${inner})`;
		word.dynamic = true;
		word.substitutions = [...(word.substitutions ?? []), inner];
		return i + 1;
	}
	if (next === "{") {
		const end = src.indexOf("}", index + 2);
		if (end !== -1) {
			const name = src.slice(index + 2, end);
			const value = env[name];
			if (value !== undefined && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
				word.value += value;
			} else {
				word.value += `\${${name}}`;
				word.dynamic = true;
			}
			return end + 1;
		}
	}
	const match = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(src.slice(index + 1));
	if (match) {
		const name = match[1] ?? "";
		const value = env[name];
		if (value !== undefined) {
			word.value += value;
		} else {
			word.value += `$${name}`;
			word.dynamic = true;
		}
		return index + 1 + name.length;
	}
	word.value += "$";
	return index + 1;
}

export function tokenize(
	src: string,
	env: Record<string, string | undefined> = {},
): Token[] {
	const tokens: Token[] = [];
	let word: ShellWord | null = null;

	const ensureWord = (): ShellWord => {
		if (!word) {
			word = newWord();
		}
		return word;
	};
	const flush = (): void => {
		if (word) {
			tokens.push({ type: "word", word });
			word = null;
		}
	};

	let i = 0;
	while (i < src.length) {
		const ch = src[i] ?? "";

		if (ch === " " || ch === "\t" || ch === "\r") {
			flush();
			i += 1;
			continue;
		}
		if (ch === "\n") {
			flush();
			tokens.push({ type: "op", value: "\n" });
			i += 1;
			continue;
		}
		if (ch === "#" && !word) {
			while (i < src.length && src[i] !== "\n") i += 1;
			continue;
		}
		if (ch === "\\") {
			const escaped = src[i + 1];
			if (escaped === "\n") {
				i += 2;
				continue;
			}
			if (escaped !== undefined) {
				ensureWord().value += escaped;
				i += 2;
				continue;
			}
			i += 1;
			continue;
		}
		if (ch === "'") {
			const end = src.indexOf("'", i + 1);
			const current = ensureWord();
			current.value += end === -1 ? src.slice(i + 1) : src.slice(i + 1, end);
			current.quoted = true;
			i = end === -1 ? src.length : end + 1;
			continue;
		}
		if (ch === '"') {
			const current = ensureWord();
			current.quoted = true;
			i += 1;
			while (i < src.length) {
				const c = src[i] ?? "";
				if (c === '"') {
					i += 1;
					break;
				}
				if (c === "\\") {
					const escaped = src[i + 1];
					if (escaped === "\n") {
						i += 2;
						continue;
					}
					if (escaped !== undefined && '"\\$`'.includes(escaped)) {
						current.value += escaped;
						i += 2;
						continue;
					}
					current.value += c;
					i += 1;
					continue;
				}
				if (c === "$") {
					i = readDollar(src, i, env, current);
					continue;
				}
				if (c === "`") {
					const end = src.indexOf("`", i + 1);
					const inner = end === -1 ? src.slice(i + 1) : src.slice(i + 1, end);
					current.value += `\`${inner}\``;
					current.dynamic = true;
					current.substitutions = [
						...(current.substitutions ?? []),
						inner,
					];
					i = end === -1 ? src.length : end + 1;
					continue;
				}
				current.value += c;
				i += 1;
			}
			continue;
		}
		if (ch === "`") {
			const current = ensureWord();
			const end = src.indexOf("`", i + 1);
			const inner = end === -1 ? src.slice(i + 1) : src.slice(i + 1, end);
			current.value += `\`${inner}\``;
			current.dynamic = true;
			current.substitutions = [...(current.substitutions ?? []), inner];
			i = end === -1 ? src.length : end + 1;
			continue;
		}
		if (ch === "$") {
			i = readDollar(src, i, env, ensureWord());
			continue;
		}
		if (ch === "*" || ch === "?") {
			const current = ensureWord();
			current.value += ch;
			current.glob = true;
			i += 1;
			continue;
		}
		if (/[0-9]/.test(ch) && !word && (src[i + 1] === ">" || src[i + 1] === "<")) {
			let fdOp = `${ch}${src[i + 1]}`;
			i += 2;
			if (src[i] === "&") {
				const rest = /^&\-?[0-9]*/.exec(src.slice(i));
				if (rest) {
					fdOp += rest[0];
					i += rest[0].length;
				}
			}
			tokens.push({ type: "op", value: fdOp });
			continue;
		}
		const op = OPERATORS.find((candidate) => src.startsWith(candidate, i));
		if (op) {
			flush();
			tokens.push({ type: "op", value: op });
			i += op.length;
			continue;
		}
		ensureWord().value += ch;
		i += 1;
	}
	flush();
	return tokens;
}


