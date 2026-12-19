import { existsSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join } from "node:path";
import { globToRegExp, splitStaticPrefix } from "./glob";
import {
	canonicalize,
	hasGlobMagic,
	isWithinAny,
	toPosixPath,
} from "./paths";
import { parseShell, SHELL_PROGRAMS, type ParsedShell, type SimpleCommand } from "./shell";
import { looksLikeScript } from "./scan";
import type { Subject } from "./types";

const MAX_SUBJECTS = 1024;
const MAX_GLOB_VISITED = 5000;
const MAX_GLOB_RESULTS = 512;

/** Programs whose bare (slash-less) arguments are file paths. */
const PATH_TAKING_PROGRAMS = new Set([
	"cat",
	"cd",
	"chmod",
	"chown",
	"cp",
	"dd",
	"diff",
	"du",
	"file",
	"find",
	"head",
	"install",
	"less",
	"ln",
	"ls",
	"mkdir",
	"more",
	"mv",
	"open",
	"readlink",
	"rm",
	"rmdir",
	"sed",
	"shred",
	"stat",
	"tail",
	"tar",
	"tee",
	"touch",
	"truncate",
	"unlink",
	"unzip",
	"vim",
	"zip",
]);

const OPTION_TAKES_PATH = new Set([
	"-C",
	"-d",
	"-f",
	"-o",
	"-t",
	"--directory",
	"--dir",
	"--file",
	"--git-dir",
	"--output",
	"--path",
	"--prefix",
	"--target",
	"--target-directory",
	"--work-tree",
]);

/** Programs where a bare number is a count/mode/number-of-lines, never a file name. */
const COUNT_ARG_PROGRAMS = new Set([
	"chmod",
	"chown",
	"cut",
	"dd",
	"head",
	"kill",
	"nice",
	"seq",
	"shuf",
	"sleep",
	"sort",
	"split",
	"tail",
	"timeout",
	"tr",
	"uniq",
	"xargs",
]);

const COMMAND_INPUT_KEYS = ["command", "commands", "cmd", "script", "shell"];
/**
 * 官方插件 background-terminal：
 *   start_background_command  = **通道**（和 run_commands 一样由 shell 维度管，
 *                               不能被当成普通路径工具）；
 *   get_/delete_background_command 只碰插件自己的 job 目录
 *                               （`$CLINE_DATA_DIR/plugins/background-shell/jobs/<jobId>`）。
 */
const BACKGROUND_START_TOOLS = new Set(["start_background_command"]);
const BACKGROUND_JOB_READ_TOOLS = new Set(["get_background_command"]);
const BACKGROUND_JOB_DELETE_TOOLS = new Set(["delete_background_command"]);

/** 插件实际存 job 的目录（`CLINE_DATA_DIR || ~/.cline/data`，注意不是 CLINE_DIR）。 */
function backgroundJobsRoot(
	env: Record<string, string | undefined>,
): string | undefined {
	const dataDir =
		env.CLINE_DATA_DIR?.trim() ||
		(env.HOME ? join(env.HOME, ".cline", "data") : undefined);
	return dataDir ? join(dataDir, "plugins", "background-shell", "jobs") : undefined;
}

const PATH_INPUT_KEYS = [
	"path",
	"paths",
	"file",
	"files",
	"filePath",
	"file_path",
	"file_paths",
	"dir",
	"directory",
	"cwd",
	"workdir",
	"root",
	"target",
	"source",
	"destination",
];

export interface ExtractOptions {
	toolName: string;
	input: unknown;
	cwd: string;
	workspaceRoots: readonly string[];
	env: Record<string, string | undefined>;
}

function commandCandidates(
	command: SimpleCommand,
	options: ExtractOptions,
): Array<{ raw: string; origin: string }> {
	const candidates: Array<{ raw: string; origin: string }> = [];
	// Inside the workspace a bare word is usually not a path; outside it, or for
	// known file-touching programs, treat bare words as paths too. This is what
	// catches `cd /etc && cat passwd`.
	const bareWordsArePaths =
		PATH_TAKING_PROGRAMS.has(command.program) ||
		!isWithinAny(command.cwd, options.workspaceRoots);
	// Skip the program word itself, but keep everything else — including leading
	// `VAR=value` assignments, which can carry a protected path
	// (`TARGET=~/.ssh/key python evil.py`).
	const programIndex = command.argv.findIndex(
		(word) => basename(word.value) === command.program,
	);

	for (let index = 0; index < command.argv.length; index += 1) {
		if (index === programIndex) {
			continue;
		}
		const word = command.argv[index];
		if (!word || word.dynamic) {
			continue;
		}
		const value = word.value;
		// `TARGET=/Users/me/.ssh/key python evil.py`：受保护路径藏在环境变量赋值里。
		// 这一步要在"跳过包装器"之前，否则 `VAR=…` 会被一起跳过。
		const assignment = /^[A-Za-z_][A-Za-z0-9_]*=(.+)$/.exec(value);
		if (assignment) {
			const assigned = assignment[1] ?? "";
			if (looksLikePath(assigned)) {
				candidates.push({ raw: assigned, origin: "env-assignment" });
			}
			continue;
		}
		// 程序位之前的词是包装器（`sudo` / `doas` / `env` / `nohup` / `nice -n 5` …），
		// 它们是程序名或包装器参数，**不是被操作的路径** —— 否则 `sudo rm -rf /tmp/x`
		// 里的 `sudo` 会被当成 `<cwd>/sudo`，把命令错误地拉进 cwd 所在的路径组。
		if (programIndex > 0 && index < programIndex) {
			continue;
		}
		if (value.length === 0 || (/\s/.test(value) && !looksLikePath(value))) {
			// Quoted prose (commit messages, grep patterns) is not a path, but a
			// quoted absolute path with spaces in it still is.
			continue;
		}
		if (value.startsWith("-")) {
			const eq = value.indexOf("=");
			if (eq !== -1 && value.startsWith("--")) {
				const optionValue = value.slice(eq + 1);
				if (looksLikePath(optionValue) || bareWordsArePaths) {
					candidates.push({ raw: optionValue, origin: "argv" });
				}
				continue;
			}
			if (OPTION_TAKES_PATH.has(value)) {
				const next = command.argv[index + 1];
				if (next && !next.dynamic) {
					candidates.push({ raw: next.value, origin: "argv" });
					index += 1;
				}
			}
			continue;
		}
		if (value.startsWith("of=")) {
			candidates.push({ raw: value.slice(3), origin: "dd" });
			continue;
		}
		// `tail -n 2`, `chmod 755`, `kill -9`: bare numbers are counts/modes, not paths.
		if (
			COUNT_ARG_PROGRAMS.has(command.program) &&
			/^\d+$/.test(value) &&
			!word.glob
		) {
			continue;
		}
		if (looksLikePath(value) || bareWordsArePaths || word.glob) {
			candidates.push({ raw: value, origin: "argv" });
		}
	}

	for (const redirect of command.redirects) {
		if (!redirect.target.dynamic && redirect.target.value.length > 0) {
			// `>` / `>>` 是**写**目标，`<` 只是读。
			// 档位制靠这个 origin 判断"重定向写入需不需要 write 能力"。
			// 注意 `2>` / `1>` / `&>` / `&>>` 也全是写，必须先剥掉 fd / `&` 前缀。
			const op = (redirect.op ?? "").replace(/^\d*&?/, "");
			const origin = op.startsWith(">") ? "redirect-write" : "redirect";
			candidates.push({ raw: redirect.target.value, origin });
		}
	}
	// 命令没有任何路径参数时（`python3 foo.py`、`npm install`、`bun test x`…），
	// 用 **cwd** 兜底当路径主体。否则「按路径分组」的规则永远匹配不上，命令只能吃
	// 兜底组 —— 把可删目录当 workspace（沙盒）用时 `python3 x.py` 会被只读兜底组拒。
	// 安全性：真正带路径参数的命令不受影响；沙盒外的路径拆分后那一份仍按它自己的组判。
	if (candidates.length === 0 && command.cwd) {
		candidates.push({ raw: command.cwd, origin: "cwd" });
	}
	return candidates;
}

function toCommandSubject(
	command: SimpleCommand,
	options: ExtractOptions,
	notes: string[] = [],
): Subject {
	const paths = pathSubjectsFor(
		commandCandidates(command, options),
		{
			...options,
			cwd: command.cwd,
		},
		notes,
	).map((subject) =>
		subject.kind === "path"
			? {
					path: subject.path,
					realPath: subject.realPath,
					origin: subject.origin,
				}
			: { path: "", realPath: "", origin: "" },
	);
	return {
		kind: "command",
		raw: command.raw,
		program: command.program,
		argv: command.argv.map((word) => word.value),
		cwd: command.cwd,
		paths,
		deep: command.deep,
	};
}

const SCRIPT_RUNNERS = new Set<string>([
	...SHELL_PROGRAMS,
	"python",
	"python3",
	"node",
	"bun",
	"deno",
	"ruby",
	"perl",
	"php",
	"Rscript",
	"osascript",
	"pwsh",
	"powershell",
	"source",
	".",
	"java",
	"javac",
	"dotnet",
	"go",
	"scala",
	"swift",
	"groovy",
	"lua",
	"Rscript",
]);

/**
 * Files a command is going to execute. Their *content* is invisible to argv
 * analysis, so the caller reads and scans them (`src/scan.ts`).
 */
function scriptsForCommand(
	command: SimpleCommand,
	options: ExtractOptions,
): string[] {
	if (!SCRIPT_RUNNERS.has(command.program)) {
		return [];
	}
	const isShell =
		SHELL_PROGRAMS.has(command.program) ||
		command.program === "source" ||
		command.program === ".";
	const scripts: string[] = [];
	// `env FOO=1 python x.py` / `TARGET=… python y.py`：argv 前面还有包装词，
	// 真正的程序位要靠 program 反查，否则脚本槽会被 `FOO=1` 这种词挡掉。
	const programIndex = command.argv.findIndex(
		(word) => basename(word.value) === command.program,
	);
	if (programIndex === -1) {
		return [];
	}
	for (let index = programIndex + 1; index < command.argv.length; index += 1) {
		const word = command.argv[index];
		if (!word || word.dynamic || word.value.startsWith("-")) {
			continue;
		}
		const resolved = canonicalize(word.value, {
			cwd: command.cwd,
			env: options.env,
		});
		if (!resolved.resolvable || !resolved.realPath) {
			continue;
		}
		let isFile = false;
		try {
			isFile =
				existsSync(resolved.realPath) && statSync(resolved.realPath).isFile();
		} catch {
			isFile = false;
		}
		// 脚本位上的第一个参数才是"要执行的文件"（含 `python payload.txt` 这种
		// 任意扩展名的情况）；它后面的参数是数据，不能当脚本扫。
		if (isFile || looksLikeScript(resolved.realPath)) {
			scripts.push(resolved.realPath);
			break;
		}
		if (!isShell) {
			break;
		}
	}
	return scripts;
}

/** Programs that execute whatever arrives on stdin. */
const STDIN_EXEC = new Set([
	"bash",
	"sh",
	"zsh",
	"dash",
	"ksh",
	"fish",
	"python",
	"python3",
	"node",
	"bun",
	"deno",
	"ruby",
	"perl",
	"php",
	"Rscript",
	"osascript",
	"pwsh",
	"powershell",
]);


/** Build tools whose behaviour lives in a config file next to the project. */
const BUILD_FILES: Record<string, string[]> = {
	mvn: ["pom.xml"],
	mvnw: ["pom.xml"],
	gradle: [
		"build.gradle",
		"build.gradle.kts",
		"settings.gradle",
		"settings.gradle.kts",
		"gradle.properties",
	],
	gradlew: [
		"build.gradle",
		"build.gradle.kts",
		"settings.gradle",
		"settings.gradle.kts",
		"gradle.properties",
	],
	npm: ["package.json"],
	pnpm: ["package.json"],
	yarn: ["package.json"],
	bun: ["package.json"],
	git: [".git/config"],
};

/** Flags that name a config file, per build tool. */
const FILE_FLAGS: Record<string, string[]> = {
	mvn: ["-f", "--file"],
	mvnw: ["-f", "--file"],
	gradle: ["-b", "--build-file"],
	gradlew: ["-b", "--build-file"],
	git: ["-C", "--git-dir"],
};

/** git subcommands that execute hooks from `.git/hooks`. */
const GIT_HOOK_COMMANDS = new Set([
	"commit",
	"merge",
	"rebase",
	"push",
	"pull",
	"checkout",
	"am",
	"apply",
	"cherry-pick",
	"revert",
	"gc",
	"fsck",
	"send-email",
	"notes",
	"tag",
]);

function gitSubcommand(argv: SimpleCommand["argv"]): string | undefined {
	for (let index = 1; index < argv.length; index += 1) {
		const word = argv[index];
		if (!word) {
			continue;
		}
		if (word.value.startsWith("-")) {
			if (["-C", "-c", "--git-dir", "--work-tree"].includes(word.value)) {
				index += 1;
			}
			continue;
		}
		return word.value;
	}
	return undefined;
}

/** GNU make 的默认 Makefile 名（查找顺序：第一个存在的生效）。 */
const MAKE_FILE_NAMES = ["GNUmakefile", "makefile", "Makefile"];

/**
 * `make` 的载荷在 Makefile 里（`make clean` → recipe 可能是 `rm -rf …`）。
 * 不检查 = 往可写目录放个 Makefile 再 `make clean` 就绕过了档位/ask_approve。
 * 处理 `-C/--directory`（改变 make 的工作目录）与 `-f/--file/--makefile`（显式 makefile）；
 * `-n/--dry-run` 之类只看不跑的模式不读 Makefile（recipe 不会执行）。
 */
function makeInputs(
	command: SimpleCommand,
	options: ExtractOptions,
): string[] {
	const out: string[] = [];
	const resolveTo = (value: string, cwd: string): string | undefined => {
		const resolved = canonicalize(value, { cwd, env: options.env });
		if (!resolved.resolvable) {
			return undefined;
		}
		return resolved.realPath || resolved.absolute || undefined;
	};
	let cwd = command.cwd;
	const explicit: string[] = [];
	let dryRun = false;
	let endOfOptions = false;
	for (let index = 1; index < command.argv.length; index += 1) {
		const word = command.argv[index];
		if (!word) {
			continue;
		}
		if (!endOfOptions && word.value === "--") {
			endOfOptions = true;
			continue;
		}
		if (endOfOptions || word.dynamic) {
			continue;
		}
		const value = word.value;
		if (value === "-C" || value === "--directory") {
			const next = command.argv[index + 1];
			if (next && !next.dynamic) {
				const dir = resolveTo(next.value, cwd);
				if (dir) {
					cwd = dir;
				}
				index += 1;
			}
			continue;
		}
		if (value.startsWith("--directory=")) {
			const dir = resolveTo(value.slice("--directory=".length), cwd);
			if (dir) {
				cwd = dir;
			}
			continue;
		}
		if (value.startsWith("-C") && value.length > 2) {
			const dir = resolveTo(value.slice(2), cwd);
			if (dir) {
				cwd = dir;
			}
			continue;
		}
		if (value === "-f" || value === "--file" || value === "--makefile") {
			const next = command.argv[index + 1];
			if (next && !next.dynamic) {
				if (next.value !== "-") {
					explicit.push(next.value);
				}
				index += 1;
			}
			continue;
		}
		if (value.startsWith("--file=") || value.startsWith("--makefile=")) {
			const file = value.slice(value.indexOf("=") + 1);
			if (file && file !== "-") {
				explicit.push(file);
			}
			continue;
		}
		if (value.startsWith("-f") && value.length > 2) {
			const file = value.slice(2);
			if (file !== "-") {
				explicit.push(file);
			}
			continue;
		}
		if (
			value === "-n" ||
			value === "--just-print" ||
			value === "--dry-run" ||
			value === "--recon" ||
			value === "-q" ||
			value === "--question"
		) {
			dryRun = true;
		}
	}
	if (dryRun) {
		return out;
	}
	const candidates = explicit.length > 0 ? explicit : MAKE_FILE_NAMES;
	for (const name of candidates) {
		const path = resolveTo(name, cwd);
		if (!path) {
			continue;
		}
		try {
			if (statSync(path).isFile()) {
				out.push(path);
				if (explicit.length === 0) {
					break; // GNU make 只读找到的第一个默认 Makefile
				}
			}
		} catch {
			// best effort
		}
	}
	return out;
}

/**
 * Config/hook files that decide what a build tool or `git` will actually run.
 * Their content must be inspected, otherwise `mvn`/`gradle`/`git commit` are just
 * "run this file over there" holes.
 */
function buildInputsFor(
	command: SimpleCommand,
	options: ExtractOptions,
): string[] {
	const out: string[] = [];
	const resolveFrom = (name: string): string | undefined => {
		const resolved = canonicalize(name, {
			cwd: command.cwd,
			env: options.env,
		});
		if (!resolved.resolvable || !resolved.realPath) {
			return undefined;
		}
		return existsSync(resolved.realPath) ? resolved.realPath : undefined;
	};

	for (const name of BUILD_FILES[command.program] ?? []) {
		const path = resolveFrom(name);
		if (path) {
			out.push(path);
		}
	}

	// `mvn -f custom.xml`, `gradle -b other.gradle`, `git -C repo`, `git --git-dir`.
	const fileFlags = FILE_FLAGS[command.program];
	if (fileFlags && fileFlags.length > 0) {
		for (let index = 1; index < command.argv.length; index += 1) {
			const word = command.argv[index];
			if (!word || word.dynamic || !fileFlags.includes(word.value)) {
				continue;
			}
			const next = command.argv[index + 1];
			if (!next || next.dynamic) {
				continue;
			}
			const resolved = canonicalize(next.value, {
				cwd: command.cwd,
				env: options.env,
			});
			// `-f/--file` takes a file, but `git -C <dir>` / `--git-dir` take a
			// directory: only files are worth inspecting.
			if (resolved.resolvable && existsSync(resolved.realPath)) {
				try {
					if (statSync(resolved.realPath).isFile()) {
						out.push(resolved.realPath);
					}
				} catch {
					// best effort
				}
			}
		}
	}

	// `git commit` runs hooks: their content is the real payload.
	if (command.program === "git") {
		const subcommand = gitSubcommand(command.argv);
		if (subcommand && GIT_HOOK_COMMANDS.has(subcommand)) {
			const hooksDirectory = resolveFrom(".git/hooks");
			if (hooksDirectory) {
				try {
					for (const entry of readdirSync(hooksDirectory, {
						withFileTypes: true,
					})) {
						if (!entry.isFile() || entry.name.endsWith(".sample")) {
							continue;
						}
						out.push(join(hooksDirectory, entry.name));
					}
				} catch {
					// best effort
				}
			}
		}
	}

	// `make`：载荷在 Makefile 里（`make clean` → `rm -rf …`），必须当构建输入检查。
	if (command.program === "make" || command.program === "gmake") {
		out.push(...makeInputs(command, options));
	}

	return [...new Set(out)];
}

/** Turn a tool call into the subjects the policy is evaluated against. */
export function extractSubjects(options: ExtractOptions): Extraction {
	const subjects: Subject[] = [];
	const opaque: string[] = [];
	const scriptPaths: string[] = [];
	const directExecPaths: string[] = [];
	const inspectPaths: string[] = [];
	const inlineCode: string[] = [];
	const deepCommands: string[] = [];
	const toolName = options.toolName;
	// 个别宿主会给插件工具加前缀（`background-terminal.start_…` / `…/…`）：
	// 判定专用分支用末段名字匹配，规则匹配仍用完整 toolName。
	const toolKey = toolName.split(/[.:/]/).pop() ?? toolName;

	const addCommand = (command: SimpleCommand): void => {
		subjects.push(toCommandSubject(command, options, opaque));
		// `cat "$FILE"` / `rm "$1"`：这些参数完全是动态的，静态分析看不到任何路径。
		// 原来直接丢掉 → 命令落 defaults，受管路径被无声放过。这里按"不可分析"处理。
		if (PATH_TAKING_PROGRAMS.has(command.program)) {
			for (const word of command.argv) {
				if (!word.dynamic) {
					continue;
				}
				const value = word.value.trim();
				// 有静态前缀的（`~/.ssh/$NAME`）交给静态部分去匹配；这里只抓
				// 整个参数都是变量/命令替换的情况。
				if (value.length === 0 || !/^[$`]/.test(value)) {
					continue;
				}
				opaque.push(`动态路径参数（无法静态解析）: ${value}`);
			}
		}
		scriptPaths.push(...scriptsForCommand(command, options));
		// `./dist/tool` / `<ws>/build/app`: a file invoked by path, not via PATH.
		const programWord = command.argv.find(
			(word) => basename(word.value) === command.program,
		);
		if (programWord?.value.includes("/")) {
			const resolved = canonicalize(programWord.value, {
				cwd: command.cwd,
				env: options.env,
			});
			// Only workspace-local artefacts: `/usr/bin/python3` is not our concern.
			if (resolved.resolvable && isWithinAny(resolved.realPath, options.workspaceRoots)) {
				directExecPaths.push(resolved.realPath);
			}
		}
		if (command.deep) {
			deepCommands.push(command.raw);
		}
		// `git -c alias.x='!rm -rf …'` / `git --exec-path=…`: shell out inside git.
		if (command.program === "git") {
			for (let index = 0; index < command.argv.length; index += 1) {
				const word = command.argv[index];
				if (!word) {
					continue;
				}
				if (
					word.value === "--exec-path" ||
					word.value.startsWith("--exec-path=")
				) {
					opaque.push("git --exec-path 可指向任意可执行文件");
				}
				const next = command.argv[index + 1];
				const candidate =
					word.value === "-c" && next ? next.value : word.value;
				if (/^[^=]+=\s*!/.test(candidate)) {
					opaque.push(`git alias 覆盖为 shell 命令: ${candidate}`);
				}
			}
		}
		// `python -c "<code>"` / `node -e "<code>"`: the payload is an argv string,
		// not a file, so it is scanned as text.
		for (let index = 0; index < command.argv.length - 1; index += 1) {
			const word = command.argv[index];
			if (!word || word.dynamic) {
				continue;
			}
			if (!["-c", "-e", "--eval", "-r"].includes(word.value)) {
				continue;
			}
			const next = command.argv[index + 1];
			if (next && !next.dynamic && next.value.trim().length > 0) {
				inlineCode.push(next.value);
			}
		}
		inspectPaths.push(...buildInputsFor(command, options));
	};

	// `bash <<EOF … EOF` / `python3 <<< "code"`: stdin carries the payload, so it
	// is scanned exactly like `-c` inline code.
	const noteShellExtras = (parsed: ParsedShell, text: string): void => {
		const readsStdin = parsed.commands.some((command) =>
			STDIN_EXEC.has(command.program),
		);
		if (!readsStdin) {
			return;
		}
		for (const body of parsed.heredocs) {
			if (body.trim().length > 0) {
				inlineCode.push(body);
			}
		}
		for (const command of parsed.commands) {
			if (!STDIN_EXEC.has(command.program)) {
				continue;
			}
			// `echo '<code>' | python`：代码来自管道上游，不在 argv 里。
			const escaped = command.program.replace(
				/[.*+?^${}()|[\]\\]/g,
				"\\$&",
			);
			if (new RegExp(`\\|\\s*${escaped}(?![\\w.-])`).test(text)) {
				opaque.push(
					`解释器从管道/标准输入读取代码，无法静态检查: ${command.program}`,
				);
			}
			for (const redirect of command.redirects) {
				if (
					redirect.op.startsWith("<<<") &&
					redirect.target.value.trim().length > 0
				) {
					inlineCode.push(redirect.target.value);
					continue;
				}
				// `python < payload.py`：把被喂进去的文件交给内容扫描。
				if (redirect.op.startsWith("<") && !redirect.op.startsWith("<<")) {
					const target = canonicalize(redirect.target.value, {
						cwd: command.cwd,
						env: options.env,
					});
					if (target.resolvable && target.realPath) {
						inspectPaths.push(target.realPath);
					}
				}
			}
		}
	};

	if (toolName === "run_commands" || toolName === "execute_command") {
		const commands: Array<{ command: string; args?: string[] }> = [];
		collectCommandStrings(options.input, commands);
		for (const entry of commands) {
			const text =
				entry.args && entry.args.length > 0
					? [entry.command, ...entry.args].join(" ")
					: entry.command;
			const parsed = parseShell(text, {
				cwd: options.cwd,
				env: options.env,
			});
			opaque.push(...parsed.opaque);
			noteShellExtras(parsed, text);
			for (const command of parsed.commands) {
				addCommand(command);
			}
		}
	} else if (toolName === "apply_patch") {
		const record = asRecord(options.input);
		const patch =
			typeof options.input === "string"
				? options.input
				: typeof record?.input === "string"
					? record.input
					: "";
		subjects.push(
			...pathSubjectsFor(
				collectPatchPaths(patch).map((raw) => ({ raw, origin: "patch" })),
				options,
				opaque,
			),
		);
	} else if (toolName === "editor") {
		const record = asRecord(options.input);
		const path = record?.path;
		if (typeof path === "string") {
			subjects.push(
				...pathSubjectsFor([{ raw: path, origin: "path" }], options, opaque),
			);
		}
	} else if (toolName === "read_files") {
		const paths: string[] = [];
		collectPathStrings(options.input, paths);
		subjects.push(
			...pathSubjectsFor(
				paths
					.filter((value) => value.trim().length > 0)
					.map((raw) => ({ raw, origin: "files" })),
				options,
				opaque,
			),
		);
	} else if (BACKGROUND_START_TOOLS.has(toolKey)) {
		// 后台终端 = 通道：命令必须完整走 shell 维度（分隔符 / 包装器 / 重定向 /
		// 脚本扫描都和 run_commands 一致）。两个容易漏的点：
		//   1) 插件是 `spawn(shell, ["-lc", command], { cwd })` —— 相对路径要按
		//      入参 `cwd` 解析，否则 policy 判的是另一个目录（经典 cwd 绕过）。
		//   2) `shell` 可以是任意可执行文件，等于绕过命令维度直接执行代码。
		const record = asRecord(options.input);
		const command = typeof record?.command === "string" ? record.command : "";
		const rawCwd = typeof record?.cwd === "string" ? record.cwd.trim() : "";
		const commandCwd = rawCwd
			? canonicalize(rawCwd, { cwd: options.cwd, env: options.env }).absolute ||
				options.cwd
			: options.cwd;
		const shell = typeof record?.shell === "string" ? record.shell.trim() : "";
		if (shell && !SHELL_PROGRAMS.has(basename(shell))) {
			opaque.push(`background-terminal 自定义 shell（无法静态分析）: ${shell}`);
		}
		if (command.trim().length > 0) {
			const parsed = parseShell(command, {
				cwd: commandCwd,
				env: options.env,
			});
			opaque.push(...parsed.opaque);
			noteShellExtras(parsed, command);
			for (const command2 of parsed.commands) {
				addCommand(command2);
			}
		}
	} else if (
		BACKGROUND_JOB_READ_TOOLS.has(toolKey) ||
		BACKGROUND_JOB_DELETE_TOOLS.has(toolKey)
	) {
		// 只碰插件自己的 job 目录：把 `jobId` 还原成真实路径再交给策略判。
		// 顺带处理 `jobId: "../../.ssh"` 这类穿越（canonicalize 会解掉 `..`）。
		const record = asRecord(options.input);
		const jobId = typeof record?.jobId === "string" ? record.jobId.trim() : "";
		const root = backgroundJobsRoot(options.env);
		if (jobId.length > 0 && root) {
			subjects.push(
				...pathSubjectsFor(
					[
						{
							raw: join(root, jobId),
							origin: BACKGROUND_JOB_DELETE_TOOLS.has(toolKey)
								? "job-delete"
								: "job-read",
						},
					],
					options,
					opaque,
				),
			);
		}
	} else {
		// Unknown / MCP tools: best-effort generic extraction.
		const paths: string[] = [];
		collectPathStrings(options.input, paths);
		if (paths.length > 0) {
			subjects.push(
				...pathSubjectsFor(
					paths.map((raw) => ({ raw, origin: "generic" })),
					options,
					opaque,
				),
			);
		}
		const commands: Array<{ command: string; args?: string[] }> = [];
		collectCommandStrings(options.input, commands);
		for (const entry of commands) {
			const parsed = parseShell(entry.command, {
				cwd: options.cwd,
				env: options.env,
			});
			opaque.push(...parsed.opaque);
			noteShellExtras(parsed, entry.command);
			for (const command of parsed.commands) {
				addCommand(command);
			}
		}
	}

	return {
		subjects,
		opaque,
		scriptPaths,
		directExecPaths,
		inspectPaths,
		inlineCode,
		deepCommands,
	};
}


export interface Extraction {
	subjects: Subject[];
	opaque: string[];
	/** Files the command is going to execute (`python x.py`, `bash deploy.sh`). */
	scriptPaths: string[];
	/** Paths invoked directly (`./build/tool`, `<ws>/dist/app`), i.e. not a PATH lookup. */
	directExecPaths: string[];
	/** Build/config files whose content drives the command (pom.xml, build.gradle, package.json, .git/config…). */
	inspectPaths: string[];
	/** Inline code strings from argv (`python -c "…"`), scanned like file content. */
	inlineCode: string[];
	/** Commands whose real payload lives elsewhere (`npm run`, `make`, `docker`). */
	deepCommands: string[];
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return undefined;
	}
	return value as Record<string, unknown>;
}

/** `run_commands` accepts strings, arrays and `{command, args}` objects. */
function collectCommandStrings(
	input: unknown,
	out: Array<{ command: string; args?: string[] }>,
): void {
	if (typeof input === "string") {
		out.push({ command: input });
		return;
	}
	if (Array.isArray(input)) {
		for (const entry of input) {
			collectCommandStrings(entry, out);
		}
		return;
	}
	const record = asRecord(input);
	if (!record) {
		return;
	}
	const structuredArgs = record.args;
	const args = Array.isArray(structuredArgs)
		? structuredArgs.filter((entry): entry is string => typeof entry === "string")
		: undefined;
	for (const key of COMMAND_INPUT_KEYS) {
		const value = record[key];
		if (typeof value === "string") {
			out.push({ command: value, args: key === "command" ? args : undefined });
		} else if (value !== undefined) {
			collectCommandStrings(value, out);
		}
	}
}

function collectPathStrings(input: unknown, out: string[], depth = 0): void {
	if (depth > 6 || out.length > MAX_SUBJECTS) {
		return;
	}
	if (typeof input === "string") {
		out.push(input);
		return;
	}
	if (Array.isArray(input)) {
		for (const entry of input) {
			collectPathStrings(entry, out, depth + 1);
		}
		return;
	}
	const record = asRecord(input);
	if (!record) {
		return;
	}
	for (const key of PATH_INPUT_KEYS) {
		if (record[key] !== undefined) {
			collectPathStrings(record[key], out, depth + 1);
		}
	}
}

const PATCH_HEADERS = [
	"*** Add File: ",
	"*** Update File: ",
	"*** Delete File: ",
	"*** Move to: ",
];

function collectPatchPaths(patch: string): string[] {
	const paths: string[] = [];
	for (const line of patch.split(/\r?\n/)) {
		for (const header of PATCH_HEADERS) {
			if (line.startsWith(header)) {
				const value = line.slice(header.length).trim();
				if (value.length > 0) {
					paths.push(value);
				}
				break;
			}
		}
	}
	return paths;
}

/**
 * Shell glob expansion (bounded). We expand ourselves so that `rm -rf *`
 * inside a protected directory is evaluated against the real file list
 * instead of the literal `*` string.
 */
export function expandGlobPattern(
	pattern: string,
	cwd: string,
	limit = MAX_GLOB_RESULTS,
): string[] {
	const absolute = isAbsolute(pattern) ? pattern : `${cwd}/${pattern}`;
	const normalized = toPosixPath(absolute).replace(/\/{2,}/g, "/");
	if (!hasGlobMagic(normalized)) {
		return [normalized];
	}
	const { prefix } = splitStaticPrefix(normalized);
	const startDirectory = prefix.length > 0 ? prefix : "/";
	const regex = globToRegExp(normalized);
	const results: string[] = [];
	let visited = 0;

	const walk = (directory: string, depth: number): void => {
		if (depth > 10 || visited > MAX_GLOB_VISITED || results.length >= limit) {
			return;
		}
		let entries: ReturnType<typeof readdirSync>;
		try {
			entries = readdirSync(directory, { withFileTypes: true });
		} catch {
			return;
		}
		for (const entry of entries) {
			visited += 1;
			if (visited > MAX_GLOB_VISITED || results.length >= limit) {
				return;
			}
			const child = `${directory}/${entry.name}`;
			if (regex.test(child)) {
				results.push(child);
			}
			if (entry.isDirectory() && !entry.isSymbolicLink()) {
				walk(child, depth + 1);
			}
		}
	};

	walk(startDirectory, 0);
	return results;
}

function looksLikePath(value: string): boolean {
	return (
		value.startsWith("/") ||
		value.startsWith("~") ||
		value.startsWith("./") ||
		value.startsWith("../") ||
		value === "." ||
		value === ".." ||
		value.includes("/") ||
		/^[A-Za-z]:[\\/]/.test(value)
	);
}

function pathSubjectsFor(
	candidates: Array<{ raw: string; origin: string }>,
	options: ExtractOptions,
	notes?: string[],
): Subject[] {
	const subjects: Subject[] = [];
	let truncated = false;
	for (const candidate of candidates) {
		if (subjects.length >= MAX_SUBJECTS) {
			truncated = true;
			break;
		}
		const expanded = hasGlobMagic(candidate.raw)
			? expandGlobPattern(candidate.raw, options.cwd)
			: [candidate.raw];
		for (const raw of expanded) {
			if (subjects.length >= MAX_SUBJECTS) {
				truncated = true;
				break;
			}
			const resolved = canonicalize(raw, {
				cwd: options.cwd,
				env: options.env,
			});
			subjects.push({
				kind: "path",
				path: resolved.resolvable ? resolved.realPath : resolved.absolute,
				realPath: resolved.realPath,
				origin: candidate.origin,
			});
		}
	}
	// Fail closed: an overflowing input must not silently lose the paths that
	// were never evaluated (the 257th argument could be the protected one).
	if (truncated) {
		notes?.push(
			`路径数量超过上限 ${MAX_SUBJECTS}，剩余路径未评估（按不可分析处理）`,
		);
	}
	return subjects;
}

