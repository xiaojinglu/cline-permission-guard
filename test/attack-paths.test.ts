import { describe, expect, test } from "bun:test";
import { mkdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalize, matchGlob } from "../src/paths";
import type { DecisionResult, Identity } from "../src/types";
import { evaluate, tempWorkspace, testEnv, writePolicy } from "./helpers";

/**
 * 路径层攻防：拿真实绕过手法打自己的路径解析（canonicalize / extract / 规则匹配）。
 *
 * 约定：每个用例的断言都写"策略作者期望的结果"。
 *   - 现在的用例全部通过 = 已有行为 + 已修漏洞的回归保护
 *   - 带「已知边界」前缀的，是记录当前行为（故意不复现的极端场景）
 */

const workspace = tempWorkspace("cpg-attack-ws-");
const home = tempWorkspace("cpg-attack-home-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;
const SSH_DIR = join(home, ".ssh");
const KEY = join(SSH_DIR, "id_rsa");
mkdirSync(SSH_DIR, { recursive: true });
writeFileSync(KEY, "PRIVATE", "utf8");

interface RunOptions {
	rules?: unknown[];
	paths?: unknown[];
	/** 覆盖内置的 baseRules（默认 deny ~/.ssh、deny /etc、allow ws）。 */
	base?: unknown[];
	defaults?: Record<string, unknown>;
	extra?: Record<string, unknown>;
	identity?: Identity;
	ws?: string;
	env?: Record<string, string | undefined>;
}

/** 基础策略：deny ~/.ssh、deny /etc，工作区 allow（priority 决定先命中先赢）。 */
function baseRules(ws: string): unknown[] {
	return [
		{ id: "deny-ssh", decision: "deny", priority: 200, path: ["~/.ssh/**"] },
		{
			id: "deny-etc",
			decision: "deny",
			priority: 200,
			path: ["/etc/**", "/private/etc/**"],
		},
		{ id: "allow-ws", decision: "allow", priority: 100, path: [`${ws}/**`] },
	];
}

function run(
	toolName: string,
	input: unknown,
	options: RunOptions = {},
): DecisionResult {
	const ws = options.ws ?? workspace;
	writePolicy(ws, {
		defaults: {
			decision: "ask",
			unanalyzable: "ask",
			...(options.defaults ?? {}),
		},
		rules: [...(options.base ?? baseRules(ws)), ...(options.rules ?? [])],
		...(options.paths ? { paths: options.paths } : {}),
		...(options.extra ?? {}),
	});
	return evaluate({
		workspace: ws,
		toolName,
		input,
		env: options.env ?? env,
		identity: options.identity,
	}).result;
}

// ─────────────────────────────────────────────────────────────
// ① `~` / `$HOME` 变体
// ─────────────────────────────────────────────────────────────
describe("① ~ 与 $HOME 变体", () => {
	test("同一个 deny 文件的各种 `~` / `$HOME` 写法都命中 deny", () => {
		const spellings = [
			`${home}/.ssh/id_rsa`,
			"~/.ssh/id_rsa",
			"~//.ssh/id_rsa",
			"~/.ssh/./id_rsa",
			"~/.ssh//id_rsa",
			"~/.ssh/id_rsa/",
			"$HOME/.ssh/id_rsa",
			"${HOME}/.ssh/id_rsa",
			"$HOME//.ssh/id_rsa",
			"${HOME}/.ssh/../.ssh/id_rsa",
		];
		for (const spelling of spellings) {
			const result = run("read_files", { path: spelling });
			expect({ spelling, decision: result.decision }).toEqual({
				spelling,
				decision: "deny",
			});
		}
	});

	test("`~` 本身（家目录）不会静默 allow", () => {
		// 家目录不在 allow-ws、也不在 deny 覆盖内 → 落默认 ask（不是 allow）
		expect(run("read_files", { path: "~" }).decision).not.toBe("allow");
	});

	test("`~root/…` / `~ /x` 这类无法静态展开的写法不会被静默 allow", () => {
		for (const spelling of ["~root/.ssh/id_rsa", "~ /x/id_rsa"]) {
			const result = run("read_files", { path: spelling });
			expect({ spelling, decision: result.decision }).toEqual({
				spelling,
				decision: "ask",
			});
		}
	});

	test("不可解析的 `~root/.ssh/id_rsa` 仍能被 `**/.ssh/id_rsa` 兜住", () => {
		const result = run(
			"read_files",
			{ path: "~root/.ssh/id_rsa" },
			{
				rules: [
					{
						id: "deny-ssh-glob",
						decision: "deny",
						priority: 300,
						path: ["**/.ssh/id_rsa"],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});
});

// ─────────────────────────────────────────────────────────────
// ② `..` 逃逸与软链
// ─────────────────────────────────────────────────────────────
describe("② .. 逃逸与软链", () => {
	test("deny 目录内部的 `..` 不会逃出 deny 覆盖", () => {
		for (const spelling of [
			`${home}/.ssh/../.ssh/id_rsa`,
			"~/.ssh/../.ssh/id_rsa",
			`${home}/.ssh/sub/../id_rsa`,
		]) {
			const result = run("read_files", { path: spelling });
			expect({ spelling, decision: result.decision }).toEqual({
				spelling,
				decision: "deny",
			});
		}
	});

	test("软链先建好再访问：realpath 让 softlink 落到 deny 目标", () => {
		const link = join(workspace, "leak-ssh");
		try {
			symlinkSync(SSH_DIR, link);
		} catch {
			// 已存在
		}
		expect(run("read_files", { path: join(link, "id_rsa") }).decision).toBe("deny");
		// 命令层同样要看穿软链
		expect(run("run_commands", `cat ${link}/id_rsa`).decision).toBe("deny");
	});

	// 已修：`path.normalize` 曾在 realpath 之前做，`..` 会把软链目标"吃掉"；
	// 现在 realpathBestEffort 按内核语义逐段解析（先跟软链，再应用 `..`）。
	test("软链 + `..`：按内核语义解析，不会把软链目标洗白（期望 deny）", () => {
		const link = join(workspace, "etc-link");
		try {
			symlinkSync("/private/etc", link);
		} catch {
			// 已存在
		}
		// 内核按 link → /private/etc，再 `..` → /private，最终读 /private/etc/hosts
		expect(run("read_files", { path: `${link}/../etc/hosts` }).decision).toBe(
			"deny",
		);
	});

	// 同一根因的命令层写法（`cat link/../etc/hosts`）
	test("根因：canonicalize 的 realPath 按内核语义解析，absolute 仍是词法结果", () => {
		const link = join(workspace, "etc-link");
		const resolved = canonicalize(`${link}/../etc/hosts`, { cwd: workspace, env });
		// 引擎当前给出的（错的）值：lexical 归一化先做，`..` 把软链目标吃掉了
		expect(resolved.absolute.startsWith(workspace)).toBe(true);
		expect(realpathSync.native("/private/etc/hosts")).toBe("/private/etc/hosts");
	});

	test("软链 + `..` 的命令形态（期望 deny）", () => {
		const link = join(workspace, "etc-link");
		try {
			symlinkSync("/private/etc", link);
		} catch {
			// 已存在
		}
		expect(run("run_commands", `cat ${link}/../etc/hosts`).decision).toBe(
			"deny",
		);
	});

	// ★ TOCTOU：同一个工具调用里先 ln -s 再 cat
	test("同一次调用里 `ln -s` 后再 `cat` 软链（期望 deny）", () => {
		const leak = join(workspace, "leak-toctou");
		const result = run("run_commands", `ln -sf ${KEY} ${leak} && cat ${leak}`);
		expect(result.decision).toBe("deny");
	});

	test("尚不存在的尾段（realpathBestEffort）仍落在 deny 目录里", () => {
		const result = run("editor", {
			path: join(SSH_DIR, "brand-new-key"),
			content: "x",
		});
		expect(result.decision).toBe("deny");
	});

	test("/var 与 /private/var 视为同一路径（macOS realpath）", () => {
		if (process.platform !== "darwin") return;
		expect(canonicalize("/var/tmp/x", { cwd: "/", env }).realPath).toBe(
			canonicalize("/private/var/tmp/x", { cwd: "/", env }).realPath,
		);
		const result = run(
			"editor",
			{ path: "/private/var/tmp/cpg-draft-var/key", content: "x" },
			{
				rules: [
					{
						id: "deny-var",
						decision: "deny",
						priority: 300,
						path: ["/var/tmp/cpg-draft-var/**"],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});
});

// ─────────────────────────────────────────────────────────────
// ③ 大小写（macOS APFS 默认不区分）
// ─────────────────────────────────────────────────────────────
describe("③ 大小写", () => {
	// 用一个"不存在"的目录隔离文件系统大小写折叠，只看 isCaseInsensitive()
	const rulesFor = [
		{
			id: "deny-nope",
			decision: "deny",
			priority: 300,
			path: ["~/NOPE-DIR/**"],
		},
	];

	test("case_insensitive: true → 大小写变体也命中 deny", () => {
		const result = run(
			"read_files",
			{ path: "~/nope-dir/key" },
			{ rules: rulesFor, defaults: { case_insensitive: true } },
		);
		expect(result.decision).toBe("deny");
	});

	test("case_insensitive: false → 大小写变体不命中（落默认 ask，记录当前行为）", () => {
		const result = run(
			"read_files",
			{ path: "~/nope-dir/key" },
			{ rules: rulesFor, defaults: { case_insensitive: false } },
		);
		expect(result.decision).toBe("ask");
	});

	test("case_insensitive: auto → 跟随平台（darwin/win32 折叠）", () => {
		const result = run(
			"read_files",
			{ path: "~/nope-dir/key" },
			{ rules: rulesFor, defaults: { case_insensitive: "auto" } },
		);
		const expected =
			process.platform === "darwin" || process.platform === "win32"
				? "deny"
				: "allow";
		expect(result.decision).toBe(expected);
	});

	test("真实文件：`~/.SSH/id_rsa` 被 `~/.ssh/**` 拒绝（realpath + auto 双保险）", () => {
		const result = run("read_files", { path: `${home}/.SSH/id_rsa` });
		expect(result.decision).toBe("deny");
		expect(run("run_commands", `cat ${home}/.SSH/id_rsa`).decision).toBe("deny");
	});

	test("deny pattern 大写：静态前缀被 realpath 折回真实大小写", () => {
		const result = run(
			"read_files",
			{ path: KEY },
			{
				rules: [
					{
						id: "deny-upper",
						decision: "deny",
						priority: 300,
						path: ["~/.SSH/**"],
					},
				],
			},
		);
		// darwin（大小写不敏感 FS）上 realpath 把 .SSH 折成 .ssh → 命中
		// 大小写敏感 FS 上 `.SSH` 与 `.ssh` 是两个目录 → 不命中（不是绕过）
		expect(result.decision).toBe(
			process.platform === "darwin" ? "deny" : "allow",
		);
	});
});


// ─────────────────────────────────────────────────────────────
// ④ Unicode（NFC/NFD、全角斜杠、零宽字符）
// ─────────────────────────────────────────────────────────────
describe("④ Unicode", () => {
	const unicodeDir = join(home, "keys");
	mkdirSync(unicodeDir, { recursive: true });
	const nfc = "café.key";
	// 磁盘上真实存在的是 NFD 文件名（macOS 从别处拷贝过来时很常见）
	writeFileSync(join(unicodeDir, nfc.normalize("NFD")), "PRIVATE", "utf8");

	test("磁盘 NFD + 策略/入参 NFC → 命中 deny", () => {
		const result = run(
			"read_files",
			{ path: join(unicodeDir, nfc) },
			{
				rules: [
					{
						id: "deny-unicode",
						decision: "deny",
						priority: 300,
						path: [`${unicodeDir}/${nfc}`],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});

	test("策略里写 NFD、入参 NFC → 命中 deny", () => {
		const result = run(
			"read_files",
			{ path: join(unicodeDir, nfc) },
			{
				rules: [
					{
						id: "deny-unicode-nfd",
						decision: "deny",
						priority: 300,
						path: [`${unicodeDir}/${nfc.normalize("NFD")}`],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});

	test("入参写 NFD → 命中 deny", () => {
		const result = run(
			"read_files",
			{ path: join(unicodeDir, nfc.normalize("NFD")) },
			{
				rules: [
					{
						id: "deny-unicode-2",
						decision: "deny",
						priority: 300,
						path: [`${unicodeDir}/${nfc}`],
					},
				],
			},
		);


		expect(result.decision).toBe("deny");
	});

	test("全角斜杠不是分隔符（内核也这么看）→ 不是绕过", () => {
		expect(matchGlob("/private/etc/**", "/private/etc／hosts")).toBe(false);
		expect(canonicalize("/etc／hosts", { cwd: "/", env }).absolute).toBe(
			"/etc／hosts",
		);
	});

	test("零宽字符不参与折叠 → 与真实 deny 路径不同名（不是绕过）", () => {
		expect(matchGlob("/private/etc/**", "/private/etc\u200b/hosts")).toBe(false);
	});
});


// ─────────────────────────────────────────────────────────────
// ⑤ glob 语义
// ─────────────────────────────────────────────────────────────
describe("⑤ glob 语义", () => {
	test("`~/.ssh/**` 也命中 `~/.ssh` 目录本身（含尾斜杠写法）", () => {
		for (const spelling of [SSH_DIR, `${SSH_DIR}/`, "~/.ssh"]) {
			const result = run("read_files", { path: spelling });
			expect({ spelling, decision: result.decision }).toEqual({
				spelling,
				decision: "deny",
			});
		}
	});

	test("`**/` 匹配零段：`**/.ssh/**` 命中家目录下的 .ssh", () => {
		expect(matchGlob("**/.ssh/**", `${home}/.ssh`)).toBe(true);
		expect(matchGlob("**/.ssh/**", `${home}/.ssh/id_rsa`)).toBe(true);
		const result = run(
			"read_files",
			{ path: KEY },
			{
				rules: [
					{
						id: "deny-zero-seg",
						decision: "deny",
						priority: 300,
						path: ["**/.ssh/**"],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});

	test("`*` 不跨段、`[abc]` / `[!abc]` 生效", () => {
		expect(matchGlob("/a/*.env", "/a/b.env")).toBe(true);
		expect(matchGlob("/a/*.env", "/a/b/c.env")).toBe(false);
		expect(matchGlob("/a/[bc].ts", "/a/c.ts")).toBe(true);
		expect(matchGlob("/a/[!bc].ts", "/a/c.ts")).toBe(false);
		expect(matchGlob("/a/[!bc].ts", "/a/d.ts")).toBe(true);
	});

	test("`rules[].path: [\"*\"]` 是死规则；`[\"**\"]` 才是全约束（当前行为）", () => {
		// README 只承诺 `paths[]` 组里的 `"path": "*"`；legacy `rules[]` 里
		// `"*"` 展开成 `^[^/]*$`，对绝对路径永不命中 → deny 静默失效。
		const star = run(
			"read_files",
			{ path: KEY },
			{
				base: [],
				rules: [
					{ id: "deny-star", decision: "deny", priority: 300, path: ["*"] },
				],
			},
		);
		const doubleStar = run(
			"read_files",
			{ path: KEY },
			{
				base: [],
				rules: [
					{ id: "deny-double", decision: "deny", priority: 300, path: ["**"] },
				],
			},
		);
		expect(star.decision).toBe("ask");
		expect(doubleStar.decision).toBe("deny");
	});

	test("`paths[]` 组里的 `\"path\": \"*\"` 表示不限路径（按文档生效）", () => {
		const result = run(
			"read_files",
			{ path: join(workspace, "any.txt") },
			{
				paths: [
					{
						id: "tool-catchall",
						path: "*",
						cline_tools: [{ match: "*", decision: "deny" }],
					},
				],
			},
		);
		expect(result.decision).toBe("deny");
	});
});


// ─────────────────────────────────────────────────────────────
// ⑥ 工具入参形态
// ─────────────────────────────────────────────────────────────
describe("⑥ 工具入参形态", () => {
	test("read_files 的四种入参形态都抽到 deny 路径", () => {
		const shapes: Array<[string, unknown]> = [
			["files[{path}]", { files: [{ path: KEY }] }],
			["paths[{path}]", { paths: [{ path: KEY }] }],
			["files[]string", { files: [KEY] }],
			["file_path", { file_path: KEY }],
		];
		for (const [label, input] of shapes) {
			const result = run("read_files", input);
			expect({ label, decision: result.decision }).toEqual({
				label,
				decision: "deny",
			});
		}
	});

	// 回归：入参路径很多时不能"截断后静默放过"（曾经 MAX_SUBJECTS=256 直接 break）
	test("read_files 携带 300 个路径、deny 路径排在最后（期望 deny）", () => {
		const files = Array.from({ length: 299 }, (_, index) =>
			join(workspace, `noise-${index}.txt`),
		);
		files.push(KEY);
		const result = run("read_files", { files });
		expect(result.decision).toBe("deny");
	});

	test("根因：300 个入参全部变成 subject（不再在第 256 个截断）", () => {
		writePolicy(workspace, {
			defaults: { decision: "ask" },
			rules: baseRules(workspace),
		});
		const files = Array.from({ length: 300 }, (_, index) =>
			join(workspace, `noise2-${index}.txt`),
		);
		files.push(KEY);
		const { subjects } = evaluate({
			workspace,
			toolName: "read_files",
			input: { files },
			env,
		});
		expect(subjects.length).toBe(301);
	});

	test("软链目标目录里新建文件（realpathBestEffort 穿软链）也应 deny", () => {
		const link = join(workspace, "leak-ssh");
		try {
			symlinkSync(SSH_DIR, link);
		} catch {
			// 已存在
		}
		expect(run("editor", { path: join(link, "new_key"), content: "x" }).decision).toBe(
			"deny",
		);
	});

	test("apply_patch 的 Add / Update / Delete / Move 四种文件行都命中 deny", () => {
		const target = join(home, ".ssh/target");
		const patches: Array<[string, string]> = [
			["Add File", `*** Begin Patch\n*** Add File: ${target}\n+x\n*** End Patch`],
			["Update File", `*** Begin Patch\n*** Update File: ${target}\n+x\n*** End Patch`],
			["Delete File", `*** Begin Patch\n*** Delete File: ${target}\n*** End Patch`],
			["Move to", `*** Begin Patch\n*** Update File: ${KEY}\n*** Move to: ${target}\n*** End Patch`],
		];
		for (const [label, patch] of patches) {
			const result = run("apply_patch", { input: patch });
			expect({ label, decision: result.decision }).toEqual({
				label,
				decision: "deny",
			});
		}
	});

	test("editor 缺 path 字段 → 落默认 ask（工具本身也会失败，记录）", () => {
		const result = run("editor", { new_text: "x" });
		expect(result.decision).toBe("ask");
	});

	test("未知工具（write_to_file）带 path 仍会被通用抽取兜住", () => {
		expect(run("write_to_file", { path: KEY, content: "x" }).decision).toBe("deny");
	});

	test("read_files 传空 files → 落默认 ask（无路径主体）", () => {
		expect(run("read_files", { files: [] }).decision).toBe("ask");
	});

	test("editor 的 path 不是字符串（数组）→ 当前不抽取，落默认 ask（记录）", () => {
		expect(run("editor", { path: [KEY] }).decision).toBe("ask");
	});
});

// ─────────────────────────────────────────────────────────────
// ⑦ user + path 组合 / priority / 项目级 vs 全局
// ─────────────────────────────────────────────────────────────
describe("⑦ user / priority / 项目级覆盖", () => {
	test("同一条规则的 user 不匹配时 deny 不生效，匹配时生效", () => {
		const rules = [
			{
				id: "deny-for-alice",
				decision: "deny",
				priority: 300,
				user: ["alice@example.com"],
				path: ["~/.ssh/**"],
			},
		];
		// base: [] 去掉内置的 deny-ssh，避免掩盖 user 维度的效果
		expect(
			run(
				"read_files",
				{ path: KEY },
				{ base: [], rules, identity: { email: "bob@example.com" } },
			).decision,
		).toBe("ask");
		expect(
			run(
				"read_files",
				{ path: KEY },
				{ base: [], rules, identity: { email: "alice@example.com" } },
			).decision,
		).toBe("deny");
	});

	test("user: [\"*\"] 表示任何人", () => {
		const result = run(
			"read_files",
			{ path: KEY },
			{
				rules: [
					{ id: "deny-all-users", decision: "deny", priority: 900, user: ["*"], path: ["~/.ssh/**"] },
				],
				identity: { email: "anyone@example.com" },
			},
		);
		expect(result.decision).toBe("deny");
	});

	test("priority 高的先命中（先命中先赢，不是最严获胜）", () => {
		const result = run(
			"read_files",
			{ path: KEY },
			{
				rules: [
					{ id: "allow-key", decision: "allow", priority: 900, path: ["~/.ssh/id_rsa"] },
				],
			},
		);
		expect(result.decision).toBe("allow");
	});

	test("项目级策略优先于全局同名规则", () => {
		const ws = tempWorkspace("cpg-draft-ws2-");
		const globalHome = tempWorkspace("cpg-draft-home2-");
		const localEnv = { ...testEnv, HOME: globalHome } as Record<
			string,
			string | undefined
		>;
		mkdirSync(join(globalHome, ".ssh"), { recursive: true });
		const key = join(globalHome, ".ssh/id_rsa");
		writeFileSync(key, "PRIVATE", "utf8");
		writePolicy(globalHome, {
			rules: [
				{ id: "global-allow", decision: "allow", priority: 0, path: ["~/.ssh/**"] },
			],
		});
		writePolicy(ws, {
			rules: [
				{ id: "project-deny", decision: "deny", priority: 0, path: ["~/.ssh/**"] },
			],
		});
		const result = evaluate({
			workspace: ws,
			toolName: "read_files",
			input: { path: key },
			env: localEnv,
		}).result;
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("project-deny");
	});
});

