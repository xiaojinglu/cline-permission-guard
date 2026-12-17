import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { decide, deriveNeedles } from "../src/decide";
import { extractSubjects } from "../src/extract";
import type { Identity } from "../src/types";
import { tempWorkspace, testEnv } from "./helpers";

const workspace = tempWorkspace("cpg-format-");
const home = join(workspace, ".home");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;
const KEY = join(home, ".ssh/test_rsa");
mkdirSync(join(workspace, ".cline"), { recursive: true });

function load(config: unknown) {
	writeFileSync(
		join(workspace, ".cline/permission-policy.json"),
		JSON.stringify(config, null, 2),
		"utf8",
	);
	return loadPolicySync({ workspaceRoot: workspace, home, env }).policy;
}

function decideFor(
	policy: ReturnType<typeof load>,
	toolName: string,
	input: unknown,
	identity: Identity = {},
) {
	const extraction = extractSubjects({
		toolName,
		input,
		cwd: workspace,
		workspaceRoots: [workspace],
		env,
	});
	return decide({
		toolName,
		subjects: extraction.subjects,
		identity,
		opaque: extraction.opaque,
		policy,
	}).decision;
}

const readablePaths = {
	defaults: { decision: "ask", unanalyzable: "ask" },
	paths: [
		{
			path: "~/.ssh/test_rsa",
			description: "测试私钥：只读",
			commands: [
				{ tools: ["read_files"], decision: "allow" },
				{ command: ["cat", "head"], decision: "allow" },
				{ decision: "deny", reason: "只读文件" },
			],
		},
		{
			path: ["~/.ssh/**"],
			commands: [{ decision: "deny" }],
		},
	],
};

describe("path-centric config format", () => {
	test("expands path groups into ordered rules", () => {
		const policy = load(readablePaths);
		expect(policy.errors).toEqual([]);
		expect(policy.rules.map((rule) => rule.id)).toEqual([
			"path#0[0]",
			"path#0[1]",
			"path#0[2]",
			"path#1[0]",
		]);
		// earlier entries must win
		expect(policy.rules[0]?.priority).toBeGreaterThan(
			policy.rules[1]?.priority ?? 0,
		);
	});

	test("applies the per-path command matrix", () => {
		const policy = load(readablePaths);
		expect(decideFor(policy, "read_files", { files: [{ path: KEY }] })).toBe(
			"allow",
		);
		expect(decideFor(policy, "run_commands", `cat ${KEY}`)).toBe("allow");
		expect(decideFor(policy, "run_commands", `head -n 1 ${KEY}`)).toBe("allow");
		expect(decideFor(policy, "run_commands", `rm -f ${KEY}`)).toBe("deny");
		expect(decideFor(policy, "editor", { path: KEY, new_text: "x" })).toBe(
			"deny",
		);
	});

	test("later groups cover the rest of the directory", () => {
		const policy = load(readablePaths);
		expect(
			decideFor(policy, "read_files", {
				files: [{ path: join(home, ".ssh/id_rsa") }],
			}),
		).toBe("deny");
	});

	test("`command: \"*\"` is a catch-all for the path", () => {
		const policy = load({
			defaults: { decision: "allow" },
			paths: [
				{
					path: join(workspace, "secret"),
					commands: [{ command: "*", decision: "deny" }],
				},
			],
		});
		expect(
			decideFor(policy, "read_files", { files: [{ path: join(workspace, "secret") }] }),
		).toBe("deny");
		expect(
			decideFor(policy, "run_commands", `cat ${join(workspace, "secret")}`),
		).toBe("deny");
	});

	test("a group without path works for command-only rules", () => {
		const policy = load({
			defaults: { decision: "allow" },
			paths: [
				{
					commands: [
						{ command: ["sudo"], decision: "deny" },
						{ command: ["git push"], decision: "ask" },
					],
				},
			],
		});
		expect(decideFor(policy, "run_commands", "sudo ls")).toBe("deny");
		expect(decideFor(policy, "run_commands", "git push origin main")).toBe("ask");
		expect(decideFor(policy, "run_commands", "ls -la")).toBe("allow");
	});

	test("legacy `rules` still load and new-format rules outrank them", () => {
		const policy = load({
			defaults: { decision: "allow" },
			rules: [{ id: "legacy-allow", decision: "allow", priority: 500, path: [join(workspace, "x")] }],
			paths: [
				{
					path: join(workspace, "x"),
					commands: [{ decision: "deny" }],
				},
			],
		});
		expect(policy.errors).toEqual([]);
		expect(
			decideFor(policy, "read_files", { files: [{ path: join(workspace, "x") }] }),
		).toBe("deny");
	});

	test("new key names: path '*' / shell_command / cline_tools", () => {
		const policy = load({
			defaults: { decision: "allow" },
			paths: [
				{
					path: "/tmp/guarded",
					commands: [
						{ shell_command: ["rm"], cline_tools: "*", decision: "deny" },
						{ shell_command: "*", cline_tools: ["read_files"], decision: "allow" },
					],
				},
				{
					path: "*",
					commands: [
						{ shell_command: ["sudo"], cline_tools: "*", decision: "deny" },
					],
				},
			],
		});
		expect(policy.errors).toEqual([]);
		expect(policy.rules).toHaveLength(3);
		// 无 path 组（path: "*"）对所有路径生效
		expect(decideFor(policy, "run_commands", "sudo ls")).toBe("deny");
		// path + shell_command 组合
		expect(decideFor(policy, "run_commands", "rm /tmp/guarded")).toBe("deny");
		// shell_command: "*" + cline_tools 只在工具维度生效
		expect(
			decideFor(policy, "read_files", { files: [{ path: "/tmp/guarded" }] }),
		).toBe("allow");
	});

	test("split form: shell_commands / cline_tools 各自一条 decision", () => {
		const policy = load({
			defaults: { decision: "ask" },
			paths: [
				{
					path: "/tmp/split",
					shell_commands: [
						{ match: ["cat"], decision: "allow" },
						{ match: "*", decision: "deny", reason: "no shell" },
					],
					cline_tools: [
						{ match: ["read_files"], decision: "allow" },
						{ match: "*", decision: "deny", reason: "no tools" },
					],
				},
			],
		});
		expect(policy.errors).toEqual([]);
		expect(decideFor(policy, "run_commands", "cat /tmp/split")).toBe("allow");
		expect(decideFor(policy, "run_commands", "rm /tmp/split")).toBe("deny");
		expect(
			decideFor(policy, "read_files", { files: [{ path: "/tmp/split" }] }),
		).toBe("allow");
		expect(decideFor(policy, "editor", { path: "/tmp/split", new_text: "x" })).toBe(
			"deny",
		);
	});

	test("legacy entry that constrains both dimensions is rejected", () => {
		const policy = load({
			paths: [
				{
					path: "/tmp/dead",
					commands: [
						{
							shell_command: ["cat"],
							cline_tools: ["read_files"],
							decision: "allow",
						},
					],
				},
			],
		});
		expect(policy.errors.length).toBe(1);
		// 配置有错时只会剩下兜底规则，那条死规则不会生效。
		expect(policy.rules.map((rule) => rule.id)).toEqual(["__config_error__"]);
	});

	test("mixing commands with the split form is rejected", () => {
		const policy = load({
			paths: [
				{
					path: "/tmp/mix",
					commands: [{ decision: "allow" }],
					shell_commands: [{ decision: "deny" }],
				},
			],
		});
		expect(policy.errors.length).toBe(1);
	});

	test("旧键名 command / tools 仍然兼容", () => {
		const policy = load({
			defaults: { decision: "allow" },
			paths: [
				{
					path: "/tmp/legacy",
					commands: [{ command: ["rm"], tools: "*", decision: "deny" }],
				},
			],
		});
		expect(policy.errors).toEqual([]);
		expect(decideFor(policy, "run_commands", "rm /tmp/legacy")).toBe("deny");
	});

	test("directory-name globs do not become bare needles", () => {
		const policy = load({
			defaults: { decision: "ask" },
			paths: [
				{ path: "**/prod/**", commands: [{ decision: "deny" }] },
				{ path: "~/Desktop/**", commands: [{ decision: "ask" }] },
				{ path: "**/*.pem", commands: [{ decision: "deny" }] },
			],
		});
		const needles = deriveNeedles(policy);
		// 目录名太泛：随便一句注释就会命中，不能当 needle
		expect(needles).not.toContain("prod");
		expect(needles).not.toContain("Desktop");
		// 但完整路径仍然参与匹配（足够精确）
		expect(needles.some((needle) => needle.includes("/Desktop"))).toBe(true);
		// 点开头的仍然保留
		expect(needles).toContain(".pem");
	});

	test("invalid entries are reported, not silently dropped", () => {
		const policy = load({
			paths: [{ path: "/tmp/x", commands: [{ decision: "nope" }] }, { path: "/tmp/y", commands: [] }],
		});
		expect(policy.errors.length).toBe(2);
	});

	test("exact-path rules do not emit bare-filename needles", () => {
		const policy = load({
			defaults: { decision: "ask" },
			paths: [
				{
					path: "/Users/tester/.cline/permission-policy.json",
					commands: [{ decision: "deny" }],
				},
				{ path: "**/*.pem", commands: [{ decision: "deny" }] },
			],
		});
		const needles = deriveNeedles(policy);
		// exact rule: full path + last two segments only
		expect(needles).toContain("/Users/tester/.cline/permission-policy.json");
		expect(needles).toContain(".cline/permission-policy.json");
		expect(needles).not.toContain("permission-policy.json");
		// glob rule keeps the bare suffix, which is all it can offer
		expect(needles).toContain(".pem");
	});
});

describe("paths[].ask_approve（v4：deny 降级为 ask 的口子）", () => {
	const dir = join(workspace, "ask-dir");
	mkdirSync(dir, { recursive: true });

	test("ask_approve: true 挂在该组展开出的每条规则上；不写 = 没有这个标记", () => {
		const policy = load({
			paths: [
				{ id: "awn", path: `${dir}/**`, level: "write_no_delete", ask_approve: true },
				{ id: "plain", path: `${dir}/**`, level: "write_no_delete" },
			],
		});
		expect(policy.errors).toEqual([]);
		const awn = policy.rules.filter((rule) => rule.id.startsWith("awn."));
		const plain = policy.rules.filter((rule) => rule.id.startsWith("plain."));
		expect(awn.length).toBe(4); // shell[0] allow + shell[1] deny + tool[0] allow + tool[1] deny
		expect(awn.every((rule) => rule.askApprove === true)).toBe(true);
		expect(plain.every((rule) => rule.askApprove === undefined)).toBe(true);
	});

	test("custom 组的 ask_approve 同样生效（挂在它的每条内联规则上）", () => {
		const policy = load({
			paths: [
				{
					id: "cust",
					path: `${dir}/**`,
					level: "custom",
					ask_approve: true,
					shell_commands: [{ match: "*", decision: "deny" }],
					cline_tools: [{ match: "*", decision: "deny" }],
				},
			],
		});
		expect(policy.errors).toEqual([]);
		expect(policy.rules.length).toBe(2);
		expect(policy.rules.every((rule) => rule.askApprove === true)).toBe(true);
	});

	test("ask_approve 不是布尔 → 配置报错（不静默吞掉）", () => {
		const policy = load({
			paths: [
				{ id: "bad", path: `${dir}/**`, level: "write_no_delete", ask_approve: "yes" },
			],
		});
		expect(policy.errors.some((error) => error.includes("ask_approve"))).toBe(true);
	});
});
