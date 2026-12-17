import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { decide as decideSubjects } from "../src/decide";
import { PermissionGuard } from "../src/guard";
import { tempWorkspace, testEnv } from "./helpers";

const home = tempWorkspace("lvl-home-");
const workspace = tempWorkspace("lvl-ws-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;
mkdirSync(join(workspace, ".cline"), { recursive: true });

const POLICY_FILE = join(workspace, ".cline/permission-policy.json");
const TARGET = join(workspace, "data.txt");

function writeConfig(config: unknown): void {
	writeFileSync(POLICY_FILE, JSON.stringify(config), "utf8");
}

function load(paths: unknown[], levels?: unknown): PermissionGuard {
	writeConfig({
		version: 4,
		defaults: { decision: "ask", unanalyzable: "ask" },
		allow_auto_approve: true,
		...(levels ? { levels } : {}),
		paths,
	});
	return new PermissionGuard({
		workspaceRoot: workspace,
		home,
		env,
		identity: { osUser: "tester" },
	});
}

function decide(
	paths: unknown[],
	toolName: string,
	input: unknown,
	levels?: unknown,
) {
	return load(paths, levels).evaluate({ toolName, input }).result;
}

/** 只解析配置（拿 errors / rules），不跑判定。 */
function policyOf(config: unknown) {
	writeConfig(config);
	return loadPolicySync({
		workspaceRoot: workspace,
		home,
		cwd: workspace,
		env,
		configPaths: [{ path: POLICY_FILE, sourceRank: 100 }],
	}).policy;
}

describe("v4 档位：read_only", () => {
	const paths = [{ id: "t", path: TARGET, level: "read_only" }];

	test("读命令放行", () => {
		expect(decide(paths, "run_commands", `cat ${TARGET}`).decision).toBe("allow");
		expect(decide(paths, "run_commands", `ls -la ${TARGET}`).decision).toBe(
			"allow",
		);
		expect(decide(paths, "run_commands", `grep x ${TARGET}`).decision).toBe(
			"allow",
		);
	});

	test("写命令与删命令都拒（且不是 ask）", () => {
		for (const command of [
			`rm -f ${TARGET}`,
			`mv ${TARGET} /tmp/x`,
			`truncate -s 0 ${TARGET}`,
			`cp ${TARGET} /tmp/x`,
			`sed -i s/a/b/ ${TARGET}`,
			`chmod 644 ${TARGET}`,
			`tee ${TARGET}`,
		]) {
			expect(decide(paths, "run_commands", command).decision).toBe("deny");
		}
	});

	test("没列进 allow 的命令一律 deny（I2：全覆盖，而不是落到 ask）", () => {
		const result = decide(paths, "run_commands", `some-new-tool ${TARGET}`);
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("t.shell[1]");
	});

	test("工具维度：read_files 放行，editor 拒", () => {
		expect(
			decide(paths, "read_files", { files: [{ path: TARGET }] }).decision,
		).toBe("allow");
		expect(
			decide(paths, "editor", { path: TARGET, new_text: "x" }).decision,
		).toBe("deny");
	});
});

describe("v4 档位：write（可写不可删）", () => {
	const paths = [{ id: "w", path: TARGET, level: "write" }];

	test("读与写都放行（含 truncate：只清内容，文件还在）", () => {
		for (const command of [
			`cat ${TARGET}`,
			`cp ${TARGET} /tmp/x`,
			`cp /tmp/x ${TARGET}`,
			`touch ${TARGET}`,
			`truncate -s 0 ${TARGET}`,
			`chmod 644 ${TARGET}`,
		]) {
			expect(decide(paths, "run_commands", command).decision).toBe("allow");
		}
	});

	test("删一律拒：rm / mv / unlink / find -delete", () => {
		for (const command of [
			`rm -f ${TARGET}`,
			`mv ${TARGET} /tmp/x`,
			`unlink ${TARGET}`,
			`find ${workspace} -name data.txt -delete`,
		]) {
			expect(decide(paths, "run_commands", command).decision).toBe("deny");
		}
	});

	test("工具维度：editor 放行；apply_patch 改内容放行、删文件拒", () => {
		expect(
			decide(paths, "editor", { path: TARGET, new_text: "x" }).decision,
		).toBe("allow");

		const update = [
			"*** Begin Patch",
			`*** Update File: ${TARGET}`,
			"@@",
			"-a",
			"+b",
			"*** End Patch",
		].join("\n");
		expect(decide(paths, "apply_patch", { input: update }).decision).toBe(
			"allow",
		);

		const remove = [
			"*** Begin Patch",
			`*** Delete File: ${TARGET}`,
			"*** End Patch",
		].join("\n");
		expect(decide(paths, "apply_patch", { input: remove }).decision).toBe(
			"deny",
		);
	});
});

describe("v4 档位：delete / no_read", () => {
	test("delete 档连 rm / mv / apply_patch 删除都放行", () => {
		const paths = [{ id: "d", path: TARGET, level: "delete" }];
		expect(decide(paths, "run_commands", `rm -f ${TARGET}`).decision).toBe(
			"allow",
		);
		expect(decide(paths, "run_commands", `mv ${TARGET} /tmp/x`).decision).toBe(
			"allow",
		);
		const remove = [
			"*** Begin Patch",
			`*** Delete File: ${TARGET}`,
			"*** End Patch",
		].join("\n");
		expect(decide(paths, "apply_patch", { input: remove }).decision).toBe(
			"allow",
		);
	});

	test("no_read 档连 ls / cat / read_files 都拒", () => {
		const paths = [{ id: "n", path: TARGET, level: "no_read" }];
		for (const command of [`ls ${TARGET}`, `cat ${TARGET}`, `stat ${TARGET}`]) {
			expect(decide(paths, "run_commands", command).decision).toBe("deny");
		}
		expect(
			decide(paths, "read_files", { files: [{ path: TARGET }] }).decision,
		).toBe("deny");
	});
});


describe("v4 不变量与校验", () => {
	const paths = [{ id: "t", path: TARGET, level: "read_only" }];

	test("I3：档位内看不透的输入强制 deny（而不是 ask）", () => {
		const guard = load(paths);
		const policy = guard.currentPolicy;
		const subject = {
			kind: "command" as const,
			raw: `cat ${TARGET}`,
			program: "cat",
			argv: ["cat", TARGET],
			cwd: workspace,
			paths: [{ path: TARGET, realPath: TARGET, origin: "argv" }],
			deep: false,
		};
		// 没有 opaque 时是 allow（证明 deny 是 I3 带来的，而不是别的层）
		expect(
			decideSubjects({
				toolName: "run_commands",
				subjects: [subject],
				identity: { osUser: "tester" },
				policy,
			}).decision,
		).toBe("allow");
		const withOpaque = decideSubjects({
			toolName: "run_commands",
			subjects: [subject],
			identity: { osUser: "tester" },
			opaque: ["$(unknown-cmd)"],
			policy,
		});
		expect(withOpaque.decision).toBe("deny");
		expect(withOpaque.reason).toContain("档位");
	});

	test("未知档位 → 配置错误（fail-closed）", () => {
		const policy = policyOf({
			paths: [{ id: "x", path: TARGET, level: "nope" }],
		});
		expect(policy.errors.join(" ")).toContain("未定义的档位");
	});

	test("level 与内联规则混用 → 配置错误", () => {
		const policy = policyOf({
			paths: [
				{
					id: "mixed",
					path: TARGET,
					level: "read_only",
					shell_commands: [{ match: ["cat"], decision: "allow" }],
				},
			],
		});
		expect(policy.errors.join(" ")).toContain("不能同时写");
	});

	test("levels 里写 decision / ask → 配置错误（I1）", () => {
		const policy = policyOf({
			levels: { read_only: { shell_commands: ["cat"], decision: "ask" } },
			paths: [{ id: "x", path: TARGET, level: "read_only" }],
		});
		expect(policy.errors.join(" ")).toContain("只产出 allow/deny");
	});

	test("用户可以覆盖内置档位的清单（C1：覆盖而不是追加）", () => {
		const levels = { read_only: { shell_commands: ["cat", "md5"] } };
		expect(
			decide(paths, "run_commands", `md5 ${TARGET}`, levels).decision,
		).toBe("allow");
		// 覆盖后内置的 `head` 不在名单里了
		expect(
			decide(paths, "run_commands", `head ${TARGET}`, levels).decision,
		).toBe("deny");
	});

	test("custom 档仍然可以用 ask（唯一允许 ask 的地方）", () => {
		const custom = [
			{
				id: "c",
				path: TARGET,
				level: "custom",
				shell_commands: [
					{ match: ["cat"], decision: "allow" },
					{ match: "*", decision: "ask" },
				],
			},
		];
		expect(decide(custom, "run_commands", `cat ${TARGET}`).decision).toBe(
			"allow",
		);
		expect(decide(custom, "run_commands", `rm -f ${TARGET}`).decision).toBe(
			"ask",
		);
	});

	test("同一路径按书写顺序先命中先赢（C8）", () => {
		const stacked = [
			{ id: "strict", path: TARGET, level: "read_only" },
			{ id: "loose", path: TARGET, level: "delete" },
		];
		expect(decide(stacked, "run_commands", `rm -f ${TARGET}`).decision).toBe(
			"deny",
		);
		const reversed = [
			{ id: "loose", path: TARGET, level: "delete" },
			{ id: "strict", path: TARGET, level: "read_only" },
		];
		expect(decide(reversed, "run_commands", `rm -f ${TARGET}`).decision).toBe(
			"allow",
		);
	});

	test("v3 内联规则仍然可用（向后兼容）", () => {
		const v3 = [
			{
				id: "v3",
				path: TARGET,
				shell_commands: [
					{ match: ["cat"], decision: "allow" },
					{ match: "*", decision: "ask" },
				],
			},
		];
		expect(decide(v3, "run_commands", `cat ${TARGET}`).decision).toBe("allow");
		expect(decide(v3, "run_commands", `rm -f ${TARGET}`).decision).toBe("ask");
	});
});


/** Phase 2：脚本内容按档位的 API 白名单判定。 */
describe("Phase 2：脚本按档判定", () => {
	function scriptRun(level: string, name: string, body: string) {
		writeFileSync(join(workspace, name), body, "utf8");
		return decide(
			[{ id: "t", path: TARGET, level }],
			"run_commands",
			`python ${name}`,
		);
	}

	test("read_only：只读脚本能跑（不再被内容路径层拒）", () => {
		const result = scriptRun(
			"read_only",
			"p2_read.py",
			`print(open("${TARGET}").read())\n`,
		);
		expect(result.decision).not.toBe("deny");
	});

	test("read_only：写 / 删脚本一律拒（档位 .api）", () => {
		const write = scriptRun(
			"read_only",
			"p2_write.py",
			`open("${TARGET}", "w").write("x")\n`,
		);
		expect(write.decision).toBe("deny");
		expect(write.ruleId).toBe("read_only.api");

		const remove = scriptRun(
			"read_only",
			"p2_rm.py",
			`import os\nos.remove("${TARGET}")\n`,
		);
		expect(remove.decision).toBe("deny");
		expect(remove.ruleId).toBe("read_only.api");
	});

	test("write_no_delete：写放行、删仍拒", () => {
		const write = scriptRun(
			"write_no_delete",
			"p2_write2.py",
			`open("${TARGET}", "w").write("x")\n`,
		);
		expect(write.decision).not.toBe("deny");

		const remove = scriptRun(
			"write_no_delete",
			"p2_rm2.py",
			`import os\nos.remove("${TARGET}")\n`,
		);
		expect(remove.decision).toBe("deny");
		expect(remove.ruleId).toBe("write_no_delete.api");
	});

	test("delete：删脚本也放行", () => {
		const remove = scriptRun(
			"delete",
			"p2_rm3.py",
			`import os\nos.remove("${TARGET}")\n`,
		);
		expect(remove.decision).not.toBe("deny");
	});

	test("opaque（exec/base64/命令替换）在任何档位都拒", () => {
		for (const level of ["read_only", "write_no_delete", "delete"]) {
			const result = scriptRun(
				level,
				`p2_exec_${level}.py`,
				`import base64\ntarget = "${TARGET}"\nexec(base64.b64decode("cHJpbnQoMSk="))\n`,
			);
			expect(result.decision).toBe("deny");
			expect(result.ruleId).toBe(`${level}.api`);
		}
	});

	test("自定义 apis.allow 可以给某档额外放行一个 API", () => {
		const levels = {
			read_only: {
				apis: { allowKinds: ["read"], allow: ["numpy\\.load"] },
			},
		};
		writeFileSync(
			join(workspace, "p2_numpy.py"),
			`import numpy\ndata = numpy.load("${TARGET}")\n`,
			"utf8",
		);
		const allowed = decide(
			[{ id: "t", path: TARGET, level: "read_only" }],
			"run_commands",
			"python p2_numpy.py",
			levels,
		);
		expect(allowed.decision).not.toBe("deny");
	});

	test("`write` 是 write_no_delete 的别名，行为一致", () => {
		const alias = scriptRun(
			"write",
			"p2_alias.py",
			`open("${TARGET}", "w").write("x")\n`,
		);
		expect(alias.decision).not.toBe("deny");
		const remove = scriptRun(
			"write",
			"p2_alias_rm.py",
			`import os\nos.remove("${TARGET}")\n`,
		);
		expect(remove.decision).toBe("deny");
	});
});


/** 重定向写入：`> target` / `>> target` 需要目标路径的档位允许 write。 */
describe("重定向写入按档位判定", () => {
	const src = join(workspace, "src.txt");

	test("read_only：`cat a > target` / `>> target` 都拒", () => {
		const paths = [{ id: "ro", path: TARGET, level: "read_only" }];
		for (const command of [`cat ${src} > ${TARGET}`, `cat ${src} >> ${TARGET}`]) {
			const result = decide(paths, "run_commands", command);
			expect(result.decision).toBe("deny");
			expect(result.ruleId).toBe("read_only.redirect");
		}
	});

	test("write_no_delete：`>` / `>>` 都放行（写文件本来就这么写）", () => {
		const paths = [{ id: "w", path: TARGET, level: "write_no_delete" }];
		for (const command of [`cat ${src} > ${TARGET}`, `echo x >> ${TARGET}`]) {
			expect(decide(paths, "run_commands", command).decision).not.toBe("deny");
		}
	});

	test("读重定向 `<` 不受影响", () => {
		const paths = [{ id: "ro", path: TARGET, level: "read_only" }];
		const result = decide(paths, "run_commands", `cat < ${TARGET}`);
		expect(result.decision).not.toBe("deny");
	});

	test("非档位路径不受这条规则影响（v3 语义保持）", () => {
		const paths = [
			{ id: "v3", path: TARGET, shell_commands: [{ match: "*", decision: "allow" }] },
		];
		expect(
			decide(paths, "run_commands", `cat ${src} > ${TARGET}`).decision,
		).toBe("allow");
	});
});


/** 工具命名兼容：新版（read_files/editor/apply_patch）与旧版（write_to_file/…）都要认。 */
describe("工具命名兼容", () => {
	test("read_only：读类工具（含旧名 search_files/list_files）放行，写类工具拒", () => {
		const paths = [{ id: "t", path: TARGET, level: "read_only" }];
		for (const tool of ["read_files", "search_files", "list_files"]) {
			expect(decide(paths, tool, { path: TARGET }).decision).toBe("allow");
		}
		const patch = [
			"*** Begin Patch",
			`*** Update File: ${TARGET}`,
			"@@",
			"-a",
			"+b",
			"*** End Patch",
		].join("\n");
		const inputs: Record<string, unknown> = {
			editor: { path: TARGET, new_text: "x" },
			apply_patch: { input: patch },
			write_to_file: { path: TARGET, content: "x" },
			replace_in_file: { path: TARGET, old_text: "a", new_text: "b" },
		};
		for (const [tool, input] of Object.entries(inputs)) {
			expect(decide(paths, tool, input).decision).toBe("deny");
		}
	});

	test("write_no_delete：旧名写工具也放行", () => {
		const paths = [{ id: "t", path: TARGET, level: "write_no_delete" }];
		for (const tool of ["write_to_file", "replace_in_file", "insert_content"]) {
			expect(decide(paths, tool, { path: TARGET, content: "x" }).decision).toBe(
				"allow",
			);
		}
	});

	test("run_commands 不在 cline_tools 里，但 shell 维度照样管它", () => {
		const paths = [{ id: "t", path: TARGET, level: "read_only" }];
		// 命令维度：cat 放行
		expect(decide(paths, "run_commands", `cat ${TARGET}`).decision).toBe("allow");
		// 命令维度：rm 拒（不是靠 cline_tools，而是 shell_commands 兜底）
		const denied = decide(paths, "run_commands", `rm -f ${TARGET}`);
		expect(denied.decision).toBe("deny");
		expect(denied.ruleId).toBe("t.shell[1]");
	});
});


describe('档位白名单里的 "*" 不是通配符（会被归一化成空清单）', () => {
	const paths = [
		{ id: "sbx", path: [workspace, join(workspace, "**")], level: "sbx" },
	];
	const levels = (shell: string[], tools: string[]) => ({
		sbx: {
			shell_commands: { allow: shell },
			cline_tools: { allow: tools },
			apis: { allowKinds: ["read", "write", "delete"] },
		},
	});

	test('["*"] 被归一化成空 allow → 只剩兜底 deny', () => {
		expect(
			decide(paths, "run_commands", "curl https://example.com", levels(["*"], ["*"])).decision,
		).toBe("deny");
		expect(
			decide(paths, "editor", { path: TARGET, new_text: "x" }, levels(["*"], ["*"])).decision,
		).toBe("deny");
	});

	test('要「任意」得用 "/^/"（shell 正则）或 "**"（真 glob）', () => {
		expect(
			decide(paths, "run_commands", "curl https://example.com", levels(["/^/"], ["**"])).decision,
		).toBe("allow");
		expect(
			decide(paths, "run_commands", "curl https://example.com", levels(["**"], ["**"])).decision,
		).toBe("allow");
		expect(
			decide(paths, "editor", { path: TARGET, new_text: "x" }, levels(["/^/"], ["**"])).decision,
		).toBe("allow");
	});
});

/**
 * deny_deep_commands / deep_command_allowlist 的语义：
 *   - 只对 DEEP_PROGRAMS（npm/bun/make/pip/pip3/java/git/tar/curl…）生效，python/node 不在其中；
 *   - deny_deep_commands 默认 false（开关不开时 allowlist 完全不起作用）；
 *   - 开了之后每个 deep 命令都要匹配 allowlist 里某条 pattern，否则 deny(deep-command)。
 */
describe("deny_deep_commands 与 deep_command_allowlist", () => {
	writeFileSync(join(workspace, "deep_foo.py"), "print(1)\n", "utf8");
	function runWith(denyDeep: boolean, allowlist: string[], command: string) {
		writeConfig({
			version: 4,
			defaults: { decision: "ask", unanalyzable: "ask" },
			allow_auto_approve: true,
			deny_deep_commands: denyDeep,
			deep_command_allowlist: allowlist,
			paths: [
				{ id: "sbx", path: [workspace, join(workspace, "**")], level: "delete" },
				{ id: "machine", path: "*", level: "read_only" },
			],
		});
		return new PermissionGuard({ workspaceRoot: workspace, home, env }).evaluate({
			toolName: "run_commands",
			input: { command },
		}).result;
	}

	test("关着开关：deep 程序照常走档位（allowlist 是空也没关系）", () => {
		expect(runWith(false, [], "make release").decision).toBe("allow");
	});

	test("开了开关 + allowlist 空：npm/bun/make/pip… 全 deny deep-command", () => {
		for (const command of [
			"make release",
			"npm run build",
			"npm install",
			"bun test x",
			"pip install requests",
		]) {
			const result = runWith(true, [], command);
			expect({ command, decision: result.decision, rule: result.ruleId }).toEqual({
				command,
				decision: "deny",
				rule: "deep-command",
			});
		}
	});

	test("python 不在 DEEP_PROGRAMS 里：allowlist 为空也能跑（只看档位）", () => {
		const result = runWith(true, [], "python3 deep_foo.py");
		expect(result.decision).toBe("allow");
		expect(result.ruleId).not.toBe("deep-command");
	});

	test("把 bun/npm 加进 allowlist 才放行；没加的仍 deny", () => {
		expect(runWith(true, ["bun", "npm"], "bun test x").decision).toBe("allow");
		expect(runWith(true, ["bun", "npm"], "npm run build").decision).toBe("allow");
		expect(runWith(true, ["bun", "npm"], "pip install requests").decision).toBe("deny");
	});
});
