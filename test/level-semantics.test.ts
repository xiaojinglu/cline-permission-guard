/**
 * 档位语义回归：「path - 档位 - command」是**配对**判定的。
 *
 * 覆盖四个场景：
 *   1. import 别名（`import os as o` / `const f = require("fs")`）能被识别成对应 API；
 *   2. write_no_delete 只禁「文件消失」（rm/mv/unlink/rename），不禁「内容消失」
 *      （truncate / 覆盖写 / `>` 重定向）；
 *   3. 一个脚本同时碰 write_no_delete 与 delete 路径时，**按行 / 按它提到的路径**判，
 *      不是整份文件套最严档位；
 *   4. 一条命令带多个不同档位的路径时，按路径逐个配对（`rm 只读/x 可删/y` 不再被放行）。
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PermissionGuard } from "../src/guard";
import { tempWorkspace, testEnv } from "./helpers";

const workspace = tempWorkspace("sem-ws-");
const WN = join(workspace, "wn"); // write_no_delete
const DL = join(workspace, "dl"); // delete
const RO = join(workspace, "ro"); // read_only
mkdirSync(join(workspace, ".cline"), { recursive: true });
for (const dir of [WN, DL, RO]) {
	mkdirSync(dir, { recursive: true });
	writeFileSync(join(dir, "a.txt"), "a", "utf8");
	writeFileSync(join(dir, "b.txt"), "b", "utf8");
}

const env = { ...testEnv, HOME: workspace } as Record<string, string | undefined>;

const POLICY = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [
		{ id: "wn", path: `${WN}/**`, level: "write_no_delete" },
		{ id: "dl", path: `${DL}/**`, level: "delete" },
		{ id: "ro", path: `${RO}/**`, level: "read_only" },
		// 兜底给 write_no_delete：解释器 / 构建工具可用，写可、删不可
		{ id: "machine", path: "*", level: "write_no_delete" },
	],
};

const POLICY_FILE = join(workspace, ".cline/permission-policy.json");
writeFileSync(POLICY_FILE, JSON.stringify(POLICY), "utf8");

function evaluate(toolName: string, input: unknown) {
	const guard = new PermissionGuard({
		workspaceRoot: workspace,
		home: workspace,
		env,
		configPaths: [{ path: POLICY_FILE, sourceRank: 100 }],
	});
	return guard.evaluate({ toolName, input, cwd: workspace }).result;
}

function script(name: string, body: string): string {
	const file = join(workspace, name);
	writeFileSync(file, body, "utf8");
	return name;
}

describe("① import 别名被识别", () => {
	test("python `import os as o` → `o.remove(p)` 判为删除（write_no_delete 拒）", () => {
		const name = script(
			"alias_os.py",
			[
				"import os as o",
				`p = "${join(WN, "a.txt")}"`,
				"o.remove(p)",
				"",
			].join("\n"),
		);
		const result = evaluate("run_commands", `python3 ${name}`);
		expect(result.decision).toBe("deny");
		expect(result.reason ?? "").toContain("remove");
	});

	test("python `import os as o` → `o.truncate(p, 0)` 判为写（write_no_delete 放行）", () => {
		const name = script(
			"alias_trunc.py",
			[
				"import os as o",
				`p = "${join(WN, "a.txt")}"`,
				"o.truncate(p, 0)",
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `python3 ${name}`).decision).toBe("allow");
	});

	test("JS `const f = require(\"fs\")` / `import * as f from \"node:fs\"` 同样识别", () => {
		const cjs = script(
			"alias_fs.cjs",
			[
				'const f = require("fs");',
				`f.unlinkSync("${join(WN, "a.txt")}");`,
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `node ${cjs}`).decision).toBe("deny");

		const esm = script(
			"alias_fs.mjs",
			[
				'import * as f from "node:fs";',
				`f.rmSync("${join(WN, "a.txt")}");`,
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `node ${esm}`).decision).toBe("deny");
	});
});

describe("② write_no_delete：禁「文件消失」，不禁「内容消失」", () => {
	test("truncate / 覆盖写 / `>` 重定向放行", () => {
		for (const command of [
			`truncate -s 0 ${WN}/a.txt`,
			`echo x > ${WN}/a.txt`,
			`tee ${WN}/a.txt < /dev/null`,
		]) {
			expect(evaluate("run_commands", command).decision).toBe("allow");
		}
	});

	test("python `os.truncate` / `open(...,'w')` 放行；`os.remove` / `os.rename` 拒", () => {
		const trunc = script(
			"trunc_ok.py",
			[
				"import os",
				`os.truncate("${join(WN, "a.txt")}", 0)`,
				`open("${join(WN, "b.txt")}", "w").write("x")`,
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `python3 ${trunc}`).decision).toBe("allow");

		for (const body of [
			`import os\nos.remove("${join(WN, "a.txt")}")\n`,
			`import os\nos.rename("${join(WN, "a.txt")}", "${join(WN, "c.txt")}")\n`,
		]) {
			const name = script(`rm_${body.length}.py`, body);
			expect(evaluate("run_commands", `python3 ${name}`).decision).toBe("deny");
		}
	});

	test("node `fs.truncateSync` 放行；`fs.unlinkSync` / `fs.renameSync` 拒", () => {
		const trunc = script(
			"trunc_ok.cjs",
			[
				'const fs = require("fs");',
				`fs.truncateSync("${join(WN, "a.txt")}", 0);`,
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `node ${trunc}`).decision).toBe("allow");

		for (const call of ["unlinkSync", "renameSync"]) {
			const args =
				call === "renameSync"
					? `"${join(WN, "a.txt")}", "${join(WN, "c.txt")}"`
					: `"${join(WN, "a.txt")}"`;
			const name = script(
				`${call}.cjs`,
				`const fs = require("fs");\nfs.${call}(${args});\n`,
			);
			expect(evaluate("run_commands", `node ${name}`).decision).toBe("deny");
		}
	});

	test("shell rm / mv 仍拒", () => {
		for (const command of [
			`rm -f ${WN}/a.txt`,
			`mv ${WN}/a.txt ${WN}/c.txt`,
			`unlink ${WN}/a.txt`,
		]) {
			expect(evaluate("run_commands", command).decision).toBe("deny");
		}
	});
});

describe("③ 一个脚本跨多档位：按行 / 按它提到的路径判", () => {
	test("wn 写 + dl 删 → 放行（每行各按自己的路径档位）", () => {
		const name = script(
			"mixed.py",
			[
				"import os",
				`open("${join(WN, "a.txt")}", "w").write("x")`,
				`os.remove("${join(DL, "b.txt")}")`,
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `python3 ${name}`).decision).toBe("allow");
	});

	test("wn 删 + dl 写 → 拒（wn 那行按 write_no_delete）", () => {
		const name = script(
			"mixed2.py",
			[
				"import os",
				`os.remove("${join(WN, "a.txt")}")`,
				`open("${join(DL, "b.txt")}", "w").write("x")`,
				"",
			].join("\n"),
		);
		const result = evaluate("run_commands", `python3 ${name}`);
		expect(result.decision).toBe("deny");
	});

	test("变量绑定：`p = \"<dl 路径>\"` 后 `os.remove(p)` 一样按 dl 判", () => {
		const name = script(
			"mixed_var.py",
			[
				"import os",
				`p = "${join(DL, "b.txt")}"`,
				"os.remove(p)",
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `python3 ${name}`).decision).toBe("allow");
	});

	test("没有路径字面量的删除仍按最严档位兜底（wn 在 play → 拒）", () => {
		const name = script(
			"dynamic_del.py",
			[
				"import os, sys",
				`open("${join(WN, "a.txt")}", "w").write("x")`,
				"os.remove(sys.argv[1])",
				"",
			].join("\n"),
		);
		expect(evaluate("run_commands", `python3 ${name}`).decision).toBe("deny");
	});
});

describe("④ 一条命令多个不同档位路径：逐个配对", () => {
	test("`rm 只读/x 可删/y` → 拒（不再被 delete 组整条放行）", () => {
		expect(
			evaluate("run_commands", `rm -f ${RO}/a.txt ${DL}/b.txt`).decision,
		).toBe("deny");
	});

	test("`rm wn/x dl/y` → 拒（wn 里文件消失）", () => {
		expect(
			evaluate("run_commands", `rm -f ${WN}/a.txt ${DL}/b.txt`).decision,
		).toBe("deny");
	});

	test("`cp dl/a wn/b`（读 dl + 写 wn）→ 放行", () => {
		expect(
			evaluate("run_commands", `cp ${DL}/a.txt ${WN}/b.txt`).decision,
		).toBe("allow");
	});

	test("`cat wn/a dl/b`（两边都可读）→ 放行", () => {
		expect(
			evaluate("run_commands", `cat ${WN}/a.txt ${DL}/b.txt`).decision,
		).toBe("allow");
	});
});

/**
 * 用户场景原样：配置里 path1=read_only、path2=delete，同一份代码里
 * 对 path1 做 read、对 path2 做 delete → 整体应 **allow**（按行各配各的档位）。
 */
describe("⑤ p1=read_only + p2=delete：读 p1 + 删 p2 → allow", () => {
	const ws = tempWorkspace("q3-ws-");
	const P1 = join(ws, "p1");
	const P2 = join(ws, "p2");
	const policy = {
		version: 4,
		defaults: { decision: "ask", unanalyzable: "ask" },
		allow_auto_approve: true,
		paths: [
			{ id: "p1", path: `${P1}/**`, level: "read_only" },
			{ id: "p2", path: `${P2}/**`, level: "delete" },
			{ id: "ws", path: `${ws}/**`, level: "write_no_delete" },
			// 解释器 / 构建工具可跑（兜底组，见 README「兜底组必须有」）
			{ id: "machine", path: "*", level: "write_no_delete" },
		],
	};
	const policyFile = join(ws, ".cline/permission-policy.json");
	mkdirSync(P1, { recursive: true });
	mkdirSync(P2, { recursive: true });
	mkdirSync(join(ws, ".cline"), { recursive: true });
	writeFileSync(join(P1, "a.txt"), "a", "utf8");
	writeFileSync(join(P2, "b.txt"), "b", "utf8");
	writeFileSync(policyFile, JSON.stringify(policy), "utf8");

	function run(toolName: string, input: unknown) {
		const guard = new PermissionGuard({
			workspaceRoot: ws,
			home: ws,
			env,
			configPaths: [{ path: policyFile, sourceRank: 100 }],
		});
		return guard.evaluate({ toolName, input, cwd: ws }).result;
	}

	test("python 字面量 / python 变量 / node 三种写法都 allow", () => {
		const bodies: Array<[string, string]> = [
			[
				"lit.py",
				`import os\nprint(open("${join(P1, "a.txt")}").read())\nos.remove("${join(P2, "b.txt")}")\n`,
			],
			[
				"var.py",
				`import os\nx = "${join(P1, "a.txt")}"\ny = "${join(P2, "b.txt")}"\nprint(open(x).read())\nos.remove(y)\n`,
			],
			[
				"lit.mjs",
				`import fs from "node:fs";\nconsole.log(fs.readFileSync("${join(P1, "a.txt")}", "utf8"));\nfs.unlinkSync("${join(P2, "b.txt")}");\n`,
			],
		];
		for (const [name, body] of bodies) {
			writeFileSync(join(ws, name), body, "utf8");
			const command = name.endsWith(".py") ? `python3 ${name}` : `node ${name}`;
			expect({ name, decision: run("run_commands", command).decision }).toEqual({
				name,
				decision: "allow",
			});
		}
	});

	test("反向（删 p1 + 写 p2）→ deny", () => {
		writeFileSync(
			join(ws, "rev.py"),
			`import os\nos.remove("${join(P1, "a.txt")}")\nopen("${join(P2, "b.txt")}", "w").write("x")\n`,
			"utf8",
		);
		const result = run("run_commands", "python3 rev.py");
		expect(result.decision).toBe("deny");
		expect(result.reason ?? "").toContain("remove");
	});

	test("没有 `path:\"*\"` 兜底组时：`python3 裸脚本名` 靠 cwd 兜底命中 ws 组 → allow", () => {
		// 相对裸脚本名不产生 argv 路径，但命令没有路径参数时会用 **cwd** 兜底当路径主体；
		// cwd=ws 在 ws/** 组内（write_no_delete，允许 python3）→ allow。
		// （若 cwd 也不在任何组里，才落 defaults.decision。）
		const noCatchAll = {
			...policy,
			paths: policy.paths.filter((entry) => entry.id !== "machine"),
		};
		writeFileSync(
			join(ws, "lit.py"),
			`import os
print(open("${join(P1, "a.txt")}").read())
os.remove("${join(P2, "b.txt")}")
`,
			"utf8",
		);
		const file = join(ws, "qa-policy.json");
		writeFileSync(file, JSON.stringify(noCatchAll), "utf8");
		const guard = new PermissionGuard({
			workspaceRoot: ws,
			home: ws,
			env,
			configPaths: [{ path: file, sourceRank: 100 }],
		});
		const result = guard.evaluate({
			toolName: "run_commands",
			input: "python3 lit.py",
			cwd: ws,
		}).result;
		expect(result.decision).toBe("allow");

		// cwd 不在任何组里（且没有兜底组）→ 落 defaults=ask
		const guard2 = new PermissionGuard({
			workspaceRoot: ws,
			home: ws,
			env,
			configPaths: [{ path: file, sourceRank: 100 }],
		});
		// 用不带脚本的 `ls` 演示：cwd 不在任何组 + 无兜底组 → defaults=ask
		const outside = guard2.evaluate({
			toolName: "run_commands",
			input: "ls -la",
			cwd: "/definitely-not-in-any-group",
		}).result;
		expect(outside.decision).toBe("ask");
	});
});

/**
 * ⑥ 把「可删目录」当 sandbox（同时是 workspace）：常见操作零弹窗/全 allow；
 *    沙盒外的路径、opaque 构造、list 外命令仍然拦。
 */
describe("⑥ delete 目录当 sandbox（= workspace）", () => {
	const sbx = tempWorkspace("sbx-ws-");
	const home = tempWorkspace("sbx-home-");
	mkdirSync(join(sbx, ".cline"), { recursive: true });
	mkdirSync(join(home, ".ssh"), { recursive: true });
	writeFileSync(join(home, ".ssh/id_rsa"), "KEY", "utf8");
	writeFileSync(join(sbx, "a.txt"), "a", "utf8");
	writeFileSync(join(sbx, "foo.py"), "print(1)\n", "utf8");
	writeFileSync(join(sbx, "foo.test.ts"), "export {};\n", "utf8");
	writeFileSync(join(sbx, "s.sh"), "echo hi\n", "utf8");
	const policyFile = join(sbx, ".cline/permission-policy.json");
	writeFileSync(
		policyFile,
		JSON.stringify({
			version: 4,
			defaults: { decision: "ask", unanalyzable: "ask" },
			allow_auto_approve: true,
			paths: [
				{ id: "secret", path: `${home}/.ssh/**`, level: "no_read" },
				{ id: "sandbox", path: [sbx, `${sbx}/**`], level: "delete" },
				{ id: "machine", path: "*", level: "read_only" },
			],
		}),
		"utf8",
	);
	const sbxEnv = { ...testEnv, HOME: home } as Record<string, string | undefined>;

	function run(command: string) {
		const guard = new PermissionGuard({
			workspaceRoot: sbx,
			home,
			env: sbxEnv,
			configPaths: [{ path: policyFile, sourceRank: 100 }],
		});
		return guard.evaluate({ toolName: "run_commands", input: { command }, cwd: sbx }).result;
	}

	test("沙盒内：文件操作 / 解释器 / 测试 / 包管理 / git 写 全部 allow", () => {
		for (const command of [
			"ls -la",
			"cat a.txt",
			"echo x > a.txt",
			"rm -f a.txt",
			"mv a.txt b.txt",
			"cp a.txt b.txt",
			"mkdir d",
			"chmod 644 a.txt",
			"tar -cf o.tar a.txt",
			"python3 foo.py",
			"node foo.test.ts",
			"sh s.sh",
			"bun test foo.test.ts",
			"npm install",
			"git status",
			"git add .",
		]) {
			expect({ command, decision: run(command).decision }).toEqual({
				command,
				decision: "allow",
			});
		}
	});

	test("沙盒外 / opaque / 未列命令仍拦", () => {
		for (const command of [
			`cat ${home}/.ssh/id_rsa`,
			`rm -f ${home}/.ssh/id_rsa`,
			"python3 -c 'print(1)'",
			"curl https://example.com",
		]) {
			expect({ command, decision: run(command).decision }).toEqual({
				command,
				decision: "deny",
			});
		}
	});

	test("沙盒外路径被带进命令时，那份按沙盒外规则判（配对）", () => {
		expect(run(`cp a.txt ${home}/x.txt`).decision).toBe("deny");
		expect(run(`cp ${home}/.ssh/id_rsa ./leak`).decision).toBe("deny");
	});
});

/**
 * ⑦ 重命名 / 移动 = 「让文件消失」→ 需要 delete 档。
 *    命令、git mv、apply_patch(Move to)、各语言 API 都算 delete。
 */
describe("⑦ 重命名/移动算 delete 权限", () => {
	test("shell mv / git mv：wn 拒、dl 放行", () => {
		expect(evaluate("run_commands", `mv ${WN}/a.txt ${WN}/b.txt`).decision).toBe("deny");
		expect(evaluate("run_commands", `mv ${DL}/b.txt ${DL}/c.txt`).decision).toBe("allow");
		expect(evaluate("run_commands", "git mv wn/a.txt wn/b.txt").decision).toBe("deny");
	});

	test("apply_patch 的 Move to：wn 拒（patch-needs-delete-level）、dl 放行", () => {
		const move = (from: string, to: string) =>
			evaluate("apply_patch", {
				input: `*** Begin Patch\n*** Update File: ${from}\n*** Move to: ${to}\n*** End Patch`,
			}).decision;
		expect(move(join(WN, "a.txt"), join(WN, "z.txt"))).toBe("deny");
		expect(move(join(DL, "b.txt"), join(DL, "z.txt"))).toBe("allow");
	});

	test("脚本 API：python os.rename/os.renames、node fs.renameSync、java File.renameTo/Files.move 都按 delete 判", () => {
		const bodies: Array<[string, string, string]> = [
			["rn1.py", `import os\nos.rename("${join(WN, "a.txt")}", "${join(WN, "b.txt")}")\n`, "python3"],
			["rn2.py", `import os\nos.renames("${join(WN, "a.txt")}", "${join(WN, "b.txt")}")\n`, "python3"],
			["rn.mjs", `import fs from "node:fs";\nfs.renameSync("${join(WN, "a.txt")}", "${join(WN, "b.txt")}");\n`, "node"],
			["RnTo.java", `import java.io.File;\nclass RnTo { void f(){ new File("${join(WN, "a.txt")}").renameTo(new File("${join(WN, "b.txt")}")); } }\n`, "java"],
			["RnMv.java", `import java.nio.file.*;\nclass RnMv { void f() throws Exception { Files.move(Path.of("${join(WN, "a.txt")}"), Path.of("${join(WN, "b.txt")}")); } }\n`, "java"],
		];
		for (const [name, body, runner] of bodies) {
			writeFileSync(join(workspace, name), body, "utf8");
			const result = evaluate("run_commands", `${runner} ${name}`);
			expect({ name, decision: result.decision }).toEqual({ name, decision: "deny" });
		}
	});
});

/**
 * ⑧ read_only 档不放解释器（python/node/...）→ 想写脚本读文件怎么办：
 *    “执行体”（脚本所在目录）决定能不能跑解释器；“被读写的数据”各自按自己的档位判。
 */
describe("⑧ read_only 档不跑解释器：脚本放可写/沙盒目录即可读只读文件", () => {
	test("脚本在 delete 档目录（DL）里读 RO 的文件 → allow；写 RO → deny", () => {
		writeFileSync(
			join(DL, "read_ro.py"),
			`print(open("${join(RO, "a.txt")}").read())\n`,
			"utf8",
		);
		writeFileSync(
			join(DL, "write_ro.py"),
			`open("${join(RO, "a.txt")}", "w").write("x")\n`,
			"utf8",
		);
		expect(evaluate("run_commands", `cd ${DL} && python3 read_ro.py`).decision).toBe("allow");
		const write = evaluate("run_commands", `cd ${DL} && python3 write_ro.py`);
		expect(write.decision).toBe("deny");
		expect(write.reason ?? "").toContain("read_only");
	});

	test("cwd 在 RO 也行：只要脚本文件本身在可写档（绝对路径）", () => {
		expect(
			evaluate("run_commands", `python3 ${join(DL, "read_ro.py")}`).decision,
		).toBe("allow");
	});

	test("脚本自己落在 read_only 目录里 → 拒（read_only 不放解释器）", () => {
		writeFileSync(
			join(RO, "local.py"),
			`print(open("${join(RO, "a.txt")}").read())\n`,
			"utf8",
		);
		const result = evaluate("run_commands", `cd ${RO} && python3 local.py`);
		expect(result.decision).toBe("deny");
		// 命令级拦在 ro 组自己的 shell 白名单（ruleId 以 ro.shell 开头，说明是 ro 档在管）
		expect(result.ruleId ?? "").toMatch(/^ro\.shell/);
		expect(result.perSubject?.[0]?.subject?.program).toBe("python3");
	});
});

/**
 * ⑨ ask_approve：path 组显式写 "ask_approve": true 时，该组的 deny 降级为 ask
 *    （权限升级的口子，默认不开 = deny）。
 */
describe("⑨ ask_approve：path 组的 deny 降级为 ask（默认仍是 deny）", () => {
	const AWN = join(workspace, "awn"); // write_no_delete + ask_approve
	const ARO = join(workspace, "aro"); // read_only + ask_approve
	const ADL = join(workspace, "adl"); // delete（对照）
	const CUST = join(workspace, "cust"); // custom + ask_approve
	const ASK_POLICY_FILE = join(workspace, ".cline/ask-policy.json");
	for (const dir of [AWN, ARO, ADL, CUST]) {
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "a.txt"), "a", "utf8");
	}
	writeFileSync(join(workspace, "ask-root.txt"), "r", "utf8");
	writeFileSync(
		join(ARO, "local.py"),
		`print(open("${join(ARO, "a.txt")}").read())\n`,
		"utf8",
	);

	const ASK_POLICY = {
		version: 4,
		defaults: { decision: "allow", unanalyzable: "ask" },
		allow_auto_approve: true,
		paths: [
			{ id: "awn", path: [`${AWN}`, `${AWN}/**`], level: "write_no_delete", ask_approve: true },
			{ id: "aro", path: [`${ARO}`, `${ARO}/**`], level: "read_only", ask_approve: true },
			{ id: "adl", path: [`${ADL}/**`], level: "delete" },
			{
				id: "cust",
				path: [`${CUST}/**`],
				level: "custom",
				ask_approve: true,
				shell_commands: [{ match: "*", decision: "deny" }],
				cline_tools: [{ match: "*", decision: "deny" }],
			},
			{ id: "machine", path: "*", level: "write_no_delete" },
		],
	};

	function evaluateAsk(
		toolName: string,
		input: unknown,
		cwd: string = workspace,
		extra: Record<string, unknown> = {},
	) {
		writeFileSync(
			ASK_POLICY_FILE,
			JSON.stringify({ ...ASK_POLICY, ...extra }),
			"utf8",
		);
		const guard = new PermissionGuard({
			workspaceRoot: workspace,
			home: workspace,
			env,
			configPaths: [{ path: ASK_POLICY_FILE, sourceRank: 100 }],
		});
		return guard.evaluate({ toolName, input, cwd }).result;
	}

	test("符合权限照旧 allow；没写 ask_approve 的组删仍 deny（默认不变）", () => {
		expect(
			evaluateAsk("editor", { path: join(AWN, "a.txt"), new_text: "x" }).decision,
		).toBe("allow");
		expect(
			evaluateAsk("read_files", { files: [{ path: join(AWN, "a.txt") }] }).decision,
		).toBe("allow");
		expect(evaluateAsk("run_commands", `rm ${join(ADL, "a.txt")}`).decision).toBe(
			"allow",
		);
		// machine（write_no_delete，无 ask_approve）：删 → 仍 deny
		const rm = evaluateAsk("run_commands", `rm ${join(workspace, "ask-root.txt")}`);
		expect(rm.decision).toBe("deny");
		expect(rm.ruleId ?? "").toMatch(/^machine\.shell/);
	});

	test("write_no_delete + ask_approve：rm/mv 变 ask，写仍 allow", () => {
		const rm = evaluateAsk("run_commands", `rm ${join(AWN, "a.txt")}`);
		expect(rm.decision).toBe("ask");
		expect(rm.ruleId).toBe("awn.shell[1]");
		const mv = evaluateAsk(
			"run_commands",
			`mv ${join(AWN, "a.txt")} ${join(AWN, "b.txt")}`,
		);
		expect(mv.decision).toBe("ask");
	});

	test("apply_patch Delete/Move：ask_approve 组 → ask；普通 write_no_delete 组 → deny", () => {
		const patch = (body: string) =>
			evaluateAsk("apply_patch", {
				input: `*** Begin Patch\n${body}\n*** End Patch`,
			});
		const del = patch(`*** Delete File: ${join(AWN, "a.txt")}`);
		expect(del.decision).toBe("ask");
		expect(del.ruleId).toBe("patch-needs-delete-level");
		const move = patch(
			`*** Update File: ${join(AWN, "a.txt")}\n*** Move to: ${join(AWN, "m.txt")}`,
		);
		expect(move.decision).toBe("ask");
		const plain = patch(`*** Delete File: ${join(workspace, "ask-root.txt")}`);
		expect(plain.decision).toBe("deny");
	});

	test("脚本 API 违规 → ask（os.remove awn 文件）；写 awn → allow", () => {
		writeFileSync(
			join(workspace, "ask_del_awn.py"),
			`import os\nos.remove("${join(AWN, "a.txt")}")\n`,
			"utf8",
		);
		writeFileSync(
			join(workspace, "ask_write_awn.py"),
			`open("${join(AWN, "a.txt")}", "w").write("x")\n`,
			"utf8",
		);
		const del = evaluateAsk("run_commands", "python3 ask_del_awn.py");
		expect(del.decision).toBe("ask");
		expect(del.ruleId ?? "").toMatch(/\.api$/);
		expect(evaluateAsk("run_commands", "python3 ask_write_awn.py").decision).toBe(
			"allow",
		);
	});

	test("opaque（python -c）在 ask_approve 组内 → ask（I3 的显式出口）", () => {
		const result = evaluateAsk("run_commands", "python3 -c 'print(1)'", AWN);
		expect(result.decision).toBe("ask");
		expect(result.reason ?? "").toContain("ask_approve");
	});

	test("read_only + ask_approve：解释器 / 写操作被拒时变 ask", () => {
		const py = evaluateAsk("run_commands", "python3 local.py", ARO);
		expect(py.decision).toBe("ask");
		expect(py.ruleId).toBe("aro.shell[1]");
		expect(
			evaluateAsk("editor", { path: join(ARO, "a.txt"), new_text: "x" }).decision,
		).toBe("ask");
	});

	test("mixed：ask_approve 组 + 没开的组同时命中 → 仍 deny（ask 不能穿透别的组）", () => {
		const result = evaluateAsk(
			"run_commands",
			`rm ${join(AWN, "a.txt")} ${join(workspace, "ask-root.txt")}`,
		);
		expect(result.decision).toBe("deny");
	});

	test("custom 组 + ask_approve：它的 deny 条目变 ask", () => {
		expect(
			evaluateAsk("run_commands", `cat ${join(CUST, "a.txt")}`).decision,
		).toBe("ask");
		expect(
			evaluateAsk("editor", { path: join(CUST, "x.txt"), new_text: "x" }).decision,
		).toBe("ask");
	});

	test("deep-command（全局开关拒）在 ask_approve 组内 → ask；普通组 → deny", () => {
		const extra = { deny_deep_commands: true };
		const inAsk = evaluateAsk("run_commands", "npm install", AWN, extra);
		expect(inAsk.decision).toBe("ask");
		expect(inAsk.ruleId).toBe("deep-command");
		const outside = evaluateAsk("run_commands", "npm install", workspace, extra);
		expect(outside.decision).toBe("deny");
	});

	test("askApprove 标记：ask_approve 降级出来的 ask 才带（plugin/hook 据此弹原生确认框）", () => {
		expect(evaluateAsk("run_commands", `rm ${join(AWN, "a.txt")}`).askApprove).toBe(true);
		expect(
			evaluateAsk("run_commands", "python3 -c 'print(1)'", AWN).askApprove,
		).toBe(true);
		expect(
			evaluateAsk("apply_patch", {
				input: `*** Begin Patch\n*** Delete File: ${join(AWN, "a.txt")}\n*** End Patch`,
			}).askApprove,
		).toBe(true);
		// 普通 ask（defaults 兜底）不是 ask_approve → 不带标记（仍走宿主审批）
		const plain = evaluateAsk("ask_question", { question: "q" }, workspace, {
			defaults: { decision: "ask", unanalyzable: "ask" },
		});
		expect(plain.decision).toBe("ask");
		expect(plain.askApprove).toBeUndefined();
		// deny / allow 不带
		const denied = evaluateAsk(
			"run_commands",
			`rm ${join(AWN, "a.txt")} ${join(workspace, "ask-root.txt")}`,
		);
		expect(denied.decision).toBe("deny");
		expect(denied.askApprove).toBeUndefined();
		expect(
			evaluateAsk("run_commands", `cat ${join(AWN, "a.txt")}`).askApprove,
		).toBeUndefined();
	});
});

/**
 * ⑩ make / Makefile：`make clean` 的 recipe 也按档位 / ask_approve 判（不再绕过）。
 *   只查被请求 target 的 recipe（默认目标 / 依赖递归）；`-n` 不查；`$(VAR)` 归因不到
 *   路径时按命令主体命中的档位判；`$(shell …)` 仍按 opaque / 删除判。
 */
describe("⑩ make / Makefile：recipe 里的删除按档位 / ask_approve 判", () => {
	const PROJ = join(workspace, "mk-proj");
	const MK_VICTIM = join(workspace, "mk-victim"); // write_no_delete + ask_approve
	const MK_CTRL = join(workspace, "mk-ctrl"); // write_no_delete（对照）
	const MK_DEL = join(workspace, "mk-del"); // delete
	const MK_DELP = join(workspace, "mk-delproj"); // delete 档项目目录
	for (const dir of [PROJ, MK_VICTIM, MK_CTRL, MK_DEL, MK_DELP]) {
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "data.txt"), "x", "utf8");
	}
	writeFileSync(
		join(PROJ, "Makefile"),
		[
			"build:",
			"	echo building",
			"",
			"clean-victim:",
			`	rm -rf ${MK_VICTIM}/data.txt`,
			"",
			"clean-ctrl:",
			`	rm -rf ${MK_CTRL}/data.txt`,
			"",
			"clean-del:",
			`	rm -rf ${MK_DEL}/data.txt`,
			"",
			"trunc-victim:",
			`	truncate -s 0 ${MK_VICTIM}/data.txt`,
			"",
			"var-rm:",
			"	rm -rf $(BUILD_DIR)",
			"",
			"shell-fn:",
			`	echo $(shell rm -rf ${MK_VICTIM}/data.txt)`,
			"",
		].join("\n"),
		"utf8",
	);
	writeFileSync(
		join(MK_DELP, "Makefile"),
		"clean:\n\trm -rf $(BUILD_DIR)/out\n",
		"utf8",
	);
	const MK_POLICY_FILE = join(workspace, ".cline/make-policy.json");
	function evaluateMake(command: string, cwd: string = workspace) {
		writeFileSync(
			MK_POLICY_FILE,
			JSON.stringify({
				version: 4,
				defaults: { decision: "allow", unanalyzable: "ask" },
				allow_auto_approve: true,
				paths: [
					{ id: "mk-victim", path: [`${MK_VICTIM}`, `${MK_VICTIM}/**`], level: "write_no_delete", ask_approve: true },
					{ id: "mk-ctrl", path: [`${MK_CTRL}`, `${MK_CTRL}/**`], level: "write_no_delete" },
					{ id: "mk-del", path: [`${MK_DEL}`, `${MK_DEL}/**`], level: "delete" },
					{ id: "mk-delproj", path: [`${MK_DELP}`, `${MK_DELP}/**`], level: "delete" },
					{ id: "machine", path: "*", level: "write_no_delete" },
				],
			}),
			"utf8",
		);
		const guard = new PermissionGuard({
			workspaceRoot: workspace,
			home: workspace,
			env,
			configPaths: [{ path: MK_POLICY_FILE, sourceRank: 100 }],
		});
		return guard.evaluate({ toolName: "run_commands", input: { command }, cwd }).result;
	}

	test("make clean 删 ask_approve 组文件 → ask（cd / -C / -f 三种姿势）", () => {
		for (const command of [
			`cd ${PROJ} && make clean-victim`,
			`make -C ${PROJ} clean-victim`,
			`make -f ${join(PROJ, "Makefile")} clean-victim`,
		]) {
			const result = evaluateMake(command);
			expect({ command, decision: result.decision }).toEqual({ command, decision: "ask" });
			expect(result.ruleId).toBe("write_no_delete.api");
			expect(result.askApprove).toBe(true);
		}
	});

	test("对照：没开 ask_approve 的组 → deny；delete 档目标 → allow；truncate 归写 → allow", () => {
		const ctrl = evaluateMake(`make -C ${PROJ} clean-ctrl`);
		expect(ctrl.decision).toBe("deny");
		expect(ctrl.ruleId).toBe("write_no_delete.api");
		expect(evaluateMake(`make -C ${PROJ} clean-del`).decision).toBe("allow");
		expect(evaluateMake(`make -C ${PROJ} trunc-victim`).decision).toBe("allow");
	});

	test("只查被请求的 target：默认目标 build 不误伤；`-n` dry-run 不查", () => {
		expect(evaluateMake(`make -C ${PROJ}`).decision).toBe("allow");
		expect(evaluateMake(`make -C ${PROJ} build`).decision).toBe("allow");
		expect(evaluateMake(`make -C ${PROJ} -n clean-victim`).decision).toBe("allow");
	});

	test("$(VAR) 归因不到路径 → 按命令命中的档位判；$(shell …) 仍被拦（opaque/删除）", () => {
		const varRm = evaluateMake(`make -C ${PROJ} var-rm`);
		expect(varRm.decision).toBe("deny");
		expect(varRm.ruleId).toBe("write_no_delete.api");
		const shellFn = evaluateMake(`make -C ${PROJ} shell-fn`);
		expect(shellFn.decision).toBe("ask");
		expect(shellFn.ruleId).toBe("write_no_delete.api");
	});

	test("delete 档项目里 make clean（$(VAR) recipe）→ allow（按命令命中的档位，不掉 read_only 兜底）", () => {
		expect(evaluateMake("make clean", MK_DELP).decision).toBe("allow");
	});
});
