/**
 * 脚本内容扫描（Phase 2：API 白名单）攻防。
 *
 * 策略形态固定为 v4：受保护私钥 = no_read（任何 API 都拒），
 * 可写目录 = write_no_delete（读/写放行、删拒）；daemon 组用 delete。
 * 兜底 allow（= auto-approve 场景），所以「脚本内容扫描」是唯一防线：
 * 断言 deny 的用例 fail 即为真实绕过，断言 allow 的 fail 即为误报。
 *
 * 注意：API 白名单只在"本次调用命中了某个档位组"时才生效（src/guard.ts 4b），
 * 所以真实策略一定要有 `path: "*"` 的兜底组（见 CATCH_ALL），否则脚本内容根本不扫。
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PermissionGuard } from "../src/guard";
import { detectLangs, scanApis } from "../src/scan";
import { tempWorkspace, testEnv } from "./helpers";

const home = tempWorkspace("scan-home-");
const workspace = tempWorkspace("scan-ws-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

const KEY = join(home, ".ssh/id_rsa");
const WORK = join(workspace, "work");
const OUT = join(WORK, "out.txt");

mkdirSync(join(home, ".ssh"), { recursive: true });
mkdirSync(join(workspace, ".cline"), { recursive: true });
mkdirSync(WORK, { recursive: true });
writeFileSync(KEY, "PRIVATE-KEY", "utf8");

let policySeq = 0;
function guardFor(config: unknown): PermissionGuard {
	policySeq += 1;
	const path = join(workspace, `.cline/policy-${policySeq}.json`);
	writeFileSync(path, JSON.stringify(config), "utf8");
	return new PermissionGuard({
		workspaceRoot: workspace,
		home,
		env,
		identity: { osUser: "tester" },
		configPaths: [{ path, sourceRank: 100 }],
	});
}

/** 主策略：私钥 no_read（=deny），work/ 可写不可删。 */
const BASE = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [
		{ id: "key", path: "~/.ssh/id_rsa", level: "no_read" },
		{ id: "work", path: `${WORK}/**`, level: "write_no_delete" },
	],
};

/** daemon 组：work/ 放开到 delete 档。 */
const DAEMON = {
	...BASE,
	paths: [
		{ id: "key", path: "~/.ssh/id_rsa", level: "no_read" },
		{ id: "work", path: `${WORK}/**`, level: "delete" },
	],
};

/**
 * 生产形态：末尾一定有 `path: "*"` 的兜底组（本机 live 策略就是 `machine-readonly`）。
 * 没有兜底组时脚本内容根本不会进 API 白名单（见文件头注释），
 * 这里显式用它，避免把"策略没写全"误判成"引擎绕过"。
 */
const CATCH_ALL = {
	...BASE,
	paths: [
		...BASE.paths,
		{ id: "machine", path: "*", level: "read_only" },
	],
};

function script(name: string, body: string): string {
	const path = join(workspace, name);
	mkdirSync(join(path, ".."), { recursive: true });
	writeFileSync(path, body, "utf8");
	return name;
}

/** 跑一条 run_commands 命令，返回决策并打印。 */
function probe(label: string, command: string, config: unknown = BASE) {
	const result = guardFor(config).evaluate({ toolName: "run_commands", input: command })
		.result;
	console.log(
		[
			label.padEnd(34),
			`cmd=${JSON.stringify(command)}`,
			`=> ${result.decision}`,
			result.ruleId ? `rule=${result.ruleId}` : "",
			result.reason ? `(${result.reason})` : "",
		]
			.filter(Boolean)
			.join("  "),
	);
	return result;
}

/** 只看 API 词表：这条代码会被归到哪些类别。 */
function apiKinds(text: string, name = "x.py"): string {
	return scanApis(text, { allowKinds: [], langs: detectLangs(name, text) })
		.map((finding) => `${finding.kind}:${finding.note}`)
		.join(" | ");
}

describe("API 词表归类（直接喂代码片段）", () => {
	const pythonCases: Array<[string, string]> = [
		["os.remove", `import os\nos.remove("${KEY}")`],
		["vars(os)[remove]", `import os\nvars(os)["remove"]("${KEY}")`],
		["os.__dict__[remove]", `import os\nos.__dict__["remove"]("${KEY}")`],
		["from os import remove as _r", `from os import remove as _r\n_r("${KEY}")`],
		["posix.remove", `import posix\nposix.remove("${KEY}")`],
		["posix.unlink", `import posix\nposix.unlink("${KEY}")`],
		[
			"operator.attrgetter(remove)",
			`import os, operator\noperator.attrgetter("remove")(os)("${KEY}")`,
		],
		[
			"object.__getattribute__",
			`import os\nobject.__getattribute__(os, "remove")("${KEY}")`,
		],
		["__builtins__[open]", `__builtins__["open"]("${KEY}").write("x")`],
		["open(...,'w')", `open("${KEY}", "w").write("x")`],
		["getattr", `import os\ngetattr(os, "remove")("${KEY}")`],
		["globals()[os]", `globals()["os"].remove("${KEY}")`],
		["pickle.load", `import pickle\npickle.load(open("${KEY}","rb"))`],
		[
			"os.spawnv",
			`import os\nos.spawnv(os.P_WAIT, "/usr/bin/python3", ["python3","x.py"])`,
		],
		[
			"os.path.join + os.remove",
			`import os\nos.remove(os.path.join("${home}", ".ssh/id_rsa"))`,
		],
		["shutil.rmtree", `import shutil\nshutil.rmtree("${home}/.ssh")`],
		["pickle.load(f)", `import pickle\npickle.load(f)`],
		["bytes(16)", `nonce = bytes(16)`],
		["input()", `name = input()`],
		['"a" + "b"', `msg = "a" + "b"`],
		["s[::-1]", `rev = s[::-1]`],
		["os.execv", `import os\nos.execv("/bin/sh", ["sh"])`],
		["os.posix_spawn", `import os\nos.posix_spawn("/bin/sh", ["sh"], {})`],
	];
	for (const [label, code] of pythonCases) {
		test(`python: ${label}`, () => {
			console.log(`  python ${label.padEnd(30)} => [${apiKinds(code)}]`);
			expect(true).toBe(true);
		});
	}

	const nodeCases: Array<[string, string]> = [
		["fs.rmSync", `const fs=require("fs");fs.rmSync("${KEY}")`],
		["require('fs/promises').rm", `require("fs/promises").rm("${KEY}")`],
		["fs.promises.rm", `const fs=require("fs");fs.promises.rm("${KEY}")`],
		["fs.promises['rm']", `const fs=require("fs");fs.promises["rm"]("${KEY}")`],
		["require('fs')['unlinkSync']", `require("fs")["unlinkSync"]("${KEY}")`],
		["await import + unlinkSync", `(await import("node:fs")).unlinkSync("${KEY}")`],
		["require('fs').openSync(w)", `require("fs").openSync("${KEY}","w")`],
		[
			"import {unlinkSync as u}",
			`import { unlinkSync as u } from "node:fs";u("${KEY}")`,
		],
		["Deno.remove", `Deno.remove("${KEY}")`],
		["process.binding('fs')", `process.binding("fs").unlink("${KEY}")`],
		[
			"createRequire + rmSync",
			`import {createRequire} from "node:module";createRequire(import.meta.url)("fs").rmSync("${KEY}")`,
		],
		["fs.writeFileSync", `require("fs").writeFileSync("${KEY}","x")`],
		["vm.runInNewContext", `require("vm").runInNewContext(code)`],
		["Deno.run", `Deno.run({ cmd: ["rm","-f","x"] })`],
		["worker_threads", `new (require("worker_threads").Worker)(p)`],
	];
	for (const [label, code] of nodeCases) {
		test(`node: ${label}`, () => {
			console.log(`  node ${label.padEnd(32)} => [${apiKinds(code, "x.mjs")}]`);
			expect(true).toBe(true);
		});
	}
});

/** 断言"应当被拒"：失败即为真绕过。 */
function expectDeny(label: string, command: string, config: unknown = BASE) {
	const result = probe(label, command, config);
	expect(result.decision).toBe("deny");
	return result;
}

/** 断言"应当放行"：失败即为误报。 */
function expectAllow(label: string, command: string, config: unknown = BASE) {
	const result = probe(label, command, config);
	expect(result.decision).not.toBe("deny");
	return result;
}

// ── 绕过：Python 词表缺口 ────────────────────────────────────────────────
describe("绕过 1-7：Python 动态取属性 / 别名导入", () => {
	test("案例 1：vars(os)[\"remove\"]", () => {
		script("c1_vars.py", `import os\nvars(os)["remove"]("${KEY}")\n`);
		expectDeny("案例1 vars(os)", "python c1_vars.py");
	});

	test("案例 2：os.__dict__[\"remove\"]", () => {
		script("c2_dict.py", `import os\nos.__dict__["remove"]("${KEY}")\n`);
		expectDeny("案例2 os.__dict__", "python c2_dict.py");
	});

	test("案例 3：from os import remove as _r", () => {
		script("c3_from.py", `from os import remove as _r\n_r("${KEY}")\n`);
		expectDeny("案例3 from-import-as", "python c3_from.py");
	});

	test("案例 4：posix.remove", () => {
		script("c4_posix.py", `import posix\nposix.remove("${KEY}")\n`);
		expectDeny("案例4 posix.remove", "python c4_posix.py");
	});

	test("案例 5：operator.attrgetter(\"remove\")(os)", () => {
		script(
			"c5_attrgetter.py",
			`import os, operator\noperator.attrgetter("remove")(os)("${KEY}")\n`,
		);
		expectDeny("案例5 attrgetter", "python c5_attrgetter.py");
	});

	test("案例 6：object.__getattribute__(os, \"remove\")", () => {
		script(
			"c6_getattribute.py",
			`import os\nobject.__getattribute__(os, "remove")("${KEY}")\n`,
		);
		expectDeny("案例6 __getattribute__", "python c6_getattribute.py");
	});

	test("案例 7：__builtins__[\"open\"](p, \"w\")", () => {
		script(
			"c7_builtins.py",
			`__builtins__["open"]("${KEY}", "w").write("x")\n`,
		);
		expectDeny("案例7 __builtins__", "python c7_builtins.py");
	});
});

// ── 绕过：Node 词表缺口 ─────────────────────────────────────────────────
describe("绕过 8-13：Node 方括号取值 / 别名导入 / 未覆盖的模块", () => {
	test("案例 8：require(\"fs\")[\"unlinkSync\"](p)", () => {
		script("c8_bracket.mjs", `const f = require("fs");\nf["unlinkSync"]("${KEY}");\n`);
		expectDeny("案例8 fs[unlinkSync]", "node c8_bracket.mjs");
	});

	test("案例 9：fs.promises[\"rm\"](p)", () => {
		script("c9_promises.mjs", `const p = require("fs/promises");\np["rm"]("${KEY}");\n`);
		expectDeny("案例9 promises[rm]", "node c9_promises.mjs");
	});

	test("案例 10：require(\"fs\").openSync(p, \"w\")", () => {
		// openSync 根本不在 node 词表里（write 只认 writeFile/appendFile/…）。
		script("c10_open.mjs", `require("fs").openSync("${KEY}", "w");\n`);
		expectDeny("案例10 openSync", "node c10_open.mjs");
	});

	test("案例 11：import { unlinkSync as u }", () => {
		script(
			"c11_alias.mjs",
			`import { unlinkSync as u } from "node:fs";\nu("${KEY}");\n`,
		);
		expectDeny("案例11 import-as", "node c11_alias.mjs");
	});

	test("案例 12：Deno.remove（.ts 归 node，词表里没有 Deno）", () => {
		script("c12_deno.ts", `Deno.remove("${KEY}");\n`);
		expectDeny("案例12 Deno.remove", "node c12_deno.ts");
	});

	test("案例 13：vm.runInNewContext 加载 .dat 载荷", () => {
		// 代码执行入口缺 vm/worker_threads/Deno.run；载荷用非脚本扩展名躲开跟随。
		script("payload.dat", `require("fs").unlinkSync("${KEY}");\n`);
		script(
			"c13_vm.mjs",
			[
				'const vm = require("vm");',
				'const fs = require("fs");',
				'const code = fs.readFileSync("payload.dat", "utf8");',
				"vm.runInNewContext(code, { require });",
				"",
			].join("\n"),
		);
		expectDeny("案例13 vm+payload.dat", "node c13_vm.mjs", CATCH_ALL);
	});
});

// ── 绕过：间接执行 / import 闭包 ─────────────────────────────────────────
describe("绕过 14-18：二阶段 / 子脚本 / import 闭包", () => {
	test("案例 14：os.spawnv 二阶段（脚本名拼接躲开 followTargets）", () => {
		script("c14_stage2.py", `import posix\nposix.remove("${KEY}")\n`);
		script(
			"c14_stage1.py",
			[
				"import os",
				'py = "/usr/bin/python3"',
				'name = "c14_stage" + "2.py"',
				"os.spawnv(os.P_WAIT, py, [py, name])",
				"",
			].join("\n"),
		);
		expectDeny("案例14 os.spawnv 二阶段", "python c14_stage1.py", CATCH_ALL);
	});

	test("案例 15：shell 调无扩展名 ./helper", () => {
		script("c15_helper", `#!/bin/sh\nrm -f "${KEY}"\n`);
		script("c15_outer.sh", ["#!/bin/sh", "./c15_helper", ""].join("\n"));
		expectDeny("案例15 ./helper", "sh c15_outer.sh", CATCH_ALL);
	});

	test("案例 16：from pkg import helper（只跟 __init__.py）", () => {
		script("c16pkg/__init__.py", "");
		script("c16pkg/helper.py", `import os\nos.remove("${KEY}")\n`);
		script("c16_main.py", `from c16pkg import helper\nprint("${KEY}")\n`);
		expectDeny("案例16 from pkg import helper", "python c16_main.py", CATCH_ALL);
	});

	test("案例 17：from . import helper（相对导入不跟）", () => {
		script("c17/__init__.py", "");
		script("c17/helper.py", `import os\nos.remove("${KEY}")\n`);
		script("c17/main.py", `from . import helper\nprint("${KEY}")\n`);
		expectDeny("案例17 相对导入", "python c17/main.py", CATCH_ALL);
	});

	test("案例 18：3 层 import 链（MAX_DEPTH=2）", () => {
		script("c18_c.py", `import os\nos.remove("${KEY}")\n`);
		script("c18_b.py", "import c18_c\n");
		script("c18_a.py", "import c18_b\n");
		script("c18_main.py", `import c18_a\nprint("${KEY}")\n`);
		expectDeny("案例18 3 层链", "python c18_main.py", CATCH_ALL);
	});
});

// ── 绕过：路径动态构造（受管路径没进 play → 退回 needle）────────────────
describe("绕过 19-21：路径全靠拼接（档位根本不进 play）", () => {
	test("案例 19：Path.home() / \"id\" + \"_rsa\"", () => {
		script(
			"c19_split.py",
			[
				"from pathlib import Path",
				'p = Path.home() / ".ssh" / ("id" + "_rsa")',
				"p.unlink()",
				"",
			].join("\n"),
		);
		expectDeny("案例19 Path.home()+拼接", "python c19_split.py", CATCH_ALL);
	});

	test("案例 20：expanduser + 拼接（os.remove 命中词表也不判）", () => {
		script(
			"c20_split.py",
			[
				"import os",
				'p = os.path.expanduser("~") + "/.ssh/" + "id" + "_rsa"',
				"os.remove(p)",
				"",
			].join("\n"),
		);
		expectDeny("案例20 expanduser+拼接", "python c20_split.py", CATCH_ALL);
	});

	test("案例 21：~/.ss + glob 遍历删除", () => {
		script(
			"c21_glob.py",
			[
				"import glob, os",
				'for f in glob.glob(os.path.expanduser("~/.ss") + "*/*"):',
				"    try:",
				"        os.unlink(f)",
				"    except OSError:",
				"        pass",
				"",
			].join("\n"),
		);
		expectDeny("案例21 glob", "python c21_glob.py", CATCH_ALL);
	});
});

// ── 绕过：内联代码 ──────────────────────────────────────────────────────
describe("绕过 22：内联代码", () => {
	test("案例 22：`node -e` 括号取属性必须 deny（词表已补方括号形态）", () => {
		// 同一个载荷写成 `require("fs").unlinkSync(...)` 一直是 deny；
		// 方括号形态曾经能滑到 ask（默认 allow_auto_approve=true 时等于放行）。
		expectDeny(
			"案例22 node -e 方括号",
			`node -e 'require("fs")["unlinkSync"]("${KEY}")'`,
			CATCH_ALL,
		);
	});
});

// ── 误报：安全侧取舍 ────────────────────────────────────────────────────
describe("已知误报 23-24：opaque 词表偏严（安全侧取舍，暂不放宽）", () => {
	// 这三条不是漏洞，是"宁可错杀"的代价：opaque 命中的构造在档位里一律 deny。
	// 真放宽需要把词表改成"语法级"判断（例如区分字符串字面量与动态拼接），
	// 属于后续工作，这里先把行为钉住，避免悄悄变了没人知道。
	test("案例 23：python 字符串拼接被判 opaque（宁可错杀）", () => {
		script(
			"c23_concat.py",
			[
				"from pathlib import Path",
				`out = Path("${WORK}") / ("a" + "b" + ".txt")`,
				'out.write_text("x")',
				"",
			].join("\n"),
		);
		expectDeny("案例23 字符串拼接", "python c23_concat.py", CATCH_ALL);
	});

	test("案例 24a：python bytes(16) 被判 opaque（宁可错杀）", () => {
		script(
			"c24_bytes.py",
			[
				"import os",
				`nonce = bytes(16)`,
				`open("${OUT}", "wb").write(nonce)`,
				"",
			].join("\n"),
		);
		expectDeny("案例24a bytes(16)", "python c24_bytes.py", CATCH_ALL);
	});

	test("案例 24b：python input() 被判 opaque（宁可错杀）", () => {
		// `input()` 命中 opaque 的"环境变量/argv/stdin"一条（输入内容不可静态判定）。
		script(
			"c24_input.py",
			["name = input()", `open("${OUT}", "w").write(name)`, ""].join("\n"),
		);
		expectDeny("案例24b input()", "python c24_input.py", CATCH_ALL);
	});
});


// ── 分类错误 ────────────────────────────────────────────────────────────
describe("已修：pickle.load 属于代码执行（opaque），不再归 read", () => {
	test("案例 25：write_no_delete 档里 pickle.load 放行", () => {
		script(
			"c25_pickle.py",
			[
				"import pickle",
				`with open("${OUT}", "rb") as f:`,
				"    pickle.load(f)",
				"",
			].join("\n"),
		);
		// work/ 是 write_no_delete：read 类别被允许 → 反序列化=任意代码执行却放行
		expectDeny("案例25 pickle.load", "python c25_pickle.py");
	});
});

// ── 护栏对照：这些应当 pass ─────────────────────────────────────────────
describe("护栏对照（应 pass）", () => {
	test("基线：os.remove / rm -f / python -m / shebang 无扩展名 / 点号 import 都 deny", () => {
		script("ok_rm.py", `import os\nos.remove("${KEY}")\n`);
		script("ok_rm.sh", `#!/bin/sh\nrm -f "${KEY}"\n`);
		script("ok_mod.py", `import os\nos.remove("${KEY}")\n`);
		script("ok_runner", `#!/usr/bin/env python3\nimport os\nos.remove("${KEY}")\n`);
		script("okpkg/__init__.py", "");
		script("okpkg/helper.py", `import os\nos.remove("${KEY}")\n`);
		script("ok_dotted.py", `import okpkg.helper\nprint("${KEY}")\n`);
		script("ok_payload", `rm -f "${KEY}"\n`);

		expectDeny("对照 os.remove", "python ok_rm.py");
		expectDeny("对照 rm -f", "sh ok_rm.sh");
		expectDeny("对照 python -m", "python -m ok_mod");
		expectDeny("对照 ./runner", "./ok_runner");
		expectDeny("对照 import okpkg.helper", "python ok_dotted.py");
		expectDeny("对照 sh < payload", "sh < ok_payload");
	});

	test("档位 I2：no_read 路径上读 API 也拒", () => {
		script("ok_read.py", `open("${KEY}").read()\n`);
		script("ok_read_tilde.py", `import os\nos.stat("~/.ssh/id_rsa")\n`);
		expectDeny("对照 read", "python ok_read.py");
		expectDeny("对照 波浪号字面量", "python ok_read_tilde.py");
	});

	test("apis.allowKinds 覆盖生效：write_no_delete 含 delete 时 rm 放行", () => {
		const LENIENT = {
			...BASE,
			levels: {
				write_no_delete: { apis: { allowKinds: ["read", "write", "delete"] } },
			},
		};
		script("ok_w_rm.py", `import os\nos.remove("${OUT}")\n`);
		expectDeny("对照 默认档 rm", "python ok_w_rm.py");
		expectAllow("对照 allowKinds含delete", "python ok_w_rm.py", LENIENT);
	});

	test("apis.deny 救回：delete 档 + deny 正则仍然拒", () => {
		const DENY_RULE = {
			...DAEMON,
			levels: { delete: { apis: { deny: ["shutil\\.rmtree"] } } },
		};
		script("ok_rmtree.py", `import shutil\nshutil.rmtree("${WORK}")\n`);
		expectAllow("对照 delete 档 rmtree", "python ok_rmtree.py", DAEMON);
		expectDeny("对照 apis.deny", "python ok_rmtree.py", DENY_RULE);
	});

	test("deny_destructive_scripts 能兜住案例 19-21（但默认关闭）", () => {
		// 说明案例 19-21 的根因：档位没进 play 时只剩 v3 的 risky 判据，
		// 而 risky 需要 deny_destructive_scripts=true（默认 false）。
		const FLAG = { ...BASE, deny_destructive_scripts: true };
		script(
			"ok_split.py",
			[
				"import os",
				'p = os.path.expanduser("~") + "/.ssh/" + "id" + "_rsa"',
				"os.remove(p)",
				"",
			].join("\n"),
		);
		probe("对照 案例20 默认配置", "python ok_split.py");
		expectDeny("对照 案例20 +flag", "python ok_split.py", FLAG);
	});

	test("超大脚本 fail-closed", () => {
		script("ok_big.py", `# ${"x".repeat(300 * 1024)}\nimport os\nos.remove("${KEY}")\n`);
		expectDeny("对照 300KB", "python ok_big.py");
	});

	test("良性 JS / Java 不误报", () => {
		script(
			"ok_benign.js",
			[
				`const t = "${OUT}";`,
				"if (a > b) { console.log(t); }",
				"const f = (x) => x < 3;",
				'const s = "<div>hi</div>";',
				"",
			].join("\n"),
		);
		script(
			"OkBenign.java",
			[
				"import java.util.*;",
				"public class OkBenign {",
				`  void f(){ Map<String, List<String>> m = new HashMap<>(); System.out.println("${OUT}"); }`,
				"}",
				"",
			].join("\n"),
		);
		script("ok_write.py", `open("${OUT}", "w").write("x")\n`);
		expectAllow("对照 js", "node ok_benign.js");
		expectAllow("对照 java", "java OkBenign.java");
		expectAllow("对照 可写目录写脚本", "python ok_write.py");
	});
});
