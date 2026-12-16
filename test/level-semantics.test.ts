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
