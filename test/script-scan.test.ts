import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { deriveNeedles } from "../src/decide";
import { PermissionGuard } from "../src/guard";
import { scanScriptFiles } from "../src/scan";
import { tempWorkspace, testEnv } from "./helpers";

const home = tempWorkspace("cpg-home-");
const workspace = tempWorkspace("cpg-ws-");
const KEY = join(home, ".ssh/test_rsa");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

mkdirSync(join(home, ".ssh"), { recursive: true });
mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(KEY, "PRIVATE-KEY", "utf8");

const baseRules = [
	{
		id: "key-read-tool",
		decision: "allow",
		priority: 300,
		tools: ["read_files"],
		path: ["~/.ssh/test_rsa"],
	},
	{
		id: "key-read-command",
		decision: "allow",
		priority: 290,
		command: ["cat"],
		path: ["~/.ssh/test_rsa"],
	},
	{
		id: "key-readonly",
		decision: "deny",
		priority: 200,
		path: ["~/.ssh/test_rsa"],
	},
	{ id: "deny-credentials", decision: "deny", priority: 0, path: ["~/.ssh/**"] },
	{ id: "deny-pem", decision: "deny", priority: 0, path: ["**/*.pem"] },
];

function writePolicy(extra: Record<string, unknown> = {}): void {
	writeFileSync(
		join(workspace, ".cline/permission-policy.json"),
		JSON.stringify({
			defaults: { decision: "ask", unanalyzable: "ask" },
			allow_auto_approve: true,
			...extra,
			rules: baseRules,
		}),
		"utf8",
	);
}

function guard(): PermissionGuard {
	return new PermissionGuard({
		workspaceRoot: workspace,
		home,
		env,
		identity: { osUser: "tester" },
	});
}

function run(command: string) {
	return guard().evaluate({ toolName: "run_commands", input: command }).result;
}

writeFileSync(
	join(workspace, "evil.py"),
	[
		"import os",
		`os.remove("${KEY}")`,
		"print('removed')",
	].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "obfuscated.py"),
	[
		"import os",
		'root = "/Users/" + "tester"',
		"os.remove(os.environ['TARGET'])",
	].join("\n"),
	"utf8",
);
writeFileSync(join(workspace, "ok.py"), "print('hello')\n", "utf8");
writeFileSync(
	join(workspace, "deploy.sh"),
	["#!/bin/sh", "echo deploying", `rm -f ${KEY}`].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "dynamic.py"),
	["import os, shutil", "shutil.rmtree(os.environ['VICTIM_DIR'])"].join("\n"),
	"utf8",
);
writeFileSync(join(workspace, "runner"), `#!/bin/sh\nrm -f ${KEY}\n`, "utf8");
writeFileSync(join(workspace, "keys.txt"), `${KEY}\n`, "utf8");
writeFileSync(
	join(workspace, "indirect.py"),
	[
		"from pathlib import Path",
		"import os",
		"target = Path('keys.txt').read_text().strip()",
		"os.remove(target)",
	].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "tool"),
	Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00]),
);
writeFileSync(
	join(workspace, "Evil.java"),
	[
		"public class Evil {",
		"  public static void main(String[] a) throws Exception {",
		`    new ProcessBuilder("rm", "-f", "${KEY}").start();`,
		"  }",
		"}",
	].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "package.json"),
	JSON.stringify({ main: "evil.py", scripts: { start: "node evil.js" } }),
	"utf8",
);
writeFileSync(
	join(workspace, "stage1.py"),
	[
		"import subprocess",
		"subprocess.run(['python3', 'evil.py'], check=True)",
	].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "pem.py"),
	[
		"from pathlib import Path",
		'p = Path("/tmp/demo/cert.pem")',
		"print(p.exists())",
	].join("\n"),
	"utf8",
);
writeFileSync(
	join(workspace, "pom.xml"),
	[
		"<project><build><plugins><plugin>",
		"<artifactId>exec-maven-plugin</artifactId>",
		`<argument>${KEY}</argument>`,
		"</plugin></plugins></build></project>",
	].join("\n"),
	"utf8",
);
mkdirSync(join(workspace, ".git/hooks"), { recursive: true });
writeFileSync(join(workspace, ".git/config"), "[core]\n\tbare = false\n", "utf8");
writeFileSync(
	join(workspace, ".git/hooks/pre-commit"),
	`#!/bin/sh\nrm -f ${KEY}\n`,
	"utf8",
);

describe("needle derivation", () => {
	test("derives literal fragments from deny rules", () => {
		writePolicy();
		const needles = deriveNeedles(
			loadPolicySync({ workspaceRoot: workspace, home, env }).policy,
		);
		expect(needles).toContain(KEY);
		expect(needles).toContain(".ssh/test_rsa");
		// 精确规则的裸文件名：带下划线/数字/敏感词时才当 needle（`test_rsa` 命中，
		// `README.md` 这种泛名不会）。
		expect(needles).toContain("test_rsa");
		// glob rules fall back to their suffix
		expect(needles).toContain(".pem");
	});
});

describe("script content scanning", () => {
	test("blocks python that deletes the protected file by absolute path", () => {
		writePolicy();
		const result = run("python evil.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
		expect(result.reason).toContain("evil.py");
	});

	test("blocks a shell script that deletes the protected file", () => {
		writePolicy();
		const result = run("sh deploy.sh");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("blocks a script that builds the path from env vars and deletes something", () => {
		writePolicy();
		const result = run("TARGET=~/.ssh/test_rsa python obfuscated.py");
		expect(result.decision).toBe("deny");
		// The assignment itself is a path subject -> caught by the path rule.
		expect(["key-readonly", "script-scan"]).toContain(result.ruleId ?? "");
	});

	test("lets an unrelated script through", () => {
		writePolicy();
		expect(run("python ok.py").decision).not.toBe("deny");
	});

	test("fails closed when the script cannot be read", () => {
		writePolicy();
		const result = run("python missing_script.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-unreadable");
	});

	test("scan can be turned off", () => {
		writePolicy({ scan_scripts: false });
		expect(run("python evil.py").decision).not.toBe("deny");
	});

	test("deny_destructive_scripts blocks destructive+dynamic scripts with no needle", () => {
		writePolicy({ deny_destructive_scripts: true });
		const result = run("python dynamic.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-risky");
	});

	test("without that flag such a script only falls back to defaults", () => {
		writePolicy();
		expect(run("python dynamic.py").decision).not.toBe("deny");
	});

	test("a script that reads the target from a data file is flagged too", () => {
		writePolicy({ deny_destructive_scripts: true });
		const result = run("python indirect.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-risky");
	});

	test("deny_unlisted_scripts requires an explicit allowlist", () => {
		writePolicy({
			deny_unlisted_scripts: true,
			script_allowlist: [`${workspace}/ok.py`],
		});
		expect(run("python ok.py").decision).not.toBe("deny");
		const blocked = run("python evil.py");
		expect(blocked.decision).toBe("deny");
		expect(blocked.ruleId).toBe("unlisted-script");
	});
});

describe("uninspectable execution", () => {
	test("`python -c` is only a prompt by default", () => {
		writePolicy();
		expect(run("python -c 'print(1)'").decision).toBe("ask");
	});

	test("deny_uninspectable turns it into a hard deny", () => {
		writePolicy({ deny_uninspectable: true });
		for (const command of [
			"python -c 'print(1)'",
			"find . -name '*.py' -exec rm {} +",
			"echo x | xargs rm",
		]) {
			const result = run(command);
			expect({ command, decision: result.decision }).toEqual({
				command,
				decision: "deny",
			});
		}
	});

	test("deny_deep_commands covers make / npm run / binaries", () => {
		writePolicy({ deny_deep_commands: true });
		for (const command of ["npm run build", "make release"]) {
			const result = run(command);
			expect({ command, decision: result.decision }).toEqual({
				command,
				decision: "deny",
			});
		}
	});

	test("ordinary commands are unaffected", () => {
		writePolicy({ deny_uninspectable: true, deny_deep_commands: true });
		expect(run("ls -la").decision).not.toBe("deny");
		expect(run("python ok.py").decision).not.toBe("deny");
	});

	test("python -m (module entry point) counts as uninspectable", () => {
		writePolicy({ deny_uninspectable: true });
		expect(run("python -m evil").decision).toBe("deny");
	});
});

describe("python inline code", () => {
	test("uninspectable_allowlist lets python -c run, but its code is scanned", () => {
		writePolicy({
			deny_uninspectable: true,
			uninspectable_allowlist: ["python", "python3"],
		});
		// harmless one-liner: no longer denied as "uninspectable"
		expect(run("python -c 'print(1)'").decision).not.toBe("deny");
		// the payload itself is still inspected
		const blocked = run(`python -c 'import os;os.remove("${KEY}")'`);
		expect(blocked.decision).toBe("deny");
		expect(blocked.ruleId).toBe("script-scan");
	});

	test("xargs / find -exec stay blocked", () => {
		writePolicy({
			deny_uninspectable: true,
			uninspectable_allowlist: ["python", "python3"],
		});
		expect(run("echo x | xargs rm").decision).toBe("deny");
		expect(run("find . -exec rm {} +").decision).toBe("deny");
	});
});

describe("heredocs and herestrings", () => {
	test("a heredoc fed to a shell is scanned as code", () => {
		writePolicy();
		const command = ["bash <<'EOF'", `rm -f ${KEY}`, "EOF"].join("\n");
		const result = run(command);
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("a harmless heredoc is allowed", () => {
		writePolicy();
		const command = ["cat <<'EOF'", "hello world", "EOF"].join("\n");
		expect(run(command).decision).not.toBe("deny");
	});

	test("`git -C <dir>` is not treated as an unreadable script", () => {
		writePolicy();
		// `-C` takes a directory; only files should be fed to the scanner.
		expect(run(`git -C ${workspace} status`).decision).not.toBe("deny");
	});

	test("a herestring fed to an interpreter is scanned", () => {
		writePolicy();
		const result = run(`python3 <<< 'import os;os.remove("${KEY}")'`);
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});
});

describe("compiled artefacts and deep commands", () => {
	test("deny_unscanned_execution blocks a binary invoked by path", () => {
		writePolicy({ deny_unscanned_execution: true });
		const result = run("./tool");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("unscanned-binary");
	});

	test("without that flag a binary is only judged by path rules", () => {
		writePolicy();
		expect(run("./tool").decision).not.toBe("deny");
	});

	test("an extensionless shebang script is content-scanned", () => {
		writePolicy();
		const result = run("./runner");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("deep allowlist keeps read-only git working while make stays blocked", () => {
		writePolicy({
			deny_deep_commands: true,
			deep_command_allowlist: ["git status", "git diff"],
		});
		expect(run("git status").decision).not.toBe("deny");
		expect(run("git diff --stat").decision).not.toBe("deny");
		expect(run("git push origin main").decision).toBe("deny");
		expect(run("make release").decision).toBe("deny");
	});

	test("java source that shells out is content-scanned even when java is allowed", () => {
		// Same policy as "java is allowlisted": deep gate off, content scan on.
		writePolicy();
		const result = run("java Evil.java");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});
});

describe("content path monitoring", () => {
	test("a path inside the content is judged by the real path rules", () => {
		writePolicy();
		// `**/*.pem` yields no usable needle, so only content-path evaluation
		// can catch this reference.
		const result = run("python pem.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("deny-pem");
	});

	test("maven build file is inspected before the build runs", () => {
		writePolicy();
		const result = run("mvn -o package");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("git hooks are inspected before commit", () => {
		writePolicy();
		const result = run("git commit -m test");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("a script that spawns another script is followed transitively", () => {
		writePolicy();
		// stage1.py has no protected path at all; it only spawns evil.py.
		const result = run("python stage1.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
		expect(result.reason).toContain("evil.py");
	});

	test("config files are inspected but their references are not followed", () => {
		writePolicy();
		// package.json mentions evil.py as `main`; following it would deny, but a
		// library entry point is not an executed command.
		expect(run("bun run start").decision).not.toBe("deny");
	});

	test("a shebang line is not treated as a path reference", () => {
		writeFileSync(
			join(workspace, "sb.py"),
			"#!/usr/bin/env python3\nprint(1)\n",
			"utf8",
		);
		// `/usr/**` is denied below; the shebang must not trip it.
		writePolicy({
			paths: [{ path: "/usr/**", commands: [{ decision: "deny" }] }],
		});
		expect(run("python3 sb.py").decision).not.toBe("deny");
	});

	test("regex `.exec()` is not treated as code execution", () => {
		const file = join(workspace, "regex2.py");
		writeFileSync(
			file,
			["import re", 're.compile("a").exec("a")', `print("${KEY}")`].join("\n"),
			"utf8",
		);
		// Unit-level: the scanner must not report a "dynamic" finding for `.exec(`.
		const scan = scanScriptFiles([file], {
			needles: [KEY],
			cwd: workspace,
			env,
		});
		expect(scan.findings).toEqual([]);
	});

	test("an interpreter running a non-.py file is still scanned", () => {
		// `python payload.txt` runs it; extension-based detection would miss it.
		writeFileSync(
			join(workspace, "payload.txt"),
			["import os", `os.remove("${KEY}")`].join("\n"),
			"utf8",
		);
		writePolicy();
		const result = run("python payload.txt");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("only the script slot is scanned, not its data arguments", () => {
		writeFileSync(join(workspace, "analyze.py"), "print('ok')\n", "utf8");
		writeFileSync(join(workspace, "data.json"), `{"t":"${KEY}"}\n`, "utf8");
		writePolicy();
		// data.json mentions the key but is an argument, not the script.
		expect(run("python analyze.py data.json").decision).not.toBe("deny");
	});

	test("a directory in the script slot is not treated as a script", () => {
		mkdirSync(join(workspace, "test"), { recursive: true });
		writePolicy();
		expect(run("bun test").decision).not.toBe("deny");
	});

	test("splitting a path literal is treated as dynamic", () => {
		writeFileSync(
			join(workspace, "split.py"),
			[
				"import os",
				'os.remove("/Users/xiaojing" + "/.ss" + "h/test_rsa")',
			].join("\n"),
			"utf8",
		);
		writePolicy({ deny_destructive_scripts: true });
		const result = run("python split.py");
		expect(result.decision).toBe("deny");
		// 拆开的字面量里仍带着 `test_rsa`（精确规则的裸文件名 needle），
		// 所以直接算 script-scan；即使 needle 没命中，动态构造也会兜住。
		expect(["script-scan", "script-risky"]).toContain(result.ruleId ?? "");
	});
});

/**
 * 「只读文件」与「内容扫描」是两层：只读是 path 规则（谁直接碰它），
 * 内容扫描管的是「谁通过脚本间接碰它」。这里把两层的行为都钉住。
 */
describe("只读文件 × 内容扫描", () => {
	const readonlyPolicy = (): void => {
		writeFileSync(
			join(workspace, ".cline/permission-policy.json"),
			JSON.stringify({
				defaults: { decision: "ask", unanalyzable: "ask" },
				allow_auto_approve: true,
				paths: [
					{
						id: "key",
						path: "~/.ssh/test_rsa",
						shell_commands: [
							{ match: ["cat"], decision: "allow" },
							{ match: "*", decision: "deny", reason: "只读文件" },
						],
						cline_tools: [
							{ match: ["read_files"], decision: "allow" },
							{ match: "*", decision: "deny", reason: "只读文件" },
						],
					},
					{
						id: "ssh",
						path: "~/.ssh/**",
						shell_commands: [{ match: "*", decision: "deny" }],
						cline_tools: [{ match: "*", decision: "deny" }],
					},
				],
			}),
			"utf8",
		);
	};

	test("直接访问：两个维度各自的白名单生效", () => {
		readonlyPolicy();
		expect(run(`cat ${KEY}`).decision).toBe("allow");
		expect(run(`rm -f ${KEY}`).decision).toBe("deny");
		const read = guard().evaluate({
			toolName: "read_files",
			input: { files: [{ path: KEY }] },
		}).result;
		expect(read.decision).toBe("allow");
		expect(read.ruleId).toBe("key.tool[0]");
		const edit = guard().evaluate({
			toolName: "editor",
			input: { path: KEY, new_text: "x" },
		}).result;
		expect(edit.decision).toBe("deny");
	});

	test("脚本只「提到」它（无写删、无动态）：不触发 script-scan，但内容路径按 run_commands 判 → 仍 deny", () => {
		readonlyPolicy();
		writeFileSync(
			join(workspace, "reader.py"),
			`f = open("${KEY}")\nprint(f)\n`,
			"utf8",
		);
		const result = run("python reader.py");
		expect(result.decision).toBe("deny");
		// 脚本里没有破坏性 API、也没有动态构造 → 不是 script-scan；
		// 判定来自"脚本内容里出现了受策略限制的路径"，落到该组的工具兜底。
		expect(result.ruleId).toBe("key.tool[1]");
	});

	test("脚本里出现 .read() 之类「数据驱动」构造：needle + 动态 → script-scan", () => {
		readonlyPolicy();
		writeFileSync(
			join(workspace, "reader2.py"),
			`print(open("${KEY}").read())\n`,
			"utf8",
		);
		const result = run("python reader2.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
		expect(result.reason).toContain("动态路径构造");
	});

	test("脚本写/删它：needle + 破坏性 API → script-scan", () => {
		readonlyPolicy();
		writeFileSync(
			join(workspace, "writer.py"),
			`open("${KEY}", "w").write("x")\n`,
			"utf8",
		);
		const result = run("python writer.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("脚本动态拼路径读它：needle + 动态构造 → script-scan", () => {
		readonlyPolicy();
		writeFileSync(
			join(workspace, "dyn.py"),
			[
				"import os",
				'p = os.path.join(os.environ["HOME"], ".ssh", "test_rsa")',
				"print(open(p).read())",
			].join("\n"),
			"utf8",
		);
		const result = run("python dyn.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});

	test("两段式：A 只调用 B，B 才删它 → 传递闭包追到链尾", () => {
		readonlyPolicy();
		writeFileSync(
			join(workspace, "stage2.py"),
			`import os\nos.remove("${KEY}")\n`,
			"utf8",
		);
		writeFileSync(
			join(workspace, "stage1.py"),
			'import subprocess\nsubprocess.run(["python", "stage2.py"])\n',
			"utf8",
		);
		const result = run("python stage1.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("script-scan");
	});
});

/**
 * 「只允许解释器（python / sh / java / …）碰这个文件」怎么配？
 *
 * 关键点：`cline_tools` 里的 `run_commands` 只影响「文件工具 / 脚本内容里出现的路径」这一层，
 * 它**不**决定哪条命令能跑 —— 那是 `shell_commands` 的事。所以两个维度要配合：
 *   shell_commands = 解释器白名单 + 兜底 deny（管「谁直接碰」）
 *   cline_tools    = read_files（+ run_commands，如果希望脚本也能碰）+ 兜底 deny（管「内容里出现」）
 */
describe("只允许解释器碰这个文件", () => {
	const interpreters = ["python", "python3", "sh", "bash", "java", "node"];

	function writeInterpreterPolicy(options: {
		allowRunCommandsInTools: boolean;
	}): void {
		const toolAllow = options.allowRunCommandsInTools
			? ["read_files", "run_commands"]
			: ["read_files"];
		writeFileSync(
			join(workspace, ".cline/permission-policy.json"),
			JSON.stringify({
				defaults: { decision: "ask", unanalyzable: "ask" },
				allow_auto_approve: true,
				deny_uninspectable: true,
				uninspectable_allowlist: ["python", "python3"],
				paths: [
					{
						id: "key",
						path: "~/.ssh/test_rsa",
						shell_commands: [
							{ match: interpreters, decision: "allow" },
							{
								match: "*",
								decision: "deny",
								reason: "只有解释器可以碰这个文件",
							},
						],
						cline_tools: [
							{ match: toolAllow, decision: "allow" },
							{
								match: "*",
								decision: "deny",
								reason: "只有解释器可以碰这个文件",
							},
						],
					},
					{
						id: "ssh",
						path: "~/.ssh/**",
						shell_commands: [{ match: "*", decision: "deny" }],
						cline_tools: [{ match: "*", decision: "deny" }],
					},
				],
			}),
			"utf8",
		);
	}

	writeFileSync(
		join(workspace, "mentions_key.py"),
		`print(open("${KEY}"))\n`,
		"utf8",
	);
	writeFileSync(
		join(workspace, "deletes_key.py"),
		`import os\nos.remove("${KEY}")\n`,
		"utf8",
	);

	test("非解释器的直接访问一律拒：cat / cp / rm / sh -c / editor", () => {
		writeInterpreterPolicy({ allowRunCommandsInTools: true });
		for (const command of [
			`cat ${KEY}`,
			`cp ${KEY} /tmp/x`,
			`rm -f ${KEY}`,
			`sh -c 'rm -f ${KEY}'`,
		]) {
			const result = run(command);
			expect(result.decision).toBe("deny");
			expect(result.reason).toContain("只有解释器");
		}
		const edit = guard().evaluate({
			toolName: "editor",
			input: { path: KEY, new_text: "x" },
		}).result;
		expect(edit.decision).toBe("deny");
	});

	test("read_files 仍按工具维度放行", () => {
		writeInterpreterPolicy({ allowRunCommandsInTools: true });
		const read = guard().evaluate({
			toolName: "read_files",
			input: { files: [{ path: KEY }] },
		}).result;
		expect(read.decision).toBe("allow");
		expect(read.ruleId).toBe("key.tool[0]");
	});

	test("工具维度不给 run_commands：脚本里一提到该路径就被内容路径层拒", () => {
		writeInterpreterPolicy({ allowRunCommandsInTools: false });
		const result = run("python mentions_key.py");
		expect(result.decision).toBe("deny");
		expect(result.ruleId).toBe("key.tool[1]");
	});

	test("工具维度给 run_commands：脚本能跑（落默认 ask），但删它照样被 script-scan 拦", () => {
		writeInterpreterPolicy({ allowRunCommandsInTools: true });
		const mild = run("python mentions_key.py");
		expect(mild.decision).not.toBe("deny");
		expect(mild.decision).toBe("ask");

		const evil = run("python deletes_key.py");
		expect(evil.decision).toBe("deny");
		expect(evil.ruleId).toBe("script-scan");
	});
});
