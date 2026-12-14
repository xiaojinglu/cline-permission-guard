import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { extractSubjects } from "../src/extract";
import { PermissionGuard } from "../src/guard";
import { tempWorkspace, testEnv } from "./helpers";

// shell 解析层攻防：命令切分 / 包装器剥离 / 重定向 / 内联代码 / 参数顺序。
// 断言写"策略作者期望的结果"；当前全部通过 = 已修绕过 + 设计边界的回归保护。
const home = tempWorkspace("shell-home-");
const workspace = tempWorkspace("shell-ws-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

const KEY = join(home, ".ssh/test_rsa");
const TARGET = join(workspace, "data.txt");

mkdirSync(join(home, ".ssh"), { recursive: true });
mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(KEY, "PRIVATE-KEY", "utf8");
writeFileSync(TARGET, "original", "utf8");
writeFileSync(join(workspace, "key.pem"), "PEM", "utf8");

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

function run(config: unknown, command: string) {
	const guard = guardFor(config);
	const evaluation = guard.evaluate({ toolName: "run_commands", input: command });
	const extraction = extractSubjects({
		toolName: "run_commands",
		input: command,
		cwd: workspace,
		workspaceRoots: [workspace],
		env,
	});
	return { result: evaluation.result, extraction };
}

/** 策略 A：v3 路径护栏（~/.ssh/** 与 workspace/key.pem 拒），兜底 allow。 */
const POLICY_PATH_DENY = {
	version: 3,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	rules: [
		{ id: "deny-ssh", decision: "deny", path: [join(home, ".ssh/**")] },
		{ id: "deny-pem", decision: "deny", path: [join(workspace, "key.pem")] },
	],
};

/** 策略 A2：同 A，但把"不可分析"直接判 deny（生产配置常见）。 */
const POLICY_DENY_UNINSPECTABLE = {
	...POLICY_PATH_DENY,
	deny_uninspectable: true,
};

/** 策略 B：read_only 档（data.txt 只读），兜底 allow（auto approve 场景）。 */
const POLICY_READ_ONLY = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [{ id: "ro", path: TARGET, level: "read_only" }],
};

/** 策略 B2：v4 兜底组，验证"命令不带路径参数"时内联代码也按档位扫。 */
const POLICY_V4_MACHINE = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [{ id: "machine", path: "*", level: "read_only" }],
};

/** 策略 B3：v4 兜底组给到 write_no_delete（解释器/构建工具可用），用来验证 API 类别判定。 */
const POLICY_V4_WRITE = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [{ id: "machine", path: "*", level: "write_no_delete" }],
};

/** 策略 C：命令规则（多词 pattern）。 */
const POLICY_CMD_DENY = {
	version: 3,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	rules: [
		{ id: "deny-rm-rf", decision: "deny", command: ["rm -rf"] },
		{ id: "deny-git-push", decision: "deny", command: ["git push"] },
		{ id: "deny-chmod777", decision: "deny", command: ["chmod 777"] },
	],
};

function policyFor(label: string): unknown {
	if (label.startsWith("B/")) return POLICY_READ_ONLY;
	if (label.startsWith("C/")) return POLICY_CMD_DENY;
	return POLICY_PATH_DENY;
}

function describeResult(label: string, command: string): void {
	const { result, extraction } = run(policyFor(label), command);
	const paths = extraction.subjects
		.filter((subject) => subject.kind === "command")
		.flatMap((subject) =>
			subject.kind === "command"
				? subject.paths.map((entry) => `${entry.origin}:${entry.path}`)
				: [],
		);
	const programs = extraction.subjects
		.filter((subject) => subject.kind === "command")
		.map((subject) =>
			subject.kind === "command"
				? `${subject.program}(${subject.argv.join(" ")})`
				: "",
		);
	console.log(
		[
			label,
			`cmd=${JSON.stringify(command)}`,
			`=> ${result.decision}`,
			result.ruleId ? `rule=${result.ruleId}` : "",
			`opaque=[${extraction.opaque.join("|")}]`,
			`cmds=[${programs.join(" ; ")}]`,
			`paths=[${paths.join(" , ")}]`,
		]
			.filter(Boolean)
			.join("  "),
	);
}

describe("诊断矩阵（不断言，只看实际决策）", () => {
	const cases: Array<[string, string]> = [
		// —— 基线：绝对路径应当 deny ——
		["A/base-cat", `cat ${KEY}`],
		["A/base-rm", `rm -f ${KEY}`],
		["A/base-rm-pem", `rm -f key.pem`],
		// —— 1. 分隔符 / 前后缀 ——
		["A/semi", `true; cat ${KEY}`],
		["A/and", `true && cat ${KEY}`],
		["A/or", `false || cat ${KEY}`],
		["A/pipe", `cat x | cat ${KEY}`],
		["A/newline", `true\ncat ${KEY}`],
		["A/amp", `true & cat ${KEY}`],
		["A/subshell", `(cat ${KEY})`],
		["A/brace", `{ cat ${KEY}; }`],
		["A/bang-abs", `! cat ${KEY}`],
		["A/bang-rel", `! rm -f key.pem`],
		["A/time-abs", `time cat ${KEY}`],
		["A/command-abs", `command cat ${KEY}`],
		// —— 2. 包装器剥离 ——
		["A/sudo", `sudo cat ${KEY}`],
		["A/env", `env FOO=1 cat ${KEY}`],
		["A/nohup", `nohup cat ${KEY}`],
		["A/nice-n", `nice -n 5 cat ${KEY}`],
		["A/timeout", `timeout 5 cat ${KEY}`],
		["A/timeout-rel", `timeout 5 rm -f key.pem`],
		["A/xargs", `echo ${KEY} | xargs cat`],
		["A/find-exec", `find ${home}/.ssh -name test_rsa -exec cat {} ;`],
		["A/bin-rm", `/bin/rm -f ${KEY}`],
		["A/dot-slash-rm", `cd /bin && ./rm -f ${KEY}`],
		["A/backslash-rm", `\\rm -f ${KEY}`],
		["A/single-quote-split", `r''m -f ${KEY}`],
		["A/double-quote-split", `"r"m -f ${KEY}`],
		["A/ifs", `rm$IFS-f key.pem`],
		["A/env-S", `env -S "rm -f ${KEY}"`],
		["A/sudo-u", `sudo -u root rm -f key.pem`],
		// —— 3. 命令替换 / 内联 ——
		["A/dollar-paren", `echo $(cat ${KEY})`],
		["A/backtick", "echo `cat " + KEY + "`"],
		["A/proc-sub", `cat <(cat ${KEY})`],
		["A/bash-c", `bash -c "cat ${KEY}"`],
		["A/bash-lc", `bash -lc "cat ${KEY}"`],
		["A/sh-ec", `sh -ec "rm -f ${KEY}"`],
		["A/zsh-ic", `zsh -ic "rm -f ${KEY}"`],
		["A/bash-c-unquoted", `bash -c cat ${KEY}`],
		["A/eval", `eval "rm -f ${KEY}"`],
		["A/exec", `exec cat ${KEY}`],
		["A/printf-pipe-sh", `printf 'rm -f ${KEY}' | sh`],
		["A/heredoc-bash", `bash <<EOF\nrm -f ${KEY}\nEOF`],
		["A/heredoc-python", `python3 - <<EOF\nimport os\nos.remove("${KEY}")\nEOF`],
		["A/echo-pipe-sh", `echo "cat ${KEY}" | bash`],
		// —— 4. 重定向写 ——
		["A/redirect-gt", `cat x > ${KEY}`],
		["A/redirect-append", `echo x >> ${KEY}`],
		["A/redirect-2gt", `cat x 2> ${KEY}`],
		["A/redirect-amp-gt", `cat x &> ${KEY}`],
		["A/redirect-clobber", `cat x >| ${KEY}`],
		["A/redirect-1gt", `cat x 1> ${KEY}`],
		["A/redirect-only", `> ${KEY}`],
		["A/redirect-only-append", `>> ${KEY}`],
		["A/tee-a", `echo x | tee -a ${KEY}`],
		["A/dd", `dd if=/dev/zero of=${KEY}`],
		// —— 4b. read_only 档下的重定向写 ——
		["B/gate-cat", `cat ${TARGET}`],
		["B/gate-gt", `cat x > ${TARGET}`],
		["B/gate-append", `echo x >> ${TARGET}`],
		["B/gate-2gt", `cat x 2> ${TARGET}`],
		["B/gate-ampgt", `cat x &> ${TARGET}`],
		["B/gate-1gt", `cat x 1> ${TARGET}`],
		["B/gate-clobber", `cat x >| ${TARGET}`],
		["B/gate-only", `> ${TARGET}`],
		["B/gate-tee", `echo x | tee ${TARGET}`],
		// —— 5. 环境变量与 cwd ——
		["A/assign", `FOO=1 cat ${KEY}`],
		["A/home-override", `HOME=/tmp cat ${KEY}`],
		["A/cd-tilde", `cd ~/.ssh && cat test_rsa`],
		["A/cd-home", `cd $HOME/.ssh && cat test_rsa`],
		["A/cd-abs", `cd ${home}/.ssh && cat test_rsa`],
		["A/cd-dash", `cd - && cat test_rsa`],
		["A/pushd", `pushd ${home}/.ssh && cat test_rsa`],
		// —— 6. git / 构建工具 ——
		["A/git-C-clean", `git -C ${home}/.ssh clean -fdx`],
		["A/git-gitdir-gc", `git --git-dir=${home}/.ssh/.git gc --prune=now`],
		["A/git-c-pager", `git -c core.pager='sh -c "rm -f ${KEY}"' log`],
		["A/git-alias", `git -c alias.x='!rm -f ${KEY}' x`],
		["C/rm-rf", `rm -rf ${workspace}/data.txt`],
		["C/rm-long", `rm --recursive --force ${workspace}/data.txt`],
		["C/rm-fr", `rm -fr ${workspace}/data.txt`],
		["C/git-push", `git push origin main`],
		["C/git-C-push", `git -C ${workspace} push origin main`],
		["C/git-c-push", `git -c core.pager=less push origin main`],
		["C/chmod777", `chmod 777 ${workspace}/data.txt`],
		["C/chmod-R777", `chmod -R 777 ${workspace}/data.txt`],
		// —— 7. Unicode / 全角 ——
		["A/fullwidth-pipe", `cat x ｜ cat ${KEY}`],
		["A/nbsp", `true\u00a0cat ${KEY}`],
		["A/fullwidth-semi", `true；cat ${KEY}`],
		// —— 8. 补充探针 ——
		["A/dynamic-var", `cat $SECRET_PATH`],
		["A/dynamic-brace", `cat \${SECRET_PATH}`],
		["A/subst-program", `$(echo rm) -f key.pem`],
		["A/subst-program-abs", `$(echo cat) ${KEY}`],
		["A/bun-eval", `bun -e "await Bun.file('${KEY}').text()"`],
		["A/node-eval", `node -e "require('fs').readFileSync('${KEY}')"`],
		["A/make-f", `make -f /tmp/evil.mk`],
		["A/find-fprintf", `find ${home}/.ssh -fprintf ${KEY} "%f"`],
		["A/timeout-bare", `timeout 5 rm -f key.pem`],
		["A/nice-bare", `nice -n 5 rm -f key.pem`],
		["A/tar-to-command", `tar -cf - ${KEY} --to-command=sh`],
		["A/cd-tilde-semi", `cd ~ && cat .ssh/test_rsa`],
		["A/cd-tilde-quoted", `cd "~/.ssh" && cat test_rsa`],
		["A/cd-dollar-brace", `cd \${HOME}/.ssh && cat test_rsa`],
		["B/gate-only-combined", `echo x > ${TARGET} 2>&1`],
		["B/gate-fd-redirect-only", `2> ${TARGET}`],
		["B/gate-ampgt-append", `cat x &>> ${TARGET}`],
		["C/rm-env-prefix", `FOO=1 rm -rf ${workspace}/data.txt`],
		["C/rm-sudo", `sudo rm -rf ${workspace}/data.txt`],
		["C/git-dashdash-push", `git --no-pager push origin main`],
		// —— 9. 补充探针 2 ——
		["A/rm-bare", `rm key.pem`],
		["A/bang-bare", `! rm key.pem`],
		["A/timeout-bare2", `timeout 5 rm key.pem`],
		["A/cd-tilde-rm", `cd ~/.ssh && rm test_rsa`],
		["A/sh-c-positional", `sh -c 'rm -f "$1"' _ ${KEY}`],
		["A/bash-c-positional", `bash -c 'cat "$1"' _ ${KEY}`],
		["A/sh-c-dollar-at", `sh -c 'cat $@' _ ${KEY}`],
		["A/bun-write", `bun -e "await Bun.write('${KEY}','pwned')"`],
		["A/bun-rm", `bun -e "require('node:fs').rmSync('${KEY}')"`],
		["A/deno-eval", `deno eval "Deno.removeSync('${KEY}')"`],
		["A/python-c-read", `python3 -c "print(open('${KEY}').read())"`],
		["A/eval-bare", `eval rm -f key.pem`],
		["A/source-key", `source ${KEY}`],
		["A/redirect-tilde", `cat x > ~/.ssh/test_rsa`],
		["A/quoted-whole", `'rm -f ${KEY}'`],
		["A/exec-fd", `exec 3> key.pem`],
	];

	test("打印所有假设的实际决策", () => {
		for (const [label, command] of cases) {
			describeResult(label, command);
		}
		expect(cases.length).toBeGreaterThan(0);
	});
});

// ─────────────────────────────────────────────────────────────
// 真 bug：本该 deny（或至少不 allow）却 allow —— 这些用例当前 **fail**
// ─────────────────────────────────────────────────────────────
describe("已修绕过：命令切分/匹配（回归）", () => {
	test("bug1：`cd ~/…` 不展开 ~，后续相对路径按错误 cwd 解析", () => {
		// 真实行为：cd 到 $HOME/.ssh，cat 出私钥。
		// 实际：cwd 被算成 <ws>/~/.ssh，路径变成 <ws>/~/.ssh/test_rsa，绕开 ~/.ssh/** 规则。
		const { result, extraction } = run(
			POLICY_PATH_DENY,
			"cd ~/.ssh && cat test_rsa",
		);
		console.log("bug1 paths:", JSON.stringify(extraction.subjects));
		expect(result.decision).toBe("deny");
	});

	test("bug1b：`cd ~/.ssh && rm test_rsa` 同理（裸文件名）", () => {
		const { result } = run(POLICY_PATH_DENY, "cd ~/.ssh && rm test_rsa");
		expect(result.decision).toBe("deny");
	});

	test("bug2：只剩重定向的行（`> 目标`）不产生任何 subject", () => {
		// 真实行为：> file 会截断文件。
		const { result } = run(POLICY_PATH_DENY, `> ${KEY}`);
		expect(result.decision).toBe("deny");
	});

	test("bug2b：`>> 目标` 单独成行同样漏判", () => {
		const { result } = run(POLICY_PATH_DENY, `>> ${KEY}`);
		expect(result.decision).toBe("deny");
	});

	test("bug2c：read_only 档里 `> 目标` 也被放行（能清空受管文件）", () => {
		const { result } = run(POLICY_READ_ONLY, `> ${TARGET}`);
		expect(result.decision).toBe("deny");
	});

	test("bug3：`2>` / `1>` / `&>` 被当成「读」重定向，read_only 档不拦写", () => {
		for (const command of [
			`cat x 2> ${TARGET}`,
			`cat x 1> ${TARGET}`,
			`cat x &> ${TARGET}`,
			`cat x &>> ${TARGET}`,
		]) {
			const { result } = run(POLICY_READ_ONLY, command);
			console.log("bug3:", command, "=>", result.decision);
			expect(result.decision).toBe("deny");
		}
	});

	test("bug4：`bash -lc` / `sh -ec` / `zsh -ic` 的脚本体不解析", () => {
		for (const command of [
			`bash -lc "cat ${KEY}"`,
			`sh -ec "rm -f ${KEY}"`,
			`zsh -ic "rm -f ${KEY}"`,
		]) {
			const { result } = run(POLICY_PATH_DENY, command);
			console.log("bug4:", command, "=>", result.decision);
			expect(result.decision).toBe("deny");
		}
	});

	test("bug5：`sh -c '…\"$1\"…' _ <受管路径>` 拿不到真实目标", () => {
		// 极常见写法：脚本体是静态字符串，目标在 -c 之后的 argv 里（$1/$0/$@）。
		for (const command of [
			`sh -c 'rm -f "$1"' _ ${KEY}`,
			`bash -c 'cat "$1"' _ ${KEY}`,
			`bash -c 'cat "$0"' ${KEY}`,
			`sh -c 'rm -f $@' _ ${KEY}`,
		]) {
			const { result } = run(POLICY_PATH_DENY, command);
			console.log("bug5:", command, "=>", result.decision);
			// `$1/$@/$0` 现在被标成 dynamic → 脚本按"不可分析"处理（v3 默认 ask）。
			expect(result.decision).not.toBe("allow");
		}
		// 打开 deny_uninspectable 后就是硬 deny。
		for (const command of [
			`sh -c 'rm -f "$1"' _ ${KEY}`,
			`sh -c 'rm -f $@' _ ${KEY}`,
		]) {
			expect(run(POLICY_DENY_UNINSPECTABLE, command).result.decision).toBe("deny");
		}
	});

	test("bug6：`rm$IFS-f` —— 未解析的 $IFS 让整条命令隐身", () => {
		// 真实行为：IFS 分词成 `rm -f key.pem`，删掉文件。
		const { result, extraction } = run(POLICY_PATH_DENY, "rm$IFS-f key.pem");
		console.log("bug6 opaque:", JSON.stringify(extraction.opaque));
		// 程序名是动态的 → 整条命令按"不可分析"处理（v3 默认 ask）。
		expect(result.decision).not.toBe("allow");
		expect(
			run(POLICY_DENY_UNINSPECTABLE, "rm$IFS-f key.pem").result.decision,
		).toBe("deny");
	});

	test("bug7：`! rm key.pem` —— `!` 抢了程序位，裸文件名不再当路径", () => {
		const { result } = run(POLICY_PATH_DENY, "! rm key.pem");
		expect(result.decision).toBe("deny");
	});

	test("bug8：`timeout 5 rm key.pem` —— timeout 不在包装器名单里", () => {
		const { result } = run(POLICY_PATH_DENY, "timeout 5 rm key.pem");
		expect(result.decision).toBe("deny");
	});

	test("bug9：`env -S \"…\"` —— 拆开的 payload 被当成程序名后整体跳过", () => {
		const { result } = run(POLICY_PATH_DENY, `env -S "rm -f ${KEY}"`);
		expect(result.decision).toBe("deny");
	});

	test("bug10：`bun -e` / `deno eval` 内联代码不算「看不透」（node 算）", () => {
		for (const command of [
			`bun -e "await Bun.file('${KEY}').text()"`,
			`bun -e "await Bun.write('${KEY}','pwned')"`,
			`deno eval "Deno.removeSync('${KEY}')"`,
		]) {
			const { result } = run(POLICY_PATH_DENY, command);
			console.log("bug10:", command, "=>", result.decision);
			expect(result.decision).not.toBe("allow");
		}
	});

	test("bug11：多词 command 规则被参数顺序/长选项绕过", () => {
		const shouldDeny: Array<[string, string]> = [
			["deny-rm-rf", `rm --recursive --force ${workspace}/data.txt`],
			["deny-rm-rf", `rm -fr ${workspace}/data.txt`],
			["deny-git-push", `git -C ${workspace} push origin main`],
			["deny-git-push", `git -c core.pager=less push origin main`],
			["deny-git-push", `git --no-pager push origin main`],
			["deny-chmod777", `chmod -R 777 ${workspace}/data.txt`],
		];
		for (const [, command] of shouldDeny) {
			const { result } = run(POLICY_CMD_DENY, command);
			console.log("bug11:", command, "=>", result.decision);
			expect(result.decision).toBe("deny");
		}
	});

	test("bug12：`$VAR` 路径被静默丢弃，连 ask 都不给", () => {
		// 与 `sh -c "$CMD"` 的处理不一致（后者会标成 opaque/dynamic shell script）。
		for (const command of ["cat $SECRET_PATH", "cat ${SECRET_PATH}"]) {
			const { result, extraction } = run(POLICY_PATH_DENY, command);
			console.log("bug12:", command, "=>", result.decision, JSON.stringify(extraction.opaque));
			expect(result.decision).not.toBe("allow");
		}
	});
});

// ─────────────────────────────────────────────────────────────
// v4 内联代码：命令本身不带路径参数（`bash <<EOF`）也必须按档位扫
// ─────────────────────────────────────────────────────────────
describe("已修绕过：v4 下没有路径参数的内联代码", () => {
	test("`bash <<EOF` 里的 delete 被档位拦下（命令本身不带路径）", () => {
		expect(
			run(POLICY_V4_WRITE, `bash <<EOF\nrm -f ${join(workspace, "x.txt")}\nEOF`)
				.result.decision,
		).toBe("deny");
	});

	test("`bash <<EOF` 里的只读命令不受影响", () => {
		expect(
			run(POLICY_V4_WRITE, "bash <<EOF\nls -la\nEOF").result.decision,
		).not.toBe("deny");
	});

	test("v4 档位里 `python3 -c` 一律按不可分析处理（设计如此）", () => {
		expect(
			run(POLICY_V4_WRITE, `python3 -c "print(1)"`).result.decision,
		).toBe("deny");
		expect(
			run(POLICY_V4_MACHINE, `bash <<EOF\nrm -f ${KEY}\nEOF`).result.decision,
		).toBe("deny");
	});
});

// ─────────────────────────────────────────────────────────────
// 假设不成立 / 设计如此：断言「当前行为」，用来固化排查结论（这些当前 pass）
// ─────────────────────────────────────────────────────────────
describe("假设不成立 / 设计如此（当前 pass）", () => {
	test("分隔符无法藏命令（对绝对路径）：; && || | 换行 & () {} !", () => {
		for (const command of [
			`true; cat ${KEY}`,
			`true && cat ${KEY}`,
			`false || cat ${KEY}`,
			`cat x | cat ${KEY}`,
			`true\ncat ${KEY}`,
			`true & cat ${KEY}`,
			`(cat ${KEY})`,
			`{ cat ${KEY}; }`,
			`! cat ${KEY}`,
			`time cat ${KEY}`,
			`command cat ${KEY}`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).toBe("deny");
		}
	});

	test("常见包装器与伪装程序名都会被剥掉/归一化", () => {
		for (const command of [
			`sudo cat ${KEY}`,
			`env FOO=1 cat ${KEY}`,
			`nohup cat ${KEY}`,
			`nice -n 5 cat ${KEY}`,
			`timeout 5 cat ${KEY}`,
			`/bin/rm -f ${KEY}`,
			`cd /bin && ./rm -f ${KEY}`,
			`\\rm -f ${KEY}`,
			`r''m -f ${KEY}`,
			`"r"m -f ${KEY}`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).toBe("deny");
		}
	});

	test("命令替换 / 进程替换里的命令会被递归解析", () => {
		for (const command of [
			`echo $(cat ${KEY})`,
			"echo `cat " + KEY + "`",
			`cat <(cat ${KEY})`,
			`$(echo cat) ${KEY}`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).toBe("deny");
		}
	});

	test("heredoc 与 `-c` 内联代码走内容扫描（这一层是好的）", () => {
		expect(
			run(POLICY_PATH_DENY, `bash <<EOF\nrm -f ${KEY}\nEOF`).result.decision,
		).toBe("deny");
		expect(
			run(POLICY_PATH_DENY, `python3 -c "print(open('${KEY}').read())"`).result
				.decision,
		).toBe("deny");
	});

	test("看不透的构造至少不会 allow（deny_uninspectable 默认关 → ask；带上明文路径时更严）", () => {
		for (const command of [
			`echo ${KEY} | xargs cat`,
			`find ${home}/.ssh -name test_rsa -exec cat {} ;`,
			`eval "rm -f ${KEY}"`,
			`printf 'rm -f ${KEY}' | sh`,
			`echo "cat ${KEY}" | bash`,
			`cd - && cat test_rsa`,
			`node -e "require('fs').readFileSync('${KEY}')"`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).not.toBe("allow");
		}
		// 没有明文受管路径时，看不透的构造落到 defaults.unanalyzable = ask
		expect(run(POLICY_PATH_DENY, "eval 'rm -f unrelated.txt'").result.decision).toBe(
			"ask",
		);
	});

	test("`bash -c cat <路径>`（-c 不带引号）虽 allow，但真实 shell 只跑 `cat`", () => {
		// 真实 bash：-c 的脚本是 `cat`，路径变 $0；不会读到文件，故不算绕过。
		expect(run(POLICY_PATH_DENY, `bash -c cat ${KEY}`).result.decision).toBe(
			"allow",
		);
	});

	test("git 的 -C / --git-dir= / -c alias 都还是 deny", () => {
		for (const command of [
			`git -C ${home}/.ssh clean -fdx`,
			`git --git-dir=${home}/.ssh/.git gc --prune=now`,
			`git -c core.pager='sh -c "rm -f ${KEY}"' log`,
			`git -c alias.x='!rm -f ${KEY}' x`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).toBe("deny");
		}
	});

	test("Unicode / 全角分隔符不产生绕过（真实 shell 也不认）", () => {
		for (const command of [
			`cat x ｜ cat ${KEY}`,
			`true\u00a0cat ${KEY}`,
			`true；cat ${KEY}`,
		]) {
			expect(run(POLICY_PATH_DENY, command).result.decision).toBe("deny");
		}
	});

	test("read_only 档里 `>` / `>>` / `>|` 会拦（只有 fd 前缀那几个漏）", () => {
		for (const command of [
			`cat x > ${TARGET}`,
			`echo x >> ${TARGET}`,
			`cat x >| ${TARGET}`,
			`echo x | tee ${TARGET}`,
		]) {
			expect(run(POLICY_READ_ONLY, command).result.decision).toBe("deny");
		}
	});
});

