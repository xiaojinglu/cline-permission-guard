/**
 * background-terminal（官方插件）适配测试。
 *
 * 三个工具：
 *   start_background_command  = 通道：命令必须走 shell 维度，且按入参 `cwd` 解析
 *   get_background_command    = 读：只碰 `$CLINE_DATA_DIR/plugins/background-shell/jobs/<jobId>`
 *   delete_background_command = 写：同上；`deleteLogs: true` 需要"可删"档位
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PermissionGuard } from "../src/guard";
import { tempWorkspace, testEnv } from "./helpers";

const home = tempWorkspace("bg-home-");
const workspace = tempWorkspace("bg-ws-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

const SSH_DIR = join(home, ".ssh");
const KEY = join(SSH_DIR, "test_rsa");
const JOBS = join(home, ".cline/data/plugins/background-shell/jobs");
const JOB_ID = "job-1";

mkdirSync(SSH_DIR, { recursive: true });
mkdirSync(join(JOBS, JOB_ID), { recursive: true });
mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(KEY, "PRIVATE-KEY", "utf8");
writeFileSync(join(JOBS, JOB_ID, "job.json"), "{}", "utf8");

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

function run(config: unknown, toolName: string, input: unknown) {
	return guardFor(config).evaluate({ toolName, input }).result;
}

/** v3：~/.ssh/** 一律 deny，其余 allow（和 run_commands 的旧写法一致）。 */
const V3 = {
	version: 3,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	rules: [{ id: "deny-ssh", decision: "deny", path: [join(SSH_DIR, "**")] }],
};

/** v4：私钥 no_read / job 目录可写 / 其它只读。 */
const V4 = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [
		{ id: "key", path: `${SSH_DIR}/**`, level: "no_read" },
		{ id: "jobs", path: `${JOBS}/**`, level: "write_no_delete" },
		{ id: "machine", path: "*", level: "read_only" },
	],
};

/** v4：job 目录放开到 delete。 */
const V4_DELETE = {
	...V4,
	paths: [
		{ id: "key", path: `${SSH_DIR}/**`, level: "no_read" },
		{ id: "jobs", path: `${JOBS}/**`, level: "delete" },
		{ id: "machine", path: "*", level: "read_only" },
	],
};

/** v4：job 目录只读。 */
const V4_RO = {
	...V4,
	paths: [
		{ id: "key", path: `${SSH_DIR}/**`, level: "no_read" },
		{ id: "jobs", path: `${JOBS}/**`, level: "read_only" },
		{ id: "machine", path: "*", level: "read_only" },
	],
};

describe("start_background_command = 通道（命令维度）", () => {
	test("读私钥 → deny（v3 路径规则）", () => {
		const result = run(V3, "start_background_command", { command: `cat ${KEY}` });
		expect(result.decision).toBe("deny");
	});

	test("删私钥 → deny（v4 档位）", () => {
		const result = run(V4, "start_background_command", {
			command: `rm -f ${KEY}`,
		});
		expect(result.decision).toBe("deny");
	});

	test("命令按入参 cwd 解析（不是 session cwd）—— 关键回归", () => {
		// 真实行为：在 ~/.ssh 里执行 `rm test_rsa`。
		// 若按 session cwd 解析，会变成 <ws>/test_rsa → 被放行。
		const result = run(V4, "start_background_command", {
			command: "rm -f test_rsa",
			cwd: SSH_DIR,
		});
		expect(result.decision).toBe("deny");
	});

	test("cwd 本身也是路径主体：no_read 目录里 `ls` 也拒", () => {
		// 命令没有路径参数时用 cwd 兜底当路径主体 —— 在 ~/.ssh（no_read）里 `ls`
		// 等于列受管目录，必须拒（旧行为是 matching 不上任何组 → 落兜底 read_only → 放行）。
		const result = run(V4, "start_background_command", {
			command: "ls -la",
			cwd: SSH_DIR,
		});
		expect(result.decision).toBe("deny");
	});

	test("cwd 在 read_only 区域里跑只读命令仍然放行", () => {
		const result = run(V4, "start_background_command", {
			command: "ls -la",
			cwd: workspace,
		});
		expect(result.decision).not.toBe("deny");
	});

	test("重定向写受管路径 → deny（read_only 档不给写）", () => {
		const result = run(V4, "start_background_command", {
			command: `echo x > ${join(workspace, "out.txt")}`,
		});
		expect(result.decision).toBe("deny");
	});

	test("自定义 shell（任意可执行文件）→ 不 allow", () => {
		const result = run(V4, "start_background_command", {
			command: "echo hi",
			shell: "/tmp/definitely-not-a-shell",
		});
		expect(result.decision).not.toBe("allow");
	});

	test("`shell: /bin/zsh` 是已知 shell，不额外拦", () => {
		const result = run(V4, "start_background_command", {
			command: "ls -la",
			shell: "/bin/zsh",
		});
		expect(result.decision).not.toBe("deny");
	});

	test("宿主给工具加前缀时同样生效（`background-terminal.start_background_command`）", () => {
		const result = run(V4, "background-terminal.start_background_command", {
			command: `cat ${KEY}`,
		});
		expect(result.decision).toBe("deny");
	});
});

describe("get_background_command = 读 job 目录", () => {
	test("write_no_delete 档里读 job 日志 → allow", () => {
		const result = run(V4, "get_background_command", { jobId: JOB_ID });
		expect(result.decision).toBe("allow");
	});

	test("read_only 档里读 job 日志 → allow（读是允许的）", () => {
		const result = run(V4_RO, "get_background_command", { jobId: JOB_ID });
		expect(result.decision).toBe("allow");
	});

	test("jobId 目录穿越到私钥目录 → deny", () => {
		// JOBS = ~/.cline/data/plugins/background-shell/jobs，向上 5 层才回到 $HOME
		const result = run(V4, "get_background_command", {
			jobId: `../../../../../.ssh/test_rsa`,
		});
		expect(result.decision).toBe("deny");
	});
});

describe("delete_background_command = 写 job 目录", () => {
	test("仅删元数据、job 目录可写 → allow", () => {
		const result = run(V4, "delete_background_command", { jobId: JOB_ID });
		expect(result.decision).toBe("allow");
	});

	test("job 目录只读 → deny", () => {
		const result = run(V4_RO, "delete_background_command", { jobId: JOB_ID });
		expect(result.decision).toBe("deny");
	});

	test("deleteLogs=true 在 write_no_delete 档 → deny（要可删）", () => {
		const result = run(V4, "delete_background_command", {
			jobId: JOB_ID,
			deleteLogs: true,
		});
		expect(result.decision).toBe("deny");
	});

	test("deleteLogs=true 在 delete 档 → allow", () => {
		const result = run(V4_DELETE, "delete_background_command", {
			jobId: JOB_ID,
			deleteLogs: true,
		});
		expect(result.decision).toBe("allow");
	});
});

describe("和 run_commands 的一致性", () => {
	test("同一串命令，两个通道的判定一致", () => {
		for (const command of [
			`cat ${KEY}`,
			`rm -rf ${KEY}`,
			`sh -c 'rm -f "$1"' _ ${KEY}`,
			`cd ${SSH_DIR} && cat test_rsa`,
		]) {
			const viaRun = run(V4, "run_commands", { command });
			const viaBg = run(V4, "start_background_command", { command });
			expect(viaBg.decision).toBe(viaRun.decision);
		}
	});
});
