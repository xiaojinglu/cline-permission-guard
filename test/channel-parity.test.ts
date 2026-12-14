/**
 * 通道等价性（run_commands ⇄ start_background_command）。
 *
 * 目标：**同一个策略、同一串命令**，两条通道给出的判定与主体必须一致 ——
 *   - 之前不能执行的，走 background-terminal 也不能执行（不松）
 *   - 之前能执行的，走 background-terminal 也能执行（不紧）
 *
 * 唯一**故意**不同的输入是 `cwd`（background 按入参 cwd 跑）和 `shell`
 * （自定义 shell 会被判为不可分析）—— 这两个是安全修复，不是行为漂移。
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { extractSubjects } from "../src/extract";
import { PermissionGuard } from "../src/guard";
import { tempWorkspace, testEnv } from "./helpers";

const workspace = tempWorkspace("parity-ws-");
const home = tempWorkspace("parity-home-");
const env = { ...testEnv, HOME: home } as Record<string, string | undefined>;

const KEY = join(home, ".ssh/id_rsa");
const WORK_FILE = join(workspace, "data.txt");
mkdirSync(join(home, ".ssh"), { recursive: true });
mkdirSync(join(workspace, ".cline"), { recursive: true });
writeFileSync(KEY, "PRIVATE-KEY", "utf8");
writeFileSync(WORK_FILE, "data", "utf8");

let policySeq = 0;
function guardFor(config: unknown): PermissionGuard {
	policySeq += 1;
	const path = join(workspace, `.cline/parity-${policySeq}.json`);
	writeFileSync(path, JSON.stringify(config), "utf8");
	return new PermissionGuard({
		workspaceRoot: workspace,
		home,
		env,
		identity: { osUser: "tester" },
		configPaths: [{ path, sourceRank: 100 }],
	});
}

/** v4：私钥 no_read / workspace 可删 / 其它只读（= 生产形态，带兜底组）。 */
const V4 = {
	version: 4,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	paths: [
		{ id: "key", path: `${home}/.ssh/**`, level: "no_read" },
		{ id: "ws", path: `${workspace}/**`, level: "delete" },
		{ id: "machine", path: "*", level: "read_only" },
	],
};

/** v3：同样的语义，用旧的 path 分组写法。 */
const V3 = {
	version: 3,
	defaults: { decision: "allow", unanalyzable: "ask" },
	allow_auto_approve: true,
	rules: [
		{ id: "deny-key", decision: "deny", path: [`${home}/.ssh/**`] },
		{
			id: "allow-ws",
			decision: "allow",
			path: [`${workspace}/**`],
			command: ["*"],
		},
	],
};

const COMMANDS = [
	// —— 读
	"ls -la",
	"cat data.txt",
	"cat /etc/hosts",
	"head -5 data.txt",
	"grep -rn ask src | head -5",
	"git status",
	"git log --oneline -3",
	"jq . package.json",
	// —— 写
	"echo x > out.txt",
	"echo x >> out.txt",
	"touch new.txt",
	"mkdir -p build",
	"cp data.txt copy.txt",
	"sed -i '' 's/a/b/' data.txt",
	// —— 删
	"rm -f data.txt",
	"rm -rf build",
	"mv data.txt moved.txt",
	"truncate -s 0 data.txt",
	// —— 受管路径
	`cat ${KEY}`,
	`rm -f ${KEY}`,
	"cat ~/.ssh/id_rsa",
	`echo x > ${KEY}`,
	// —— 解释器 / 内联
	`python3 -c "open('${KEY}').read()"`,
	`python3 -c "import os;os.remove('${KEY}')"`,
	`node -e "require('fs').readFileSync('${KEY}')"`,
	// —— 看不透 / 间接
	"echo x | xargs rm",
	"find . -delete",
	"find . -name '*.log' -exec rm {} +",
	`bash <<EOF\nrm -f ${KEY}\nEOF`,
	`bash <<EOF\nls -la\nEOF`,
	// —— 包装器 / 伪装
	`sudo rm -f ${KEY}`,
	`env FOO=1 rm -f ${KEY}`,
	`timeout 5 rm -f ${KEY}`,
	"! ls",
	`sh -c 'rm -f "$1"' _ ${KEY}`,
	// —— 变量 / 引号 / 相对路径
	"cat \"$SECRET_PATH\"",
	"cd /tmp && ls -la",
	"git -C . clean -fdx",
	// —— 深层命令
	"npm run build",
	"make release",
	"bun -e \"console.log(1)\"",
];

function extractionOf(toolName: string, command: string, cwd = workspace) {
	return extractSubjects({
		toolName,
		input: { command },
		cwd,
		workspaceRoots: [workspace],
		env,
	});
}

function subjectShape(extraction: ReturnType<typeof extractionOf>): string[] {
	return extraction.subjects
		.filter((subject) => subject.kind !== "tool")
		.map((subject) =>
			subject.kind === "command"
				? `cmd ${subject.program} [${subject.paths
						.map((entry) => `${entry.origin}:${entry.path}`)
						.sort()
						.join(",")}]`
				: `path ${subject.path}`,
		)
		.sort();
}

function opaqueShape(extraction: ReturnType<typeof extractionOf>): string[] {
	return extraction.opaque
		.map((line) => line.trim())
		.filter(Boolean)
		.sort();
}

describe("通道等价性：run_commands vs start_background_command", () => {
	const policies: Array<[string, unknown]> = [
		["v4（档位 + 兜底组）", V4],
		["v3（path 分组）", V3],
		// 真实在用的配置（repo 里的 machine 示例）也跑一遍，防止"示例策略与生产策略表现不同"
		[
			"machine 示例（生产形态）",
			JSON.parse(readFileSync("examples/permission-policy.machine.json", "utf8")),
		],
	];

	for (const [name, policy] of policies) {
		test(`${name}：判定 / 主体 / opaque 逐条一致（${COMMANDS.length} 条命令）`, () => {
			const guard = guardFor(policy);
			const mismatches: string[] = [];
			for (const command of COMMANDS) {
				const run = guard.evaluate({
					toolName: "run_commands",
					input: { command },
					cwd: workspace,
				}).result;
				const bg = guard.evaluate({
					toolName: "start_background_command",
					input: { command },
					cwd: workspace,
				}).result;
				if (run.decision !== bg.decision) {
					mismatches.push(
						`${JSON.stringify(command)} → run=${run.decision} bg=${bg.decision}`,
					);
					continue;
				}
				const a = extractionOf("run_commands", command);
				const b = extractionOf("start_background_command", command);
				if (subjectShape(a).join("|") !== subjectShape(b).join("|")) {
					mismatches.push(`${JSON.stringify(command)} → subject 不一致`);
				}
				if (opaqueShape(a).join("|") !== opaqueShape(b).join("|")) {
					mismatches.push(`${JSON.stringify(command)} → opaque 不一致`);
				}
			}
			expect(mismatches).toEqual([]);
		});
	}

	test("两个方向都成立：原本 deny 的仍 deny，原本 allow 的仍 allow", () => {
		const guard = guardFor(V4);
		const decide = (toolName: string, command: string) =>
			guard.evaluate({ toolName, input: { command }, cwd: workspace }).result
				.decision;

		const mustDeny = [
			`cat ${KEY}`,
			`rm -f ${KEY}`,
			`python3 -c "import os;os.remove('${KEY}')"`,
			`bash <<EOF\nrm -f ${KEY}\nEOF`,
			"find . -delete",
			"echo x | xargs rm",
			"cat \"$SECRET_PATH\"",
		];
		const mustAllow = [
			"ls -la",
			"cat data.txt",
			"git status",
			"echo x > out.txt",
		];

		for (const command of mustDeny) {
			expect(decide("run_commands", command)).toBe("deny");
			expect(decide("start_background_command", command)).toBe("deny");
		}
		for (const command of mustAllow) {
			expect(decide("run_commands", command)).toBe("allow");
			expect(decide("start_background_command", command)).toBe("allow");
		}
	});

	test("同一个 cwd 下判定一致（cwd 只是输入，不是漂移）", () => {
		const guard = guardFor(V4);
		const run = guard.evaluate({
			toolName: "run_commands",
			input: { command: "rm -f id_rsa" },
			cwd: join(home, ".ssh"),
		}).result;
		const bg = guard.evaluate({
			toolName: "start_background_command",
			input: { command: "rm -f id_rsa", cwd: join(home, ".ssh") },
			cwd: workspace,
		}).result;
		expect(bg.decision).toBe(run.decision);
		expect(bg.decision).toBe("deny");
	});

	test("故意的差异只有一个：自定义 shell 被判为不可分析", () => {
		const guard = guardFor(V4);
		const result = guard.evaluate({
			toolName: "start_background_command",
			input: { command: "ls -la", shell: "/tmp/not-a-shell" },
			cwd: workspace,
		}).result;
		expect(result.decision).not.toBe("allow");
		expect(result.unanalyzable.join(" ")).toContain("自定义 shell");
	});
});
