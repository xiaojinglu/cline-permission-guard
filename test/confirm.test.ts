import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	buildConfirmPrompt,
	confirmAsk,
	confirmAskResult,
	confirmMode,
	confirmTimeoutSeconds,
	type ConfirmRunResult,
} from "../src/confirm";
import { runHook } from "../src/hook";
import type { DecisionResult } from "../src/types";

function fakeRun(responses: Record<string, ConfirmRunResult>) {
	const calls: Array<{ command: string; args: string[]; timeoutMs: number | undefined }> = [];
	const run = (command: string, args: string[], timeoutMs: number | undefined) => {
		calls.push({ command, args, timeoutMs });
		return responses[command] ?? { status: null, stdout: "", errorCode: "ENOENT" };
	};
	return { run, calls };
}

const prompt = { title: "T", text: "确认删除？", timeoutSeconds: 300 };

describe("confirmAsk：ask_approve 的原生确认框", () => {
	test("macOS：允许 = button returned:允许；拒绝 = cancel 非 0；gave up = 超时", () => {
		const approve = fakeRun({
			"/usr/bin/osascript": { status: 0, stdout: "button returned:允许, gave up:false\n" },
		});
		expect(confirmAsk(prompt, { platform: "darwin", run: approve.run })).toBe("approve");
		expect(approve.calls[0]?.command).toBe("/usr/bin/osascript");
		const script = approve.calls[0]?.args[1] ?? "";
		expect(script).toContain("display dialog");
		expect(script).toContain('buttons {"拒绝", "允许"}');
		expect(script).toContain("default button \"拒绝\""); // 默认按钮必须是拒绝（回车不误放行）
		expect(script).toContain("giving up after 300");
		expect(approve.calls[0]?.timeoutMs).toBe((300 + 15) * 1000);

		const reject = fakeRun({
			"/usr/bin/osascript": { status: 1, stdout: "execution error: User canceled. (-128)\n" },
		});
		expect(confirmAsk(prompt, { platform: "darwin", run: reject.run })).toBe("reject");

		const gaveUp = fakeRun({
			"/usr/bin/osascript": { status: 0, stdout: "button returned:, gave up:true\n" },
		});
		expect(confirmAsk(prompt, { platform: "darwin", run: gaveUp.run })).toBe("timeout");
	});

	test("macOS：spawn 超时=timeout；/usr/bin/osascript 不存在→PATH 兜底；都没有=unavailable", () => {
		const etimedout = fakeRun({
			"/usr/bin/osascript": { status: null, stdout: "", errorCode: "ETIMEDOUT" },
		});
		expect(confirmAsk(prompt, { platform: "darwin", run: etimedout.run })).toBe("timeout");

		const fallback = fakeRun({
			osascript: { status: 0, stdout: "button returned:允许, gave up:false\n" },
		});
		expect(confirmAsk(prompt, { platform: "darwin", run: fallback.run })).toBe("approve");
		expect(fallback.calls.map((call) => call.command)).toEqual(["/usr/bin/osascript", "osascript"]);

		const missing = fakeRun({});
		expect(confirmAsk(prompt, { platform: "darwin", run: missing.run })).toBe("unavailable");
	});

	test("macOS：文案里的引号/换行被正确转义（不会破坏 AppleScript）", () => {
		const run = fakeRun({
			"/usr/bin/osascript": { status: 0, stdout: "button returned:允许, gave up:false" },
		});
		confirmAsk({ title: 'a"b', text: '行1\n"quoted" \\ end', timeoutSeconds: 10 }, { platform: "darwin", run: run.run });
		const script = run.calls[0]?.args[1] ?? "";
		expect(script).toContain('\\"quoted\\"');
		expect(script).toContain("行1\\n");
		expect(script).toContain("\\\\ end");
	});

	test("Linux：zenity 0=允许 / 1=拒绝 / 5=超时 / ENOENT→kdialog", () => {
		expect(confirmAsk(prompt, { platform: "linux", run: fakeRun({ zenity: { status: 0, stdout: "" } }).run })).toBe("approve");
		expect(confirmAsk(prompt, { platform: "linux", run: fakeRun({ zenity: { status: 1, stdout: "" } }).run })).toBe("reject");
		expect(confirmAsk(prompt, { platform: "linux", run: fakeRun({ zenity: { status: 5, stdout: "" } }).run })).toBe("timeout");
		expect(
			confirmAsk(prompt, {
				platform: "linux",
				run: fakeRun({ kdialog: { status: 0, stdout: "" } }).run,
			}),
		).toBe("approve");
		expect(confirmAsk(prompt, { platform: "linux", run: fakeRun({}).run })).toBe("unavailable");
	});

	test("Windows：PowerShell Yes=允许 / No=拒绝 / ENOENT=unavailable / ETIMEDOUT=timeout", () => {
		expect(
			confirmAsk(prompt, {
				platform: "win32",
				run: fakeRun({ "powershell.exe": { status: 0, stdout: "Yes\r\n" } }).run,
			}),
		).toBe("approve");
		expect(
			confirmAsk(prompt, {
				platform: "win32",
				run: fakeRun({ "powershell.exe": { status: 0, stdout: "No\r\n" } }).run,
			}),
		).toBe("reject");
		expect(confirmAsk(prompt, { platform: "win32", run: fakeRun({}).run })).toBe("unavailable");
		expect(
			confirmAsk(prompt, {
				platform: "win32",
				run: fakeRun({ "powershell.exe": { status: null, stdout: "", errorCode: "ETIMEDOUT" } }).run,
			}),
		).toBe("timeout");
	});

	test("未知平台 → unavailable（调用方回退）", () => {
		expect(confirmAsk(prompt, { platform: "freebsd", run: fakeRun({}).run })).toBe("unavailable");
	});

	test("环境变量：超时默认 300s、可配；CONFIRM=host 切回宿主审批", () => {
		expect(confirmTimeoutSeconds({})).toBe(300);
		expect(confirmTimeoutSeconds({ CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT: "42" })).toBe(42);
		expect(confirmTimeoutSeconds({ CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT: "0" })).toBe(0);
		expect(confirmTimeoutSeconds({ CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT: "abc" })).toBe(300);
		expect(confirmMode({})).toBe("dialog");
		expect(confirmMode({ CLINE_PERMISSION_GUARD_CONFIRM: "host" })).toBe("host");
	});

	test("确认框文案带上工具名 / 主体 / 原因", () => {
		const result = {
			decision: "ask",
			ruleId: "awn.shell[1]",
			reason: "档位 write_no_delete 不允许脚本里的 rm",
			askApprove: true,
			perSubject: [
				{
					subject: {
						kind: "command",
						raw: "rm /tmp/x",
						program: "rm",
						argv: ["rm", "/tmp/x"],
						cwd: "/tmp",
						paths: [],
						deep: false,
					},
					decision: "ask",
				},
				{ subject: { kind: "tool", name: "run_commands" }, decision: "allow" },
			],
			unanalyzable: [],
		} satisfies DecisionResult;
		const built = buildConfirmPrompt(result, "run_commands", {});
		expect(built.text).toContain("run_commands");
		expect(built.text).toContain("cmd:rm /tmp/x");
		expect(built.text).toContain("档位 write_no_delete");
		expect(built.text).not.toContain("tool:run_commands");

		const run = fakeRun({
			"/usr/bin/osascript": { status: 0, stdout: "button returned:允许, gave up:false" },
		});
		expect(confirmAskResult(result, "run_commands", {}, { platform: "darwin", run: run.run })).toBe("approve");
	});
});

/** 端到端：ask_approve 的 ask 在确认框不可用或 CONFIRM=host 时的回退 / 拒绝路径。 */
describe("ask_approve 的确认接线（plugin / hook）", () => {
	const ws = realpathSync(mkdtempSync(join(tmpdir(), "confirm-ws-")));
	const AWN = join(ws, "awn");
	mkdirSync(AWN, { recursive: true });
	mkdirSync(join(ws, ".cline"), { recursive: true });
	writeFileSync(join(AWN, "a.txt"), "a");
	writeFileSync(
		join(ws, ".cline/permission-policy.json"),
		JSON.stringify({
			version: 4,
			defaults: { decision: "allow", unanalyzable: "ask" },
			allow_auto_approve: true,
			paths: [
				{ id: "awn", path: [`${AWN}`, `${AWN}/**`], level: "write_no_delete", ask_approve: true },
				{ id: "machine", path: "*", level: "write_no_delete" },
			],
		}),
	);
	const env = {
		...process.env,
		HOME: ws,
		CLINE_DIR: join(ws, ".cline-empty"),
	} as Record<string, string | undefined>;

	test("hook：CONFIRM=host 保持旧语义（ask 不输出）；普通 ask 不受影响", () => {
		const askApprove = runHook(
			{
				taskId: "t1",
				workspaceInfo: { rootPath: ws },
				preToolUse: {
					toolName: "run_commands",
					parameters: { command: `rm ${join(AWN, "a.txt")}` },
				},
			},
			{ env: { ...env, CLINE_PERMISSION_GUARD_CONFIRM: "host" } },
		);
		expect(askApprove.evaluation?.decision).toBe("ask");
		expect(askApprove.evaluation?.result.askApprove).toBe(true);
		expect(askApprove.output).toEqual({});

		const allow = runHook(
			{
				taskId: "t2",
				workspaceInfo: { rootPath: ws },
				preToolUse: {
					toolName: "run_commands",
					parameters: { command: `cat ${join(AWN, "a.txt")}` },
				},
			},
			{ env },
		);
		expect(allow.evaluation?.decision).toBe("allow");
	});
});
