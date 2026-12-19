/**
 * `ask_approve` 的原生确认框（guard 自己弹，不依赖宿主审批面板）。
 *
 * 宿主的 ask 是 `policy.autoApprove=false` → `requestToolApproval`：在 Cline Desktop 等
 * 环境里这个审批面板可能不出、或者等一个永远不来的响应，会话就长时间挂住。
 * `ask_approve` 是用户显式要求的「执行前问一下」，所以这里直接用系统对话框：
 *   - 允许 → 放行本次调用
 *   - 拒绝 / 超时 → skip（模型看到拒绝原因）
 *   - 弹不出框（无 GUI / 无 osascript/zenity/powershell）→ "unavailable"，由调用方回退
 *
 * 环境变量：
 *   CLINE_PERMISSION_GUARD_CONFIRM=host     不弹原生框，回退宿主审批
 *   CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT  超时秒数（默认 300；0 = 不超时）
 */
import { spawnSync } from "node:child_process";
import { explain } from "./decide";
import type { DecisionResult } from "./types";

export type ConfirmResult = "approve" | "reject" | "timeout" | "unavailable";

export interface ConfirmPrompt {
	title: string;
	text: string;
	/** 0 = 不超时。 */
	timeoutSeconds: number;
}

export interface ConfirmRunResult {
	status: number | null;
	stdout: string;
	errorCode?: string;
}

export type ConfirmRunner = (
	command: string,
	args: string[],
	timeoutMs: number | undefined,
) => ConfirmRunResult;

export interface ConfirmDeps {
	platform?: NodeJS.Platform;
	run?: ConfirmRunner;
}

const DEFAULT_TIMEOUT_SECONDS = 300;

export function confirmTimeoutSeconds(
	env: Record<string, string | undefined>,
): number {
	const raw = env.CLINE_PERMISSION_GUARD_CONFIRM_TIMEOUT?.trim();
	if (!raw) {
		return DEFAULT_TIMEOUT_SECONDS;
	}
	const parsed = Number(raw);
	if (!Number.isFinite(parsed) || parsed < 0) {
		return DEFAULT_TIMEOUT_SECONDS;
	}
	return Math.floor(parsed);
}

/** `host` = 不弹原生框（回退宿主审批）；其它 = 原生确认框。 */
export function confirmMode(
	env: Record<string, string | undefined>,
): "dialog" | "host" {
	return env.CLINE_PERMISSION_GUARD_CONFIRM?.trim().toLowerCase() === "host"
		? "host"
		: "dialog";
}

/** 组装确认框文案（工具名 + 命中的主体 + 策略原因）。 */
export function buildConfirmPrompt(
	result: DecisionResult,
	toolName: string,
	env: Record<string, string | undefined>,
): ConfirmPrompt {
	const lines: string[] = [`工具: ${toolName}`];
	const subjects = result.perSubject.filter(
		(entry) => entry.subject.kind !== "tool",
	);
	for (const entry of subjects.slice(0, 5)) {
		lines.push(`- ${explain(entry.subject)}`.slice(0, 400));
	}
	if (result.reason) {
		lines.push(result.reason.slice(0, 500));
	}
	lines.push("", "以上操作被 ask_approve 拦下，允许本次执行？");
	return {
		title: "Cline permission-guard 权限确认",
		text: lines.join("\n").slice(0, 1500),
		timeoutSeconds: confirmTimeoutSeconds(env),
	};
}

function escapeAppleScript(text: string): string {
	return text
		.replace(/\\/g, "\\\\")
		.replace(/"/g, '\\"')
		.replace(/\r?\n/g, "\\n");
}

function escapePowerShell(text: string): string {
	return text.replace(/'/g, "''").replace(/\r/g, "");
}

const defaultRun: ConfirmRunner = (command, args, timeoutMs) => {
	try {
		const out = spawnSync(command, args, {
			encoding: "utf8",
			...(timeoutMs !== undefined ? { timeout: timeoutMs } : {}),
			stdio: ["ignore", "pipe", "pipe"],
		});
		return {
			status: out.status,
			stdout: String(out.stdout ?? ""),
			errorCode: (out.error as NodeJS.ErrnoException | undefined)?.code,
		};
	} catch (error) {
		return {
			status: null,
			stdout: "",
			errorCode: (error as NodeJS.ErrnoException | undefined)?.code ?? "SPAWN",
		};
	}
};

const APPROVE_LABEL = "允许";
const REJECT_LABEL = "拒绝";

function decideFromStatus(
	result: ConfirmRunResult,
	approveStatus: number,
	timeoutStatus?: number,
): ConfirmResult {
	if (result.errorCode === "ENOENT") {
		return "unavailable";
	}
	if (result.errorCode === "ETIMEDOUT") {
		return "timeout";
	}
	if (result.errorCode) {
		return "unavailable";
	}
	if (timeoutStatus !== undefined && result.status === timeoutStatus) {
		return "timeout";
	}
	return result.status === approveStatus ? "approve" : "reject";
}

/** 弹原生确认框（同步阻塞直到用户点按钮或超时）。 */
export function confirmAsk(
	prompt: ConfirmPrompt,
	deps: ConfirmDeps = {},
): ConfirmResult {
	const platform = deps.platform ?? process.platform;
	const run = deps.run ?? defaultRun;
	const seconds = prompt.timeoutSeconds;
	const spawnTimeoutMs = seconds > 0 ? (seconds + 15) * 1000 : undefined;

	if (platform === "darwin") {
		const script = `display dialog "${escapeAppleScript(prompt.text)}" with title "${escapeAppleScript(prompt.title)}" buttons {"${REJECT_LABEL}", "${APPROVE_LABEL}"} default button "${REJECT_LABEL}" cancel button "${REJECT_LABEL}" with icon caution${seconds > 0 ? ` giving up after ${seconds}` : ""}`;
		const result = run("/usr/bin/osascript", ["-e", script], spawnTimeoutMs);
		if (result.errorCode === "ENOENT") {
			// 少数环境 osascript 不在 /usr/bin：退回 PATH 查找。
			const fallback = run("osascript", ["-e", script], spawnTimeoutMs);
			if (fallback.errorCode === "ENOENT" || fallback.errorCode) {
				return fallback.errorCode === "ETIMEDOUT" ? "timeout" : "unavailable";
			}
			if (fallback.status === 0) {
				if (/gave up:\s*true/i.test(fallback.stdout)) return "timeout";
				if (fallback.stdout.includes(`button returned:${APPROVE_LABEL}`)) return "approve";
				return "reject";
			}
			return "reject";
		}
		if (result.errorCode === "ETIMEDOUT") {
			return "timeout";
		}
		if (result.errorCode) {
			return "unavailable";
		}
		if (result.status === 0) {
			if (/gave up:\s*true/i.test(result.stdout)) return "timeout";
			if (result.stdout.includes(`button returned:${APPROVE_LABEL}`)) return "approve";
			return "reject";
		}
		return "reject"; // 点「拒绝」/关窗：osascript 以非 0 退出
	}

	if (platform === "linux") {
		const zenityArgs = [
			"--question",
			`--title=${prompt.title}`,
			`--text=${prompt.text}`,
			`--ok-label=${APPROVE_LABEL}`,
			`--cancel-label=${REJECT_LABEL}`,
			...(seconds > 0 ? [`--timeout=${seconds}`] : []),
		];
		const zenity = run("zenity", zenityArgs, spawnTimeoutMs);
		if (zenity.errorCode !== "ENOENT") {
			return decideFromStatus(zenity, 0, 5);
		}
		const kdialog = run(
			"kdialog",
			["--title", prompt.title, "--yesno", prompt.text],
			spawnTimeoutMs,
		);
		if (kdialog.errorCode === "ENOENT") {
			return "unavailable";
		}
		return decideFromStatus(kdialog, 0);
	}

	if (platform === "win32") {
		const script = `Add-Type -AssemblyName System.Windows.Forms; $r = [System.Windows.Forms.MessageBox]::Show('${escapePowerShell(prompt.text)}', '${escapePowerShell(prompt.title)}', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning); Write-Output $r`;
		const result = run(
			"powershell.exe",
			["-NoProfile", "-NonInteractive", "-STA", "-Command", script],
			spawnTimeoutMs,
		);
		if (result.errorCode === "ENOENT" || result.errorCode) {
			return result.errorCode === "ETIMEDOUT" ? "timeout" : "unavailable";
		}
		if (result.status === 0 && /\bYes\b/i.test(result.stdout)) {
			return "approve";
		}
		return "reject";
	}

	return "unavailable";
}

/** 针对一次 ask_approve 判定弹确认框。 */
export function confirmAskResult(
	result: DecisionResult,
	toolName: string,
	env: Record<string, string | undefined>,
	deps: ConfirmDeps = {},
): ConfirmResult {
	return confirmAsk(buildConfirmPrompt(result, toolName, env), deps);
}
