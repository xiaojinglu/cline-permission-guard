import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { extractSubjects } from "../src/extract";
import { canonicalize } from "../src/paths";
import type { Subject } from "../src/types";
import { evaluate, tempWorkspace, testEnv, writePolicy } from "./helpers";

const workspace = tempWorkspace("cpg-extract-");
mkdirSync(join(workspace, "secrets"), { recursive: true });
mkdirSync(join(workspace, "src"), { recursive: true });
writeFileSync(join(workspace, "secrets/a.pem"), "x", "utf8");
writeFileSync(join(workspace, "secrets/b.pem"), "x", "utf8");
writeFileSync(join(workspace, "My File.txt"), "x", "utf8");

function extract(toolName: string, input: unknown) {
	return extractSubjects({
		toolName,
		input,
		cwd: workspace,
		workspaceRoots: [workspace],
		env: testEnv,
	});
}

function pathSubjects(subjects: Subject[]): string[] {
	return subjects
		.filter(
			(subject): subject is Extract<Subject, { kind: "path" }> =>
				subject.kind === "path",
		)
		.map((subject) => subject.realPath);
}

function commandPaths(subjects: Subject[]): string[] {
	const command = subjects.find((subject) => subject.kind === "command");
	return command?.kind === "command"
		? command.paths.map((entry) => entry.path)
		: [];
}

describe("read_files path shapes", () => {
	const expected = join(workspace, "src/index.ts");

	test("accepts every documented input shape", () => {
		const shapes: unknown[] = [
			expected,
			[expected],
			{ files: [expected] },
			{ files: [{ path: expected }] },
			{ paths: [expected] },
			{ file_paths: [expected] },
		];
		for (const shape of shapes) {
			expect(pathSubjects(extract("read_files", shape).subjects)).toEqual([
				expected,
			]);
		}
	});

	test("resolves relative paths against the workspace", () => {
		writeFileSync(join(workspace, "src/rel.txt"), "x", "utf8");
		expect(pathSubjects(extract("read_files", "src/rel.txt").subjects)).toEqual([
			join(workspace, "src/rel.txt"),
		]);
	});
});

describe("editor / apply_patch paths", () => {
	test("editor takes input.path", () => {
		expect(
			pathSubjects(
				extract("editor", { path: join(workspace, "src/a.ts"), new_text: "x" })
					.subjects,
			),
		).toEqual([join(workspace, "src/a.ts")]);
	});

	test("apply_patch collects every header including Move to", () => {
		const patch = [
			"*** Begin Patch",
			`*** Add File: ${join(workspace, "src/new.ts")}`,
			"+x",
			`*** Update File: ${join(workspace, "src/old.ts")}`,
			`*** Move to: ${join(workspace, "src/moved.ts")}`,
			`*** Delete File: ${join(workspace, "src/gone.ts")}`,
			"*** End Patch",
		].join("\n");
		expect(pathSubjects(extract("apply_patch", { input: patch }).subjects)).toEqual(
			[
				join(workspace, "src/new.ts"),
				join(workspace, "src/old.ts"),
				join(workspace, "src/moved.ts"),
				join(workspace, "src/gone.ts"),
			],
		);
	});

	test("absolute path with spaces survives quoting and tokenising", () => {
		const parsed = extract(
			"run_commands",
			`cat "${join(workspace, "My File.txt")}"`,
		);
		expect(commandPaths(parsed.subjects)).toEqual([
			join(workspace, "My File.txt"),
		]);
	});
});

describe("run_commands path extraction", () => {
	test("handles string, array and structured argv forms", () => {
		const expected = join(workspace, "secrets/a.pem");
		const inputs: unknown[] = [
			`cat ${expected}`,
			[`cat ${expected}`],
			{ commands: [`cat ${expected}`] },
			{ command: "cat", args: [expected] },
		];
		for (const input of inputs) {
			expect(commandPaths(extract("run_commands", input).subjects)).toEqual([
				expected,
			]);
		}
	});

	test("uses the tracked cd for bare arguments", () => {
		const parsed = extract("run_commands", "cd /etc && cat passwd");
		const command = parsed.subjects.find((s) => s.kind === "command");
		expect(command?.kind === "command" ? command.cwd : undefined).toBe("/etc");
		// /etc is a symlink to /private/etc on macOS — the guard reports the real path.
		expect(commandPaths(parsed.subjects)).toEqual([
			canonicalize("/etc/passwd", { cwd: "/", env: testEnv }).realPath,
		]);
	});

	test("redirection targets become path subjects", () => {
		const parsed = extract(
			"run_commands",
			`echo pwned > ${join(workspace, "secrets/authorized_keys")}`,
		);
		expect(commandPaths(parsed.subjects)).toContain(
			join(workspace, "secrets/authorized_keys"),
		);
	});

	test("expands globs before matching", () => {
		const parsed = extract("run_commands", "rm -rf secrets/*");
		expect(commandPaths(parsed.subjects)).toContain(
			join(workspace, "secrets/a.pem"),
		);
		expect(commandPaths(parsed.subjects)).toContain(
			join(workspace, "secrets/b.pem"),
		);
	});

	test("unknown / MCP tools fall back to generic key extraction", () => {
		const subjects = extract("mcp_filesystem_read_file", { path: "/etc/hosts" })
			.subjects;
		expect(pathSubjects(subjects)).toEqual([
			canonicalize("/etc/hosts", { cwd: "/", env: testEnv }).realPath,
		]);
	});

	test("inline interpreter code is reported as unanalyzable", () => {
		expect(extract("run_commands", "python -c 'print(1)'").opaque).toHaveLength(1);
	});

	test("bare numbers are counts, not paths", () => {
		writeFileSync(join(workspace, "src/log.txt"), "x", "utf8");
		const parsed = extract(
			"run_commands",
			`tail -n 2 ${join(workspace, "src/log.txt")}`,
		);
		expect(commandPaths(parsed.subjects)).toEqual([join(workspace, "src/log.txt")]);
	});
});

describe("end-to-end path policy", () => {
	writePolicy(workspace, {
		defaults: { decision: "allow", unanalyzable: "ask" },
		rules: [
			{
				id: "deny-secrets",
				decision: "deny",
				path: [join(workspace, "secrets/**")],
			},
		],
	});

	test("glob-expanded command arguments cannot dodge a deny rule", () => {
		expect(
			evaluate({
				workspace,
				toolName: "run_commands",
				input: "rm -rf secrets/*",
			}).result.decision,
		).toBe("deny");
	});

	test("redirection into a protected path is denied", () => {
		expect(
			evaluate({
				workspace,
				toolName: "run_commands",
				input: `echo pwned > ${join(workspace, "secrets/authorized_keys")}`,
			}).result.decision,
		).toBe("deny");
	});

	test("paths with no matching rule fall through to defaults", () => {
		const allowed = evaluate({
			workspace,
			toolName: "read_files",
			input: "/etc/hosts",
		}).result;
		expect(allowed.decision).toBe("allow");
		expect(allowed.ruleId).toBeUndefined();
	});
});

/**
 * 包装器（sudo / env / nohup / nice …）是**程序位之前的词**，不是被操作的路径。
 * 曾经把 `sudo` 解析成 `<cwd>/sudo`，导致 `sudo rm -rf /tmp/x` 被 cwd 所在路径组放行。
 */
describe("包装器不算路径", () => {
	const commandPaths = (command: string): string[] => {
		const { subjects } = extract("run_commands", command);
		return subjects
			.filter(
				(subject): subject is Extract<Subject, { kind: "command" }> =>
					subject.kind === "command",
			)
			.flatMap((subject) => subject.paths.map((entry) => entry.path));
	};

	test("sudo 不会被当成 <cwd>/sudo", () => {
		const paths = commandPaths("sudo rm -rf /tmp/x");
		expect(paths.some((path) => path.endsWith("/sudo"))).toBe(false);
		expect(paths.some((path) => path.endsWith("/tmp/x"))).toBe(true);
	});

	test("env / nohup / nice 同理", () => {
		for (const command of [
			"env FOO=1 rm -rf /tmp/x",
			"nohup rm -rf /tmp/x",
			"nice -n 5 rm -rf /tmp/x",
		]) {
			const paths = commandPaths(command);
			for (const wrapper of ["/env", "/nohup", "/nice", "/FOO=1"]) {
				expect(paths.some((path) => path.endsWith(wrapper))).toBe(false);
			}
			expect(paths.some((path) => path.endsWith("/tmp/x"))).toBe(true);
		}
	});

	test("但环境变量赋值里的路径仍然抽出来", () => {
		const key = join(workspace, "secrets/a.pem");
		const paths = commandPaths(`TARGET=${key} python evil.py`);
		expect(paths).toContain(key);
	});
});

