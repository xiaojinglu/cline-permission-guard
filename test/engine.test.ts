import { describe, expect, test } from "bun:test";
import { symlinkSync } from "node:fs";
import { join } from "node:path";
import {
	canonicalize,
	matchGlob,
	realpathBestEffort,
} from "../src/paths";
import { parseShell } from "../src/shell";
import { tempWorkspace, testEnv } from "./helpers";

describe("paths", () => {
	test("expands ~ and resolves symlinked prefixes", () => {
		const resolved = canonicalize("~/notes.txt", { cwd: "/tmp", env: testEnv });
		expect(resolved.absolute).toBe("/Users/tester/notes.txt");
		expect(resolved.resolvable).toBe(true);

		const workspace = tempWorkspace();
		const link = join(workspace, "link");
		symlinkSync(workspace, link);
		const throughLink = canonicalize(`${link}/a/b.txt`, {
			cwd: workspace,
			env: testEnv,
		});
		expect(throughLink.realPath).toBe(join(workspace, "a/b.txt"));
	});

	test("marks unresolvable shell variables", () => {
		const resolved = canonicalize("$FOO/secret", { cwd: "/tmp", env: testEnv });
		expect(resolved.resolvable).toBe(false);
	});

	test("glob ** matches the prefix itself", () => {
		expect(matchGlob("/a/**", "/a")).toBe(true);
		expect(matchGlob("/a/**", "/a/b/c")).toBe(true);
		expect(matchGlob("/a/*.env", "/a/b/c.env")).toBe(false);
		expect(matchGlob("/a/**/*.env", "/a/b/c.env")).toBe(true);
	});

	test("realpathBestEffort resolves the existing prefix only", () => {
		const workspace = tempWorkspace();
		expect(realpathBestEffort(join(workspace, "missing/deep/file.txt"))).toBe(
			join(workspace, "missing/deep/file.txt"),
		);
	});
});

describe("shell parsing", () => {
	test("tracks cd before resolving bare arguments", () => {
		const parsed = parseShell("cd /etc && cat passwd", {
			cwd: "/repo",
			env: testEnv,
		});
		expect(parsed.commands).toHaveLength(1);
		expect(parsed.commands[0]?.program).toBe("cat");
		expect(parsed.commands[0]?.cwd).toBe("/etc");
	});

	test("captures redirection targets", () => {
		const parsed = parseShell("echo hi > ~/.ssh/authorized_keys", {
			cwd: "/repo",
			env: testEnv,
		});
		const target = parsed.commands[0]?.redirects[0]?.target.value ?? "";
		expect(target).toBe("~/.ssh/authorized_keys");
		// `~` is expanded during canonicalisation, not by the tokenizer.
		expect(canonicalize(target, { cwd: "/repo", env: testEnv }).realPath).toBe(
			"/Users/tester/.ssh/authorized_keys",
		);
	});

	test("descends into sh -c and command substitution", () => {
		const sh = parseShell('sh -c "rm -rf /srv"', { cwd: "/repo", env: testEnv });
		expect(sh.commands.map((command) => command.program)).toEqual(["rm"]);
		const substitution = parseShell("echo $(cat /etc/passwd)", {
			cwd: "/repo",
			env: testEnv,
		});
		expect(substitution.commands.map((command) => command.program)).toContain(
			"cat",
		);
	});

	test("re-parses a fully quoted command payload", () => {
		const wrapped = parseShell('"rm -rf /etc/nginx"', {
			cwd: "/repo",
			env: testEnv,
		});
		expect(wrapped.commands.map((command) => command.program)).toEqual(["rm"]);
		expect(wrapped.commands[0]?.argv.map((word) => word.value)).toEqual([
			"rm",
			"-rf",
			"/etc/nginx",
		]);
	});

	test("flags unanalyzable programs", () => {
		expect(
			parseShell("python -c 'print(1)'", { cwd: "/repo", env: testEnv }).opaque,
		).toHaveLength(1);
		expect(parseShell("xargs rm", { cwd: "/repo", env: testEnv }).opaque)
			.toHaveLength(1);
		expect(
			parseShell("find . -name '*.ts' -exec rm {} +", {
				cwd: "/repo",
				env: testEnv,
			}).opaque,
		).toHaveLength(1);
	});
});
