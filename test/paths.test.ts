import { describe, expect, test } from "bun:test";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
	canonicalize,
	canonicalizePattern,
	isWithin,
	matchGlob,
	realpathBestEffort,
} from "../src/paths";
import { tempWorkspace, testEnv } from "./helpers";

describe("path expansion", () => {
	test("expands ~ and ~/…", () => {
		expect(canonicalize("~", { cwd: "/x", env: testEnv }).absolute).toBe(
			"/Users/tester",
		);
		expect(canonicalize("~/a.txt", { cwd: "/x", env: testEnv }).absolute).toBe(
			"/Users/tester/a.txt",
		);
	});

	test("expands $HOME and ${HOME}", () => {
		expect(canonicalize("$HOME/a", { cwd: "/x", env: testEnv }).absolute).toBe(
			"/Users/tester/a",
		);
		expect(
			canonicalize("${HOME}/b", { cwd: "/x", env: testEnv }).absolute,
		).toBe("/Users/tester/b");
	});

	test("marks unknown variables unresolvable instead of guessing", () => {
		for (const raw of ["$SECRET_DIR/key", "${SECRET}/key", "~/$(whoami)/key"]) {
			const resolved = canonicalize(raw, { cwd: "/x", env: testEnv });
			expect(resolved.resolvable).toBe(false);
		}
	});

	test("marks ~otheruser unresolvable", () => {
		expect(canonicalize("~bob/key", { cwd: "/x", env: testEnv }).resolvable).toBe(
			false,
		);
	});

	test("strips shell quotes and keeps spaces", () => {
		const resolved = canonicalize('"/tmp/My File.txt"', {
			cwd: "/x",
			env: testEnv,
		});
		expect(resolved.absolute).toBe("/tmp/My File.txt");
		expect(resolved.resolvable).toBe(true);
	});
});

describe("path normalisation", () => {
	const workspace = tempWorkspace("cpg-paths-");

	test("resolves relative paths against the command cwd, not process.cwd()", () => {
		const resolved = canonicalize("sub/a.txt", { cwd: workspace, env: testEnv });
		expect(resolved.absolute).toBe(join(workspace, "sub/a.txt"));
	});

	test("normalises . and ..", () => {
		expect(
			canonicalize(`${workspace}/sub/../file.txt`, {
				cwd: workspace,
				env: testEnv,
			}).absolute,
		).toBe(join(workspace, "file.txt"));
		// .. can escape the workspace — exactly what policy has to see.
		const escaped = canonicalize("../outside.txt", {
			cwd: workspace,
			env: testEnv,
		});
		expect(escaped.absolute).toBe(join(dirname(workspace), "outside.txt"));
		expect(isWithin(escaped.realPath, workspace)).toBe(false);
	});

	test("collapses duplicate and trailing slashes", () => {
		const resolved = canonicalize(`${workspace}//a///b/`, {
			cwd: workspace,
			env: testEnv,
		});
		expect(resolved.absolute).toBe(join(workspace, "a/b"));
	});

	test("keeps the not-yet-existing tail after resolving the existing prefix", () => {
		const resolved = canonicalize(`${workspace}/nope/very/deep/file.txt`, {
			cwd: workspace,
			env: testEnv,
		});
		expect(resolved.existed).toBe(false);
		expect(resolved.realPath).toBe(join(workspace, "nope/very/deep/file.txt"));
	});

	test("realpathBestEffort is idempotent", () => {
		const once = realpathBestEffort(join(workspace, "x/y"));
		expect(realpathBestEffort(once)).toBe(once);
	});

	test("normalises macOS NFD names to NFC", () => {
		const nfc = "café.txt";
		writeFileSync(join(workspace, nfc.normalize("NFD")), "x", "utf8");
		expect(canonicalize(join(workspace, nfc), { cwd: workspace, env: testEnv }).realPath)
			.toBe(join(workspace, nfc));
	});

	test("treats /tmp and /private/tmp as the same path on macOS", () => {
		if (process.platform !== "darwin") return;
		expect(canonicalize("/tmp/x", { cwd: "/", env: testEnv }).realPath).toBe(
			canonicalize("/private/tmp/x", { cwd: "/", env: testEnv }).realPath,
		);
	});
});

describe("symlink handling", () => {
	test("a symlinked file resolves to its real target outside the workspace", () => {
		const workspace = tempWorkspace("cpg-ws-");
		const home = tempWorkspace("cpg-home-");
		writeFileSync(join(home, "id_rsa"), "PRIVATE", "utf8");
		symlinkSync(join(home, "id_rsa"), join(workspace, "innocent.txt"));

		const resolved = canonicalize(join(workspace, "innocent.txt"), {
			cwd: workspace,
			env: { ...testEnv, HOME: home },
		});
		expect(resolved.realPath).toBe(join(home, "id_rsa"));
		expect(isWithin(resolved.realPath, workspace)).toBe(false);
	});

	test("a symlinked directory in the middle resolves too", () => {
		const workspace = tempWorkspace("cpg-ws-");
		const home = tempWorkspace("cpg-home-");
		mkdirSync(join(home, "secrets"), { recursive: true });
		writeFileSync(join(home, "secrets", "key.pem"), "PRIVATE", "utf8");
		symlinkSync(home, join(workspace, "out"));

		const resolved = canonicalize(join(workspace, "out/secrets/key.pem"), {
			cwd: workspace,
			env: { ...testEnv, HOME: home },
		});
		expect(resolved.realPath).toBe(join(home, "secrets/key.pem"));
	});

	test("policy patterns resolve the symlinked static prefix the same way", () => {
		const workspace = tempWorkspace("cpg-ws-");
		const home = tempWorkspace("cpg-home-");
		mkdirSync(join(home, "secrets"), { recursive: true });
		symlinkSync(home, join(workspace, "link"));

		const env = { ...testEnv, HOME: home };
		const globPattern = canonicalizePattern(`${workspace}/link/secrets/**`, {
			cwd: workspace,
			env,
		});
		const exactPattern = canonicalizePattern(`${workspace}/link/secrets/key.pem`, {
			cwd: workspace,
			env,
		});
		expect(globPattern).toBe(join(home, "secrets/**"));
		expect(exactPattern).toBe(join(home, "secrets/key.pem"));
	});
});

describe("glob semantics", () => {
	test("`**` matches the prefix itself and any depth", () => {
		expect(matchGlob("/a/**", "/a")).toBe(true);
		expect(matchGlob("/a/**", "/a/b")).toBe(true);
		expect(matchGlob("/a/**", "/a/b/c/d")).toBe(true);
		expect(matchGlob("/a/**", "/ab")).toBe(false);
	});

	test("`**/` matches zero or more segments", () => {
		expect(matchGlob("/a/**/x.ts", "/a/x.ts")).toBe(true);
		expect(matchGlob("/a/**/x.ts", "/a/b/c/x.ts")).toBe(true);
	});

	test("`*` never crosses a separator", () => {
		expect(matchGlob("/a/*.env", "/a/b.env")).toBe(true);
		expect(matchGlob("/a/*.env", "/a/b/c.env")).toBe(false);
	});

	test("`?` and character classes", () => {
		expect(matchGlob("/a/b?.ts", "/a/b1.ts")).toBe(true);
		expect(matchGlob("/a/b?.ts", "/a/b12.ts")).toBe(false);
		expect(matchGlob("/a/[bc].ts", "/a/c.ts")).toBe(true);
		expect(matchGlob("/a/[!bc].ts", "/a/c.ts")).toBe(false);
	});

	test("case sensitivity is opt-in", () => {
		expect(matchGlob("/A/B/**", "/a/b/c")).toBe(false);
		expect(matchGlob("/A/B/**", "/a/b/c", { caseInsensitive: true })).toBe(true);
		expect(
			matchGlob("/A/**", "/a/secret", {
				caseInsensitive: process.platform === "darwin",
			}),
		).toBe(process.platform === "darwin");
	});

	test("windows-style separators are normalised", () => {
		expect(matchGlob("C:/Users/me/**", "C:\\Users\\me\\a.txt")).toBe(true);
	});
});

describe("workspace containment", () => {
	const workspace = "/Users/me/repo";

	test("sibling directories with a shared prefix are not contained", () => {
		expect(isWithin("/Users/me/repo/a.ts", workspace)).toBe(true);
		expect(isWithin("/Users/me/repo", workspace)).toBe(true);
		expect(isWithin("/Users/me/repo-secrets/key", workspace)).toBe(false);
		expect(isWithin("/Users/me", workspace)).toBe(false);
	});

	test("empty inputs are never contained", () => {
		expect(isWithin("", workspace)).toBe(false);
		expect(isWithin("/a/b", "")).toBe(false);
	});
});

