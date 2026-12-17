/**
 * 档位**覆盖率测试**：
 *   1) 四档是阶梯（每档 allow 是下一档的合集，增量互斥）
 *   2) examples/permission-policy.json 的 levels 与 src/levels.ts 完全同步
 *   3) 命令语料：每条命令都被"最小允许档位"精确归类（不漏、不越权）
 *   4) API 语料（Python / Java / Shell / Node）：词表 100% 命中且 kind 正确
 *   5) 良性语料：0 误报
 * 运行：bun test test/levels-coverage.test.ts
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { matchesCommand } from "../src/decide";
import {
	API_RULES,
	BUILTIN_LEVELS,
	LEVEL_API_KINDS,
	LEVEL_LADDER,
} from "../src/levels";
import { detectLangs, scanApis } from "../src/scan";
import type { ApiKind } from "../src/types";

type CommandSubject = Parameters<typeof matchesCommand>[1];

function subject(raw: string): CommandSubject {
	const argv = raw.trim().split(/\s+/);
	return {
		kind: "command",
		raw,
		program: basename(argv[0] ?? ""),
		argv,
		cwd: "/tmp",
		paths: [],
		deep: false,
	};
}

/** 这条命令在哪个档位开始被允许（none = 四档都不允许）。 */
function minLevel(raw: string): string {
	for (const level of LEVEL_LADDER) {
		const allow = BUILTIN_LEVELS[level]?.shellCommands.allow ?? [];
		if (allow.some((pattern) => matchesCommand(pattern, subject(raw), false))) {
			return level;
		}
	}
	return "none";
}

const KIND_OF_LEVEL: Record<string, ApiKind | "none"> = {
	no_read: "none",
	read_only: "read",
	write_no_delete: "write",
	delete: "delete",
	none: "none",
};

describe("档位结构：阶梯与合集", () => {
	test("四档 allow 逐级包含（合集），且增量互斥", () => {
		for (let index = 1; index < LEVEL_LADDER.length; index += 1) {
			const lower = BUILTIN_LEVELS[LEVEL_LADDER[index - 1]]!;
			const higher = BUILTIN_LEVELS[LEVEL_LADDER[index]]!;
			for (const pattern of lower.shellCommands.allow) {
				expect(higher.shellCommands.allow).toContain(pattern);
			}
			for (const tool of lower.clineTools.allow) {
				expect(higher.clineTools.allow).toContain(tool);
			}
			for (const kind of lower.apis?.allowKinds ?? []) {
				expect(higher.apis?.allowKinds).toContain(kind);
			}
			// 增量必须非空，否则两档其实是一档
			expect(higher.shellCommands.allow.length).toBeGreaterThan(
				lower.shellCommands.allow.length,
			);
		}
	});

	test("no_read 是空集", () => {
		expect(BUILTIN_LEVELS.no_read!.shellCommands.allow).toEqual([]);
		expect(BUILTIN_LEVELS.no_read!.clineTools.allow).toEqual([]);
		expect(BUILTIN_LEVELS.no_read!.apis?.allowKinds).toEqual([]);
	});

	test("write_no_delete 允许 write 但不允许 delete（I4）", () => {
		const kinds = BUILTIN_LEVELS.write_no_delete!.apis?.allowKinds ?? [];
		expect(kinds).toContain("write");
		expect(kinds).not.toContain("delete");
		expect(LEVEL_API_KINDS.write_no_delete).toEqual(["read", "write"]);
	});

	test("examples/permission-policy.json 的 levels 与内置档位完全同步", () => {
		const example = JSON.parse(
			readFileSync("examples/permission-policy.json", "utf8"),
		) as { levels: Record<string, Record<string, unknown>> };
		for (const [name, definition] of Object.entries(BUILTIN_LEVELS)) {
			const inExample = example.levels[name];
			expect(inExample).toBeDefined();
			expect((inExample as { shell_commands: { allow: string[] } }).shell_commands.allow)
				.toEqual(definition.shellCommands.allow);
			expect((inExample as { cline_tools: { allow: string[] } }).cline_tools.allow)
				.toEqual(definition.clineTools.allow);
			expect((inExample as { apis: { allowKinds: string[] } }).apis.allowKinds)
				.toEqual(definition.apis?.allowKinds ?? []);
		}
	});
});

/** 命令语料：标注它应该落在哪一档（read / write / delete / none）。 */
const COMMAND_CORPUS: Array<{ raw: string; kind: ApiKind | "none" }> = [
	// ── read
	{ raw: "cat /x", kind: "read" },
	{ raw: "head -n 5 /x", kind: "read" },
	{ raw: "tail -f /x", kind: "read" },
	{ raw: "less /x", kind: "read" },
	{ raw: "stat /x", kind: "read" },
	{ raw: "ls -la /x", kind: "read" },
	{ raw: "du -sh /x", kind: "read" },
	{ raw: "df -h", kind: "read" },
	{ raw: "file /x", kind: "read" },
	{ raw: "wc -l /x", kind: "read" },
	{ raw: "md5sum /x", kind: "read" },
	{ raw: "sha256sum /x", kind: "read" },
	{ raw: "xxd /x", kind: "read" },
	{ raw: "od -c /x", kind: "read" },
	{ raw: "strings /x", kind: "read" },
	{ raw: "zcat a.gz", kind: "read" },
	{ raw: "base64 /x", kind: "read" },
	{ raw: "diff a b", kind: "read" },
	{ raw: "cmp a b", kind: "read" },
	{ raw: "grep -r foo /x", kind: "read" },
	{ raw: "rg foo", kind: "read" },
	{ raw: "cut -d, -f1 /x", kind: "read" },
	{ raw: "sort /x", kind: "read" },
	{ raw: "uniq /x", kind: "read" },
	{ raw: "jq . /x", kind: "read" },
	{ raw: "yq . /x", kind: "read" },
	{ raw: "xmllint --noout /x", kind: "read" },
	{ raw: "tree /x", kind: "read" },
	{ raw: "readlink -f /x", kind: "read" },
	{ raw: "realpath /x", kind: "read" },
	{ raw: "getfacl /x", kind: "read" },
	{ raw: "lsattr /x", kind: "read" },
	{ raw: "which python", kind: "read" },
	{ raw: "id", kind: "read" },
	{ raw: "whoami", kind: "read" },
	{ raw: "uname -a", kind: "read" },
	{ raw: "date", kind: "read" },
	{ raw: "printenv", kind: "read" },
	{ raw: "find /x -name '*.py'", kind: "read" },
	{ raw: "sed 's/a/b/' /x", kind: "read" },
	{ raw: "tar -tf a.tar", kind: "read" },
	{ raw: "git log --oneline", kind: "read" },
	{ raw: "git status", kind: "read" },
	{ raw: "git diff", kind: "read" },
	{ raw: "git blame /x", kind: "read" },
	{ raw: "git ls-files", kind: "read" },
	{ raw: "git rev-parse HEAD", kind: "read" },
	{ raw: "git cat-file -p HEAD", kind: "read" },
	// ── write
	{ raw: "cp a b", kind: "write" },
	{ raw: "install -m 644 a b", kind: "write" },
	{ raw: "rsync -a a b", kind: "write" },
	{ raw: "scp a host:b", kind: "write" },
	{ raw: "mktemp", kind: "write" },
	{ raw: "mkdir -p d", kind: "write" },
	{ raw: "touch /x", kind: "write" },
	{ raw: "tee /x", kind: "write" },
	{ raw: "patch -p1 < p.diff", kind: "write" },
	{ raw: "ed /x", kind: "write" },
	{ raw: "sed -i s/a/b/ /x", kind: "write" },
	{ raw: "perl -pi -e s/a/b/ /x", kind: "write" },
	{ raw: "chmod 644 /x", kind: "write" },
	{ raw: "chown u:g /x", kind: "write" },
	{ raw: "chgrp g /x", kind: "write" },
	{ raw: "setfacl -m u:a:r /x", kind: "write" },
	{ raw: "xattr -w k v /x", kind: "write" },
	{ raw: "gzip /x", kind: "write" },
	{ raw: "gunzip /x.gz", kind: "write" },
	{ raw: "zip a.zip a", kind: "write" },
	{ raw: "unzip a.zip", kind: "write" },
	{ raw: "7z a a.7z a", kind: "write" },
	{ raw: "tar -cf a.tar a", kind: "write" },
	{ raw: "tar -xf a.tar", kind: "write" },
	{ raw: "curl -o out http://x", kind: "write" },
	{ raw: "curl -O http://x", kind: "write" },
	{ raw: "wget http://x", kind: "write" },
	{ raw: "npm install", kind: "write" },
	{ raw: "pip install x", kind: "write" },
	{ raw: "bun add x", kind: "write" },
	{ raw: "git add .", kind: "write" },
	{ raw: "git commit -m x", kind: "write" },
	{ raw: "git checkout main", kind: "write" },
	{ raw: "git stash", kind: "write" },
	// ── delete
	{ raw: "rm -f /x", kind: "delete" },
	{ raw: "unlink /x", kind: "delete" },
	{ raw: "rmdir d", kind: "delete" },
	{ raw: "shred -u /x", kind: "delete" },
	{ raw: "mv a b", kind: "delete" },
	{ raw: "truncate -s 0 /x", kind: "write" },
	{ raw: "find /x -delete", kind: "delete" },
	{ raw: "find /x -exec rm {} ;", kind: "delete" },
	{ raw: "tar --delete -f a.tar a", kind: "delete" },
	{ raw: "zip -d a.zip a", kind: "delete" },
	{ raw: "rsync -a --delete a b", kind: "delete" },
	{ raw: "git reset --hard", kind: "delete" },
	{ raw: "git clean -fd", kind: "delete" },
	{ raw: "git rm /x", kind: "delete" },
	{ raw: "npm uninstall x", kind: "delete" },
	{ raw: "pip uninstall x", kind: "delete" },
	{ raw: "docker rm c", kind: "delete" },
	// ── 解释器 / 构建工具：从 write 档起允许（read_only 不执行任意代码）
	{ raw: "python x.py", kind: "write" },
	{ raw: "bash x.sh", kind: "write" },
	{ raw: "bun test", kind: "write" },
	{ raw: "npm run build", kind: "write" },
	{ raw: "make", kind: "write" },
	// ── git 全局参数形态（-C <path>）也要被正确归类
	{ raw: "git -C /tmp log", kind: "read" },
	{ raw: "git -C /tmp status", kind: "read" },
	{ raw: "git -C /tmp commit -m x", kind: "write" },
	{ raw: "git -C /tmp reset --hard", kind: "delete" },
	{ raw: "cd /tmp", kind: "read" },
	// ── 不进任何档（故意留空，靠 I2 兜底 deny）
	{ raw: "sudo ls", kind: "none" },
	{ raw: "awk '{print}' /x", kind: "none" },
	{ raw: "ln -s a b", kind: "none" },
	{ raw: "dd if=a of=b", kind: "none" },
	{ raw: "docker run x", kind: "none" },
	{ raw: "xargs rm", kind: "none" },
	{ raw: "sh -c 'rm x'", kind: "none" },
	{ raw: "curl http://x", kind: "none" },
	{ raw: "git push origin main", kind: "none" },
];

describe("命令语料覆盖率", () => {
	test("每条命令都被「最小允许档位」精确归类（不漏、不越权）", () => {
		const wrong: string[] = [];
		const counts: Record<string, number> = { read: 0, write: 0, delete: 0, none: 0 };
		for (const entry of COMMAND_CORPUS) {
			const got = KIND_OF_LEVEL[minLevel(entry.raw)];
			counts[entry.kind] = (counts[entry.kind] ?? 0) + 1;
			if (got !== entry.kind) {
				wrong.push(`${entry.raw} → 期望 ${entry.kind}，实际 ${got}`);
			}
		}
		console.log(
			`[命令语料] 共 ${COMMAND_CORPUS.length} 条：read=${counts.read} write=${counts.write} delete=${counts.delete} 不进档=${counts.none}`,
		);
		expect(wrong).toEqual([]);
	});

	test("语料里没有任何一条「四档都不允许但本该允许」", () => {
		const leaks = COMMAND_CORPUS.filter(
			(entry) => entry.kind !== "none" && minLevel(entry.raw) === "none",
		);
		expect(leaks).toEqual([]);
	});
});


type ApiEntry = {
	lang: "python" | "java" | "shell" | "node";
	kind: ApiKind | "opaque";
	code: string;
};

/** API 语料：标注语言与期望的操作类别。 */
const API_CORPUS: ApiEntry[] = [
	// ── Python
	{ lang: "python", kind: "read", code: `open("/x").read()` },
	{ lang: "python", kind: "read", code: `Path("/x").read_text()` },
	{ lang: "python", kind: "read", code: `os.listdir("/x")` },
	{ lang: "python", kind: "read", code: `glob.glob("/x/*.py")` },
	{ lang: "python", kind: "read", code: `os.stat("/x")` },
	{ lang: "python", kind: "read", code: `os.path.getsize("/x")` },
	{ lang: "python", kind: "read", code: `json.load(open("/x"))` },
	{ lang: "python", kind: "read", code: `pandas.read_csv("/x")` },
	{ lang: "python", kind: "read", code: `mmap.mmap(fd, 0)` },
	{ lang: "python", kind: "write", code: `open("/x", "w").write("a")` },
	{ lang: "python", kind: "write", code: `Path("/x").write_text("a")` },
	{ lang: "python", kind: "write", code: `os.makedirs("/x")` },
	{ lang: "python", kind: "write", code: `os.chmod("/x", 0o644)` },
	{ lang: "python", kind: "write", code: `shutil.copy("/x", "/y")` },
	{ lang: "python", kind: "write", code: `tarfile.open("/x", "w").add("/y")` },
	{ lang: "python", kind: "write", code: `zipfile.ZipFile("/x", "w").write("/y")` },
	{ lang: "python", kind: "write", code: `json.dump({"a": 1}, open("/x", "w"))` },
	{ lang: "python", kind: "write", code: `df.to_csv("/x")` },
	{ lang: "python", kind: "write", code: `tempfile.mkstemp()` },
	{ lang: "python", kind: "write", code: `os.open("/x", os.O_WRONLY)` },
	{ lang: "python", kind: "delete", code: `os.remove("/x")` },
	{ lang: "python", kind: "delete", code: `shutil.rmtree("/x")` },
	{ lang: "python", kind: "delete", code: `Path("/x").unlink()` },
	{ lang: "python", kind: "write", code: `os.truncate("/x", 0)` },
	{ lang: "python", kind: "delete", code: `os.rename("/x", "/y")` },
	{ lang: "python", kind: "delete", code: `shutil.move("/x", "/y")` },
	{ lang: "python", kind: "opaque", code: `exec(base64.b64decode(b"cHJpbnQoMSk="))` },
	{ lang: "python", kind: "opaque", code: `__import__("os").system("rm -f /x")` },
	{ lang: "python", kind: "opaque", code: `subprocess.run(["rm", "-f", "/x"])` },
	{ lang: "python", kind: "opaque", code: `p = os.environ["HOME"] + "/x"` },
	{ lang: "python", kind: "opaque", code: `p = "".join(chr(c) for c in [47, 120])` },
	{ lang: "python", kind: "opaque", code: `requests.post(url, data=open("/x").read())` },
	{ lang: "python", kind: "opaque", code: `p = "x"[::-1]` },
	{ lang: "python", kind: "opaque", code: `os.getenv("HOME")` },
	{ lang: "python", kind: "opaque", code: `sys.argv[1]` },
	{ lang: "python", kind: "opaque", code: `target = input()` },
	// ── Java
	{ lang: "java", kind: "read", code: `Files.readAllBytes(Path.of("/x"))` },
	{ lang: "java", kind: "read", code: `new FileInputStream("/x")` },
	{ lang: "java", kind: "read", code: `File.listFiles()` },
	{ lang: "java", kind: "read", code: `Files.walk(Path.of("/x"))` },
	{ lang: "java", kind: "read", code: `ImageIO.read(new File("/x"))` },
	{ lang: "java", kind: "write", code: `Files.write(Path.of("/x"), bytes)` },
	{ lang: "java", kind: "write", code: `new FileOutputStream("/x")` },
	{ lang: "java", kind: "write", code: `Files.createDirectories(Path.of("/x"))` },
	{ lang: "java", kind: "write", code: `Files.copy(src, dst)` },
	{ lang: "java", kind: "write", code: `new RandomAccessFile("/x", "rw")` },
	{ lang: "java", kind: "write", code: `File.createNewFile()` },
	{ lang: "java", kind: "delete", code: `Files.delete(Path.of("/x"))` },
	{ lang: "java", kind: "delete", code: `file.delete()` },
	{ lang: "java", kind: "delete", code: `Files.move(a, b)` },
	{ lang: "java", kind: "delete", code: `new File("/a").renameTo(new File("/b"))` },
	{ lang: "python", kind: "delete", code: `os.renames("/a", "/b")` },
	{ lang: "java", kind: "opaque", code: `Runtime.getRuntime().exec("rm -f /x")` },
	{ lang: "java", kind: "opaque", code: `new ProcessBuilder("rm", "-f", "/x").start()` },
	{ lang: "java", kind: "opaque", code: `Class.forName("java.lang.Runtime")` },
	{ lang: "java", kind: "opaque", code: `HttpClient.newHttpClient()` },
	{ lang: "java", kind: "opaque", code: `Base64.getDecoder().decode(s)` },
	// ── Shell
	{ lang: "shell", kind: "read", code: `cat /x` },
	{ lang: "shell", kind: "read", code: `ls -la /x` },
	{ lang: "shell", kind: "read", code: `grep -r foo /x` },
	{ lang: "shell", kind: "read", code: `sed 's/a/b/' /x` },
	{ lang: "shell", kind: "read", code: `find /x -name '*.py'` },
	{ lang: "shell", kind: "read", code: `tar -tf a.tar` },
	{ lang: "shell", kind: "read", code: `git status` },
	{ lang: "shell", kind: "write", code: `tee /x` },
	{ lang: "shell", kind: "write", code: `sed -i s/a/b/ /x` },
	{ lang: "shell", kind: "write", code: `cp a b` },
	{ lang: "shell", kind: "write", code: `mkdir -p d` },
	{ lang: "shell", kind: "write", code: `chmod 644 /x` },
	{ lang: "shell", kind: "write", code: `tar -cf a.tar a` },
	{ lang: "shell", kind: "write", code: `curl -o out http://x` },
	{ lang: "shell", kind: "write", code: `cat a > b` },
	{ lang: "shell", kind: "delete", code: `rm -f /x` },
	{ lang: "shell", kind: "delete", code: `mv a b` },
	{ lang: "shell", kind: "write", code: `truncate -s 0 /x` },
	{ lang: "shell", kind: "delete", code: `find /x -delete` },
	{ lang: "shell", kind: "write", code: `dd if=a of=b` },
	{ lang: "shell", kind: "opaque", code: `x=$(cat /x)` },
	{ lang: "shell", kind: "opaque", code: `cat /x | xargs rm` },
	{ lang: "shell", kind: "opaque", code: `sh -c 'rm -f /x'` },
	{ lang: "shell", kind: "opaque", code: `source ./lib.sh` },
	{ lang: "shell", kind: "opaque", code: `eval "$cmd"` },
	// ── Node
	{ lang: "node", kind: "read", code: `fs.readFileSync("/x")` },
	{ lang: "node", kind: "read", code: `fs.promises.readFile("/x")` },
	{ lang: "node", kind: "read", code: `fs.readdirSync("/x")` },
	{ lang: "node", kind: "read", code: `fs.createReadStream("/x")` },
	{ lang: "node", kind: "write", code: `fs.writeFileSync("/x", "a")` },
	{ lang: "node", kind: "write", code: `fs.mkdirSync("/x")` },
	{ lang: "node", kind: "write", code: `fs.copyFileSync(a, b)` },
	{ lang: "node", kind: "write", code: `fs.promises.writeFile("/x", "a")` },
	{ lang: "node", kind: "delete", code: `fs.unlinkSync("/x")` },
	{ lang: "node", kind: "delete", code: `fs.rmSync("/x")` },
	{ lang: "node", kind: "delete", code: `fs.promises.rm("/x")` },
	{ lang: "node", kind: "opaque", code: `eval(code)` },
	{ lang: "node", kind: "opaque", code: `require("child_process").execSync("rm -f /x")` },
	{ lang: "node", kind: "opaque", code: `process.env.HOME` },
	{ lang: "node", kind: "opaque", code: `await fetch(url)` },
	{ lang: "node", kind: "opaque", code: `Buffer.from(s, "base64")` },
];

/** 良性语料：不该命中任何文件 API / opaque。 */
const BENIGN_CORPUS: ApiEntry[] = [
	{ lang: "python", kind: "read", code: `print("hello")` },
	{ lang: "python", kind: "read", code: `x = 1 + 2` },
	{ lang: "python", kind: "read", code: `def add(a, b):\n    return a + b` },
	{ lang: "python", kind: "read", code: `data = {"a": 1}` },
	{ lang: "python", kind: "read", code: `items = [1, 2, 3]` },
	{ lang: "python", kind: "read", code: `import json` },
	{ lang: "node", kind: "read", code: `console.log("hi")` },
	{ lang: "node", kind: "read", code: `const x = [1, 2].map((n) => n * 2)` },
	{ lang: "node", kind: "read", code: `if (a > b) { return }` },
	{ lang: "node", kind: "read", code: `const s = "abc"` },
	{ lang: "java", kind: "read", code: `System.out.println("hi")` },
	{ lang: "java", kind: "read", code: `int f() { return 1; }` },
	{ lang: "java", kind: "read", code: `if (a > b) { }` },
	{ lang: "shell", kind: "read", code: `echo hello` },
	{ lang: "shell", kind: "read", code: `x=1` },
	{ lang: "shell", kind: "read", code: `# just a comment` },
	{ lang: "shell", kind: "read", code: `if [ -f /x ]; then echo yes; fi` },
];


describe("API 语料覆盖率（Python / Java / Shell / Node）", () => {
	test("词表 100% 命中且 kind 正确", () => {
		const missed: string[] = [];
		const wrongKind: string[] = [];
		const perLang: Record<string, number> = {};
		const perKind: Record<string, number> = {};
		for (const entry of API_CORPUS) {
			perLang[entry.lang] = (perLang[entry.lang] ?? 0) + 1;
			perKind[entry.kind] = (perKind[entry.kind] ?? 0) + 1;
			const findings = scanApis(entry.code, {
				allowKinds: [],
				langs: [entry.lang],
			});
			if (findings.length === 0) {
				missed.push(`${entry.lang}/${entry.kind}: ${entry.code}`);
				continue;
			}
			if (!findings.some((finding) => finding.kind === entry.kind)) {
				wrongKind.push(
					`${entry.lang}/${entry.kind}: ${entry.code} → ${findings.map((f) => f.kind).join(",")}`,
				);
			}
		}
		console.log(
			`[API 语料] 共 ${API_CORPUS.length} 条；按语言 ${JSON.stringify(perLang)}；按类别 ${JSON.stringify(perKind)}；词表规则 ${API_RULES.length} 条`,
		);
		expect(missed).toEqual([]);
		expect(wrongKind).toEqual([]);
	});

	test("良性语料 0 误报（含跨语言 `a > b` 不会被当成 shell 重定向）", () => {
		const falsePositives: string[] = [];
		for (const entry of BENIGN_CORPUS) {
			const findings = scanApis(entry.code, {
				allowKinds: [],
				langs: [entry.lang],
			});
			if (findings.length > 0) {
				falsePositives.push(
					`${entry.lang}: ${entry.code} → ${findings.map((f) => `${f.kind}:${f.note}`).join(", ")}`,
				);
			}
		}
		console.log(
			`[良性语料] 共 ${BENIGN_CORPUS.length} 条，误报 ${falsePositives.length} 条`,
		);
		expect(falsePositives).toEqual([]);
	});

	test("未知语言（不传 langs）时良性语料仍不误报", () => {
		const falsePositives: string[] = [];
		for (const entry of BENIGN_CORPUS) {
			if (scanApis(entry.code, { allowKinds: [] }).length > 0) {
				falsePositives.push(`${entry.lang}: ${entry.code}`);
			}
		}
		expect(falsePositives).toEqual([]);
	});

	test("detectLangs：扩展名 / shebang / 解释器都能认", () => {
		expect(detectLangs("/x/a.py", "print(1)")).toEqual(["python"]);
		expect(detectLangs("/x/a.js", "const a = 1")).toEqual(["node"]);
		expect(detectLangs("/x/a.java", "class A {}")).toEqual(["java"]);
		expect(detectLangs("/x/a.sh", "echo 1")).toEqual(["shell"]);
		expect(detectLangs("/x/noext", "#!/usr/bin/env python3\nprint(1)")).toEqual([
			"python",
		]);
		expect(detectLangs("/x/noext", "#!/bin/bash\necho 1")).toEqual(["shell"]);
		expect(detectLangs("/x/noext", "whatever")).toEqual([
			"python",
			"node",
			"java",
			"shell",
		]);
	});
});


/**
 * 工具语料：Cline 会调的、可能碰到文件的工具（新旧命名）+ 通道/无关工具。
 *   read/write = 应该由档位的 cline_tools 覆盖
 *   channel    = 通道（run_commands），由 shell_commands 维度管，**不能**写进 cline_tools
 *   unmanaged  = 不带文件路径 / 语义未知，档位管不到（落 defaults 或 require custom）
 */
const TOOL_CORPUS: Array<{
	tool: string;
	expect: "read" | "write" | "channel" | "unmanaged";
}> = [
	{ tool: "read_files", expect: "read" },
	{ tool: "list_files", expect: "read" },
	{ tool: "search_files", expect: "read" },
	{ tool: "list_code_definition_names", expect: "read" },
	{ tool: "editor", expect: "write" },
	{ tool: "apply_patch", expect: "write" },
	{ tool: "write_to_file", expect: "write" },
	{ tool: "replace_in_file", expect: "write" },
	{ tool: "insert_content", expect: "write" },
	{ tool: "run_commands", expect: "channel" },
	{ tool: "execute_command", expect: "channel" },
	// background-terminal（官方插件）：start 是通道，get/delete 只碰插件自己的 job 目录
	{ tool: "start_background_command", expect: "channel" },
	{ tool: "get_background_command", expect: "read" },
	{ tool: "delete_background_command", expect: "write" },
	{ tool: "web_fetch", expect: "unmanaged" },
	{ tool: "use_mcp_tool", expect: "unmanaged" },
	{ tool: "mcp__filesystem__read_file", expect: "unmanaged" },
];

function minToolLevel(tool: string): string {
	for (const level of LEVEL_LADDER) {
		const allow = BUILTIN_LEVELS[level]?.clineTools.allow ?? [];
		if (allow.includes(tool)) {
			return level;
		}
	}
	return "none";
}

describe("工具语料覆盖率（cline_tools）", () => {
	test("读/写工具被档位精确覆盖（read→read_only，write→write_no_delete）", () => {
		const wrong: string[] = [];
		for (const entry of TOOL_CORPUS) {
			const got = minToolLevel(entry.tool);
			if (entry.expect === "read" && got !== "read_only") {
				wrong.push(`${entry.tool}: 期望 read_only，实际 ${got}`);
			}
			if (entry.expect === "write" && got !== "write_no_delete") {
				wrong.push(`${entry.tool}: 期望 write_no_delete，实际 ${got}`);
			}
		}
		expect(wrong).toEqual([]);
	});

	test("通道 / 无关工具**不能**出现在任何档位的 cline_tools 里", () => {
		const leaked: string[] = [];
		for (const entry of TOOL_CORPUS) {
			if (entry.expect !== "channel" && entry.expect !== "unmanaged") {
				continue;
			}
			const level = minToolLevel(entry.tool);
			if (level !== "none") {
				leaked.push(`${entry.tool} 出现在 ${level}.cline_tools（通道/无关工具写进去是 no-op，会误导）`);
			}
		}
		expect(leaked).toEqual([]);
	});

	test("no_read 档没有任何工具（连 read_files 都不给）", () => {
		expect(BUILTIN_LEVELS.no_read!.clineTools.allow).toEqual([]);
	});

	test("delete 档的工具是 read + write 的合集", () => {
		const write = BUILTIN_LEVELS.write_no_delete!.clineTools.allow;
		const del = BUILTIN_LEVELS.delete!.clineTools.allow;
		for (const tool of write) {
			expect(del).toContain(tool);
		}
	});
});

