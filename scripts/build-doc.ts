#!/usr/bin/env bun
/**
 * GUIDE.md -> GUIDE.html（离线单文件，内嵌 CSS + 自动目录）
 *
 *   bun scripts/build-doc.ts
 *
 * 只实现 GUIDE.md 用到的 Markdown 子集：标题 / 段落 / 表格 / 代码块 /
 * 有序与无序列表（含一层嵌套）/ 引用 / 分隔线 / 行内 code、bold、链接。
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE = join(ROOT, "GUIDE.md");
const TARGET = join(ROOT, "GUIDE.html");

function escapeHtml(text: string): string {
	return text
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
}

function inline(text: string): string {
	const codes: string[] = [];
	let out = text.replace(/`([^`]+)`/g, (_match, code: string) => {
		codes.push(`<code>${escapeHtml(code)}</code>`);
		return `\u0000${codes.length - 1}\u0000`;
	});
	out = escapeHtml(out);
	out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
	out = out.replace(
		/\[([^\]]+)\]\(([^)]+)\)/g,
		'<a href="$2" target="_blank" rel="noreferrer">$1</a>',
	);
	return out.replace(/\u0000(\d+)\u0000/g, (_m, i: string) => codes[Number(i)] ?? "");
}

function slug(text: string): string {
	return text
		.replace(/`/g, "")
		.trim()
		.toLowerCase()
		.replace(/[^\w\u4e00-\u9fff]+/g, "-")
		.replace(/^-+|-+$/g, "");
}

function splitRow(line: string): string[] {
	return line
		.trim()
		.replace(/^\|/, "")
		.replace(/\|$/, "")
		.split(/(?<!\\)\|/)
		.map((cell) => cell.trim().replace(/\\\|/g, "|"));
}

interface Heading {
	level: number;
	text: string;
	id: string;
}

function convert(markdown: string): { html: string; toc: Heading[] } {
	const lines = markdown.split("\n");
	const out: string[] = [];
	const toc: Heading[] = [];
	let index = 0;

	const isTableRow = (line: string): boolean => /^\s*\|/.test(line);
	const isFence = (line: string): boolean => /^\s*```/.test(line);
	const isHr = (line: string): boolean => /^\s*---+\s*$/.test(line);
	const headingMatch = (line: string): RegExpExecArray | null =>
		/^(#{1,4})\s+(.*)$/.exec(line);
	const isList = (line: string): boolean => /^\s*(?:[-*]|\d+\.)\s+/.test(line);
	const isQuote = (line: string): boolean => /^\s*>\s?/.test(line);

	while (index < lines.length) {
		const line = lines[index] ?? "";

		if (line.trim() === "") {
			index += 1;
			continue;
		}

		// 代码块
		if (isFence(line)) {
			const language = line.trim().replace(/^```/, "").trim();
			const body: string[] = [];
			index += 1;
			while (index < lines.length && !isFence(lines[index] ?? "")) {
				body.push(lines[index] ?? "");
				index += 1;
			}
			index += 1;
			out.push(
				`<pre><code${language ? ` class="language-${escapeHtml(language)}"` : ""}>${escapeHtml(body.join("\n"))}</code></pre>`,
			);
			continue;
		}

		// 标题
		const heading = headingMatch(line);
		if (heading) {
			const level = (heading[1] ?? "#").length;
			const text = heading[2] ?? "";
			const id = slug(text) || `h-${toc.length}`;
			toc.push({ level, text: text.replace(/`/g, ""), id });
			out.push(`<h${level} id="${id}">${inline(text)}</h${level}>`);
			index += 1;
			continue;
		}

		// 分隔线
		if (isHr(line)) {
			out.push("<hr>");
			index += 1;
			continue;
		}

		// 表格
		if (isTableRow(line)) {
			const rows: string[][] = [];
			while (index < lines.length && isTableRow(lines[index] ?? "")) {
				rows.push(splitRow(lines[index] ?? ""));
				index += 1;
			}
			const header = rows[0] ?? [];
			const body = rows.filter((_, rowIndex) => rowIndex > 1);
			const head = `<thead><tr>${header.map((cell) => `<th>${inline(cell)}</th>`).join("")}</tr></thead>`;
			const rowsHtml = body
				.map(
					(row) =>
						`<tr>${row.map((cell) => `<td>${inline(cell)}</td>`).join("")}</tr>`,
				)
				.join("");
			out.push(
				`<div class="table-wrap"><table>${head}<tbody>${rowsHtml}</tbody></table></div>`,
			);
			continue;
		}

		// 引用
		if (isQuote(line)) {
			const body: string[] = [];
			while (index < lines.length && isQuote(lines[index] ?? "")) {
				body.push((lines[index] ?? "").replace(/^\s*>\s?/, ""));
				index += 1;
			}
			out.push(
				`<blockquote>${body.map((part) => `<p>${inline(part)}</p>`).join("")}</blockquote>`,
			);
			continue;
		}

		// 列表（支持一层嵌套）
		if (isList(line)) {
			const ordered = /^\s*\d+\./.test(line);
			const tag = ordered ? "ol" : "ul";
			const html: string[] = [];
			while (index < lines.length && isList(lines[index] ?? "")) {
				const item = lines[index] ?? "";
				const nested = /^\s{2,}/.test(item);
				const content = item.replace(/^\s*(?:[-*]|\d+\.)\s+/, "");
				if (nested && html.length > 0) {
					const last = html.length - 1;
					const previous = html[last] ?? "";
					if (previous.endsWith("</li>")) {
						html[last] = previous.replace(
							/<\/li>$/,
							`<ul class="nested"><li>${inline(content)}</li></ul></li>`,
						);
					}
				} else {
					html.push(`<li>${inline(content)}</li>`);
				}
				index += 1;
			}
			out.push(`<${tag}>${html.join("")}</${tag}>`);
			continue;
		}

		// 段落
		const paragraph: string[] = [];
		while (
			index < lines.length &&
			(lines[index] ?? "").trim() !== "" &&
			!isFence(lines[index] ?? "") &&
			!headingMatch(lines[index] ?? "") &&
			!isTableRow(lines[index] ?? "") &&
			!isList(lines[index] ?? "") &&
			!isQuote(lines[index] ?? "") &&
			!isHr(lines[index] ?? "")
		) {
			paragraph.push((lines[index] ?? "").trim());
			index += 1;
		}
		if (paragraph.length > 0) {
			out.push(`<p>${inline(paragraph.join(" "))}</p>`);
		}
	}

	return { html: out.join("\n"), toc };
}

const CSS = `
:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;
--code:#f6f8fa;--accent:#6d28d9;--th:#f6f8fa}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;
--line:#30363d;--code:#161b22;--accent:#a78bfa;--th:#161b22}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.75 -apple-system,
BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
.layout{display:flex;gap:40px;max-width:1280px;margin:0 auto;padding:32px 24px 120px}
nav{position:sticky;top:24px;align-self:flex-start;width:250px;flex:0 0 250px;
max-height:calc(100vh - 48px);overflow:auto;font-size:14px;
border-right:1px solid var(--line);padding-right:16px}
nav .title{font-weight:700;margin-bottom:10px;font-size:15px}
nav ol{list-style:none;margin:0;padding:0}
nav a{color:var(--muted);text-decoration:none;display:block;padding:3px 6px;border-radius:6px}
nav a:hover{background:var(--code);color:var(--fg)}
nav .lv3 a{padding-left:18px;font-size:13px}
main{min-width:0;flex:1}
h1{font-size:30px;margin:0 0 8px;letter-spacing:-.01em}
h2{font-size:23px;margin:44px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}
h3{font-size:18px;margin:28px 0 10px}
h4{font-size:16px;margin:20px 0 8px}
p{margin:10px 0}
a{color:var(--accent)}
hr{border:0;border-top:1px solid var(--line);margin:36px 0}
code{background:var(--code);padding:.15em .4em;border-radius:5px;font-size:.9em;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:var(--code);border:1px solid var(--line);border-radius:10px;
padding:14px 16px;overflow:auto;margin:14px 0}
pre code{background:none;padding:0;font-size:13.5px;line-height:1.6}
blockquote{margin:16px 0;padding:12px 16px;border-left:4px solid var(--accent);
background:var(--code);border-radius:0 8px 8px 0}
blockquote p{margin:4px 0}
.table-wrap{overflow:auto;margin:16px 0}
table{border-collapse:collapse;width:100%;font-size:14.5px}
th,td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
th{background:var(--th);font-weight:600;white-space:nowrap}
tbody tr:nth-child(even){background:color-mix(in srgb,var(--code) 60%,transparent)}
ul,ol{padding-left:24px;margin:10px 0}
li{margin:5px 0}
ul.nested{margin:4px 0 4px 6px}
.meta{color:var(--muted);font-size:13px;margin-bottom:24px}
@media (max-width:900px){.layout{display:block;padding:20px 16px 80px}
nav{position:static;width:auto;flex:none;max-height:none;border-right:0;
border-bottom:1px solid var(--line);padding:0 0 16px;margin-bottom:24px}}
`;

const markdown = readFileSync(SOURCE, "utf8");
const { html, toc } = convert(markdown);
const navItems = toc
	.filter((heading) => heading.level === 2 || heading.level === 3)
	.map(
		(heading) =>
			`<li class="lv${heading.level}"><a href="#${heading.id}">${inline(heading.text)}</a></li>`,
	)
	.join("");

const page = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>cline-permission-guard 使用手册</title>
<style>${CSS}</style>
</head>
<body>
<div class="layout">
<nav>
<div class="title">目录</div>
<ol>${navItems}</ol>
</nav>
<main>
<div class="meta">由 <code>GUIDE.md</code> 自动生成 · <code>bun scripts/build-doc.ts</code></div>
${html}
</main>
</div>
</body>
</html>
`;

writeFileSync(TARGET, page, "utf8");
console.log(
	`wrote ${TARGET} (${(page.length / 1024).toFixed(1)} KB, ${toc.length} 个标题)`,
);
