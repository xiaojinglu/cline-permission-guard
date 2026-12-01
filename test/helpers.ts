import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadPolicySync } from "../src/config";
import { decide } from "../src/decide";
import { extractSubjects } from "../src/extract";
import type { DecisionResult, Identity, Subject } from "../src/types";

export const testEnv = {
	...process.env,
	HOME: "/Users/tester",
	USER: "tester",
} as Record<string, string | undefined>;

export function tempWorkspace(prefix = "cpg-"): string {
	return realpathSync(mkdtempSync(join(tmpdir(), prefix)));
}

export function writePolicy(workspace: string, config: unknown): string {
	const dir = join(workspace, ".cline");
	mkdirSync(dir, { recursive: true });
	const path = join(dir, "permission-policy.json");
	writeFileSync(path, JSON.stringify(config, null, 2), "utf8");
	return path;
}

export interface EvaluateOptions {
	workspace: string;
	toolName: string;
	input: unknown;
	identity?: Identity;
	env?: Record<string, string | undefined>;
	cwd?: string;
}

export function evaluate(
	options: EvaluateOptions,
): { result: DecisionResult; subjects: Subject[]; opaque: string[] } {
	const env = options.env ?? testEnv;
	const loaded = loadPolicySync({
		workspaceRoot: options.workspace,
		home: env.HOME ?? "/tmp",
		env,
	});
	const extraction = extractSubjects({
		toolName: options.toolName,
		input: options.input,
		cwd: options.cwd ?? options.workspace,
		workspaceRoots: [options.workspace],
		env,
	});
	const result = decide({
		toolName: options.toolName,
		subjects: extraction.subjects,
		identity: options.identity ?? {},
		opaque: extraction.opaque,
		policy: loaded.policy,
	});
	return { result, subjects: extraction.subjects, opaque: extraction.opaque };
}
