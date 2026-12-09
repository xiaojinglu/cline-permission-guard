/**
 * 校验策略文件能被引擎解析（CI 用）：
 *   bun scripts/validate-policy.ts examples/permission-policy.json examples/permission-policy.machine.json
 */
import { resolve } from "node:path";
import { loadPolicySync } from "../src/config";

const files =
	process.argv.slice(2).length > 0
		? process.argv.slice(2)
		: ["examples/permission-policy.json"];
const env = process.env as Record<string, string | undefined>;
const home = env.HOME ?? "/tmp";
let failed = false;

for (const file of files) {
	const path = resolve(file);
	const { policy } = loadPolicySync({
		workspaceRoot: process.cwd(),
		home,
		cwd: process.cwd(),
		env,
		configPaths: [{ path, sourceRank: 100 }],
	});
	if (policy.errors.length > 0) {
		failed = true;
		console.error(`✗ ${file}`);
		for (const error of policy.errors) {
			console.error(`    ${error}`);
		}
		continue;
	}
	console.log(`✓ ${file} — ${policy.rules.length} 条规则，无解析错误`);
}

process.exit(failed ? 1 : 0);
