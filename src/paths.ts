import { basename, dirname, isAbsolute, join, normalize, resolve, sep } from "node:path";
import { realpathSync, statSync } from "node:fs";
import { hasGlobMagic, matchGlob, splitStaticPrefix, toPosixPath } from "./glob";

export interface ResolvedPath {
	/** The original string, trimmed of shell quotes. */
	input: string;
	/** Absolute + `.`/`..` normalised + NFC; symlinks still present. */
	absolute: string;
	/** Symlinks resolved as far as the path exists (kernel-truth for the existing prefix). */
	realPath: string;
	/** False when the string contains something we cannot resolve statically ($VAR, $(...)). */
	resolvable: boolean;
	/** True when the path existed at check time. */
	existed: boolean;
	/** `absolute` folded for case-insensitive comparison. */
	folded: string;
}

const KNOWN_SHELL_VARS = ["HOME", "PWD", "OLDPWD", "USER", "LOGNAME", "TMPDIR"];

export function expandHome(input: string, home: string): string {
	if (input === "~") {
		return home;
	}
	if (input.startsWith("~/")) {
		return join(home, input.slice(2));
	}
	return input;
}

/** Expand `$HOME` / `${HOME}` and friends. Returns `undefined` when a variable is unknown. */
export function expandShellVars(
	input: string,
	env: Record<string, string | undefined>,
): string | undefined {
	let unresolved = false;
	const out = input.replace(
		/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g,
		(_match, braced: string | undefined, plain: string | undefined) => {
			const name = braced ?? plain ?? "";
			if (!KNOWN_SHELL_VARS.includes(name)) {
				unresolved = true;
				return `\u0000${name}\u0000`;
			}
			const value = env[name];
			if (value === undefined) {
				unresolved = true;
				return `\u0000${name}\u0000`;
			}
			return value;
		},
	);
	if (unresolved || out.includes("$(") || out.includes("`")) {
		return undefined;
	}
	return out;
}

/**
 * Resolve symlinks for the longest existing ancestor, then re-append the
 * not-yet-existing tail. This is what makes `/tmp/x` and `/private/tmp/x`
 * compare equal on macOS, and it also resolves `~/link/../../etc`.
 */
export function realpathBestEffort(absolutePath: string): string {
	let current = absolutePath;
	const tail: string[] = [];
	for (let depth = 0; depth < 256; depth += 1) {
		try {
			const real = realpathSync.native(current);
			const joined = tail.length > 0 ? join(real, ...tail.reverse()) : real;
			// macOS can return NFD (decomposed) names for files created elsewhere;
			// policies are authored in NFC, so normalise the kernel truth too.
			return joined.normalize("NFC");
		} catch {
			const parent = dirname(current);
			if (parent === current) {
				return absolutePath.normalize("NFC");
			}
			tail.push(basename(current));
			current = parent;
		}
	}
	return absolutePath.normalize("NFC");
}

export function canonicalize(
	input: string,
	options: { cwd: string; env: Record<string, string | undefined> },
): ResolvedPath {
	const raw = input.trim().replace(/^['"]+/, "").replace(/['"]+$/, "");
	if (raw.length === 0) {
		return {
			input,
			absolute: "",
			realPath: "",
			resolvable: false,
			existed: false,
			folded: "",
		};
	}

	const home = options.env.HOME ?? options.env.USERPROFILE ?? "";
	const afterHome = expandHome(raw, home);
	if (/^~[^/]/.test(afterHome)) {
		// `~otheruser/...`: we cannot know another account's home statically.
		return {
			input: raw,
			absolute: afterHome,
			realPath: afterHome,
			resolvable: false,
			existed: false,
			folded: toPosixPath(afterHome).toLowerCase(),
		};
	}
	const expanded = expandShellVars(afterHome, options.env);
	if (expanded === undefined) {
		return {
			input: raw,
			absolute: afterHome,
			realPath: afterHome,
			resolvable: false,
			existed: false,
			folded: toPosixPath(afterHome).toLowerCase(),
		};
	}

	const normalized = (
		isAbsolute(expanded) ? normalize(expanded) : resolve(options.cwd, expanded)
	)
		.normalize("NFC")
		// `path.normalize` keeps a trailing separator, which would break exact
		// pattern matches (`/a/b` vs `/a/b/`). Keep the root as-is.
		.replace(/(.)\/+$/, "$1");
	const realPath = realpathBestEffort(normalized);
	let existed = false;
	try {
		statSync(normalized);
		existed = true;
	} catch {
		existed = false;
	}

	return {
		input: raw,
		absolute: normalized,
		realPath,
		resolvable: true,
		existed,
		folded: toPosixPath(normalized).toLowerCase(),
	};
}

/**
 * Canonicalise the static prefix of a glob pattern so that pattern and subject
 * go through exactly the same symlink resolution.
 */
export function canonicalizePattern(
	pattern: string,
	options: { cwd: string; env: Record<string, string | undefined> },
): string {
	const normalized = toPosixPath(pattern.trim());
	if (!hasGlobMagic(normalized)) {
		return toPosixPath(canonicalize(normalized, options).realPath);
	}
	const { prefix, rest } = splitStaticPrefix(normalized);
	if (!prefix) {
		return normalized;
	}
	const resolved = toPosixPath(canonicalize(prefix, options).realPath);
	return `${resolved}${rest}`;
}

export function isWithin(childPath: string, parentPath: string): boolean {
	if (!childPath || !parentPath) {
		return false;
	}
	if (childPath === parentPath) {
		return true;
	}
	const parent = parentPath.endsWith(sep) ? parentPath : `${parentPath}${sep}`;
	return childPath.startsWith(parent);
}

export function isWithinAny(
	childPath: string,
	parents: readonly string[],
): boolean {
	return parents.some((parent) => parent && isWithin(childPath, parent));
}

export { hasGlobMagic, matchGlob, toPosixPath };
