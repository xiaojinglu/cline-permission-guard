import { lstatSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, normalize, sep } from "node:path";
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
 * Resolve a path the way the kernel does: walk segments left→right and follow
 * each symlink **as it is reached**, so `..` is applied to the *resolved* parent.
 *
 * `path.normalize()` collapses `..` textually first, which is wrong when a
 * symlink sits in front of it: for `link -> /private/etc`, the kernel opens
 * `link/../etc/hosts` = `/private/etc/hosts`, while lexical normalisation
 * yields `<cwd>/etc/hosts` — a completely different (and usually allowed) file.
 * That mismatch is a real bypass, so the real path must be computed this way.
 *
 * Non-existent tails are kept textually (like `realpath -m`), which is what
 * makes "create a new file under a denied directory" still resolve into it.
 */
export function realpathBestEffort(absolutePath: string): string {
	const segments = toPosixPath(absolutePath).split("/").filter(Boolean);
	let current = "/";
	for (const segment of segments) {
		if (segment === ".") {
			continue;
		}
		if (segment === "..") {
			current = dirname(current);
			continue;
		}
		const candidate = current === "/" ? `/${segment}` : `${current}/${segment}`;
		let link = false;
		try {
			link = lstatSync(candidate, { throwIfNoEntry: false })?.isSymbolicLink() ?? false;
		} catch {
			link = false;
		}
		if (link) {
			try {
				// macOS can return NFD (decomposed) names for files created
				// elsewhere; policies are authored in NFC.
				current = realpathSync.native(candidate).normalize("NFC");
				continue;
			} catch {
				// dangling symlink / ELOOP: fall through and keep it textual
			}
		}
		current = candidate;
	}
	return current.normalize("NFC");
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

	// NOTE: do **not** run `path.normalize`/`path.resolve` before the symlink walk —
	// they collapse `..` lexically, which is exactly the bypass this resolver fixes
	// (`link/../x` must be resolved as `(link → target)/../x`).
	const absoluteInput = isAbsolute(expanded)
		? expanded
		: `${options.cwd.replace(/\/+$/, "")}/${expanded}`;
	const normalized = normalize(absoluteInput)
		.normalize("NFC")
		// `path.normalize` keeps a trailing separator, which would break exact
		// pattern matches (`/a/b` vs `/a/b/`). Keep the root as-is.
		.replace(/(.)\/+$/, "$1");
	const realPath = realpathBestEffort(absoluteInput).replace(/(.)\/+$/, "$1");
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
