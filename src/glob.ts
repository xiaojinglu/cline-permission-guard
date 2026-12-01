/**
 * Minimal glob matcher (no dependencies).
 *
 * Supported: `*` (within a segment), `**` (zero or more segments), `?`, `[abc]`, `[!abc]`.
 * Separators are normalised to `/`, so the same pattern works on Windows paths.
 */

function escapeRegExpChar(ch: string): string {
	return /[.*+?^${}()|[\]\\]/.test(ch) ? `\\${ch}` : ch;
}

export function toPosixPath(path: string): string {
	return path.replace(/\\/g, "/");
}

export function globToRegExp(
	pattern: string,
	options: { caseInsensitive?: boolean } = {},
): RegExp {
	const source = toPosixPath(pattern);
	let out = "^";
	let i = 0;
	while (i < source.length) {
		const ch = source[i];
		if (ch === "*") {
			if (source[i + 1] === "*") {
				let j = i + 2;
				// `**/` also matches zero segments (`/a/**/b` matches `/a/b`).
				if (source[j] === "/") {
					out += "(?:.*/)?";
					j += 1;
				} else {
					out += ".*";
				}
				i = j;
				continue;
			}
			out += "[^/]*";
			i += 1;
			continue;
		}
		if (ch === "?") {
			out += "[^/]";
			i += 1;
			continue;
		}
		if (ch === "[") {
			const end = source.indexOf("]", i + 1);
			if (end > i + 1) {
				const body = source.slice(i + 1, end);
				const negated = body.startsWith("!");
				out += negated ? `[^${body.slice(1)}]` : `[${body}]`;
				i = end + 1;
				continue;
			}
		}
		out += escapeRegExpChar(ch ?? "");
		i += 1;
	}
	out += "$";
	return new RegExp(out, options.caseInsensitive ? "i" : "");
}

/** True when a pattern contains glob metacharacters. */
export function hasGlobMagic(pattern: string): boolean {
	return /[*?[]/.test(pattern);
}

export function matchGlob(
	pattern: string,
	value: string,
	options: { caseInsensitive?: boolean } = {},
): boolean {
	const normalizedValue = toPosixPath(value);
	const normalizedPattern = toPosixPath(pattern);

	if (globToRegExp(normalizedPattern, options).test(normalizedValue)) {
		return true;
	}
	// `/a/**` should also match `/a` itself.
	if (normalizedPattern.endsWith("/**")) {
		const prefix = normalizedPattern.slice(0, -3);
		if (globToRegExp(prefix, options).test(normalizedValue)) {
			return true;
		}
	}
	return false;
}

export function matchAnyGlob(
	patterns: readonly string[] | undefined,
	value: string,
	options: { caseInsensitive?: boolean } = {},
): string | undefined {
	if (!patterns) {
		return undefined;
	}
	for (const pattern of patterns) {
		if (matchGlob(pattern, value, options)) {
			return pattern;
		}
	}
	return undefined;
}

/**
 * Split a pattern into `[staticPrefix, rest]` where staticPrefix contains no glob magic.
 * Used so the static part of a path pattern can be canonicalised (symlinks resolved)
 * exactly like the paths it will be compared against.
 */
export function splitStaticPrefix(pattern: string): {
	prefix: string;
	rest: string;
} {
	const normalized = toPosixPath(pattern);
	let cut = normalized.length;
	for (let i = 0; i < normalized.length; i += 1) {
		if (/[*?[]/.test(normalized[i] ?? "")) {
			cut = i;
			break;
		}
	}
	const head = normalized.slice(0, cut);
	const slash = head.lastIndexOf("/");
	if (slash === -1) {
		return { prefix: "", rest: normalized };
	}
	return { prefix: head.slice(0, slash), rest: normalized.slice(slash) };
}
