#!/usr/bin/env bash
#
# Install the guard so **Cline Desktop** (and CLI / Kanban) picks it up.
#
# Cline's plugin discovery (sdk/packages/shared/src/storage/paths.ts
# `resolvePluginConfigSearchPaths`) scans, in order:
#
#   <workspace>/.cline/plugins
#   $CLINE_DIR/plugins          (default: ~/.cline/plugins)
#   ~/Documents/Cline/Plugins
#
# `discoverPluginModulePaths()` only descends into real directories and only
# treats real files as plugin modules — symlinks are skipped — so this script
# copies files instead of symlinking.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLINE_DIR="${CLINE_DIR:-$HOME/.cline}"
DEST="${CLINE_DIR}/plugins/cline-permission-guard"

mkdir -p "${DEST}"
if command -v rsync >/dev/null 2>&1; then
	rsync -a --delete \
		--exclude node_modules \
		--exclude .git \
		"${SRC_DIR}/" "${DEST}/"
else
	cp -R "${SRC_DIR}/src" "${DEST}/"
	cp "${SRC_DIR}/package.json" "${DEST}/"
fi

echo "Installed to: ${DEST}"
echo "Entry point : ${DEST}/src/plugin.ts"
echo
echo "Next: create your policy (this file is NOT created for you):"
echo "  cp ${SRC_DIR}/examples/permission-policy.json ${CLINE_DIR}/permission-policy.json"
echo
echo "Then restart Cline Desktop. Verify the plugin is loaded with:"
echo "  cline config        # -> Plugins tab"
