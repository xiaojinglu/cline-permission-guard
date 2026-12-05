#!/usr/bin/env bash
#
# 把守卫装到本机做**联调自测**（装完要重启 Cline Desktop）。
#
#   bash scripts/self-test.sh                      # 插件 + examples/permission-policy.json（v4）
#   bash scripts/self-test.sh --policy ~/p.json    # 指定策略文件
#   bash scripts/self-test.sh --plugin-only        # 只装插件，不动 live 策略
#
# 注意：日常写代码**不需要**跑这个。单测/接口面/策略演练都在进程内完成，零安装：
#   bun test
#   bun scripts/smoke.ts
#   CLINE_PERMISSION_GUARD_CONFIG=examples/permission-policy.json bun scripts/verify-policy.ts
# 只有在验证"宿主集成"（真的被 Cline 拦/放）时才装到本机，测完用 scripts/uninstall.sh 卸掉。
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLINE_DIR="${CLINE_DIR:-$HOME/.cline}"
POLICY="$SRC_DIR/examples/permission-policy.json"
PLUGIN_ONLY=0

while [ $# -gt 0 ]; do
	case "$1" in
		--policy)
			POLICY="$2"
			shift 2
			;;
		--plugin-only)
			PLUGIN_ONLY=1
			shift
			;;
		-h|--help)
			sed -n '2,16p' "$0"
			exit 0
			;;
		*)
			echo "未知参数: $1" >&2
			exit 2
			;;
	esac
done

if [ ! -f "$POLICY" ]; then
	echo "策略文件不存在: $POLICY" >&2
	exit 1
fi

echo "① 安装插件 → $CLINE_DIR/plugins/cline-permission-guard"
CLINE_DIR="$CLINE_DIR" bash "$SRC_DIR/scripts/install-desktop.sh" > /dev/null

if [ "$PLUGIN_ONLY" -eq 0 ]; then
	if [ -f "$CLINE_DIR/permission-policy.json" ]; then
		BACKUP="$CLINE_DIR/permission-policy.json.bak-$(date +%Y-%m-%dT%H%M%S)"
		cp "$CLINE_DIR/permission-policy.json" "$BACKUP"
		echo "② 已有 live 策略已备份 → $BACKUP"
	fi
	cp "$POLICY" "$CLINE_DIR/permission-policy.json"
	echo "② 写入 live 策略 ← $POLICY"
else
	echo "② 跳过策略（--plugin-only）"
fi

echo
echo "下一步：**重启 Cline Desktop**（插件代码只在启动时加载；策略是热加载的）"
echo "自测做完记得关掉：bash $SRC_DIR/scripts/uninstall.sh"
