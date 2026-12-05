#!/usr/bin/env bash
#
# 从本机卸载 cline-permission-guard（可回滚：所有东西都 move 到备份目录，不删）。
#
#   bash scripts/uninstall.sh                 # 卸插件 + 策略（审计日志保留）
#   bash scripts/uninstall.sh --keep-policy   # 只卸插件，策略留着（下次装回来即生效）
#   bash scripts/uninstall.sh --purge-audit   # 连 permission-audit.jsonl 一起移走
#
# 为什么必须由人跑：guard 的 `policy-file` / `policy-dir` 组会拦住模型对
# `~/.cline/permission-policy.json` 的 mv/rm，连"执行一个含该路径的脚本"也会被
# 内容扫描拦掉 —— 这是设计目标（模型不能自己把守卫关掉），不是 bug。
set -euo pipefail

CLINE_DIR="${CLINE_DIR:-$HOME/.cline}"
KEEP_POLICY=0
PURGE_AUDIT=0
for arg in "$@"; do
	case "$arg" in
		--keep-policy) KEEP_POLICY=1 ;;
		--purge-audit) PURGE_AUDIT=1 ;;
		-h|--help) sed -n '2,12p' "$0"; exit 0 ;;
		*) echo "未知参数: $arg" >&2; exit 2 ;;
	esac
done

STAMP="$(date +%Y-%m-%dT%H%M%S)"
BACKUP="$CLINE_DIR/_uninstalled/permission-guard-$STAMP"
mkdir -p "$BACKUP"
echo "备份目录: $BACKUP"

move() {
	local src="$1"
	if [ -e "$src" ]; then
		mv "$src" "$BACKUP/"
		echo "  移走 $src"
	fi
}

# 1) 插件（两种安装形态都覆盖）
move "$CLINE_DIR/plugins/cline-permission-guard"
# 注意：用 if 而不是 `[ -e x ] && move x` —— 在 `set -e` 下，前者失败会让脚本直接退出。
shopt -s nullglob
for dir in "$CLINE_DIR"/plugins/_installed/local/cline-permission-guard-*; do
	move "$dir"
done

# 2) 策略（含历史备份）
if [ "$KEEP_POLICY" -eq 0 ]; then
	move "$CLINE_DIR/permission-policy.json"
	for file in "$CLINE_DIR"/permission-policy.json.bak-*; do
		move "$file"
	done
fi

# 3) 审计日志（可选）
if [ "$PURGE_AUDIT" -eq 1 ]; then
	move "$CLINE_DIR/permission-audit.jsonl"
fi
shopt -u nullglob

echo
echo "已卸载。接下来："
echo "  1) 重启 Cline Desktop（插件只在启动时加载；策略是热加载，删掉即刻静默）"
echo "  2) 确认没有残留：ls $CLINE_DIR/plugins"
echo
echo "回滚（任意时刻）："
echo "  mv $BACKUP/cline-permission-guard $CLINE_DIR/plugins/"
echo "  mv $BACKUP/permission-policy.json $CLINE_DIR/"
echo "  # 然后重启 Desktop"
