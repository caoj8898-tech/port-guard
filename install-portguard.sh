#!/bin/bash
# portguard v1.10 一键安装脚本
# 用法 (在 VPS 上, root):
#   bash install-portguard.sh
#   或: curl -fsSL https://raw.githubusercontent.com/caoj8898-tech/port-guard/main/install-portguard.sh | bash
# 安装只装脚本, 不改任何防火墙规则. 装完先跑菜单 1 扫描, 确认白名单没问题再跑 3 封闭.
set -e
VERSION="v1.10.1"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="/usr/local/bin/portguard"

if [ "$(id -u)" != "0" ]; then
    echo "请用 root 运行: sudo bash install-portguard.sh"
    exit 1
fi

for cmd in ss iptables; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "缺少 $cmd, 正在尝试安装 iproute2 / iptables..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && apt-get install -y -qq iproute2 iptables
        elif command -v yum >/dev/null 2>&1; then
            yum install -y -q iproute iptables
        else
            echo "装不了 $cmd, 请手动安装后再试"
            exit 1
        fi
    fi
done

# portguard.sh 优先用脚本旁边的本地文件；管道安装（curl | bash）时身边没有文件，就从仓库拉一个
PG_SRC="$SRC_DIR/portguard.sh"
if [ ! -f "$PG_SRC" ]; then
    echo "本地没有 portguard.sh，正在从仓库下载..."
    PG_SRC="$(mktemp)"
    if ! curl -fsSL https://raw.githubusercontent.com/caoj8898-tech/port-guard/main/portguard.sh -o "$PG_SRC" || [ ! -s "$PG_SRC" ]; then
        echo "下载 portguard.sh 失败，请检查网络或仓库地址"
        exit 1
    fi
fi

cp "$PG_SRC" "$BIN"
chmod +x "$BIN"
ln -sf "$BIN" /usr/local/bin/sm
rm -f /usr/local/bin/pg   # 旧快捷命令清理掉
mkdir -p /etc/portguard/backup
touch /var/log/portguard.log 2>/dev/null || true

echo ""
echo "portguard $VERSION 已安装."
echo "  菜单: portguard   (快捷命令 sm 也一样)"
echo "  扫描: portguard scan"
echo ""
echo "建议流程:"
echo "  1. 先跑 portguard 选 1, 只扫描不封, 核对白名单"
echo "  2. 装软件前选 2 开放所有端口 (60 分钟自动封回)"
echo "  3. 装完选 3 封闭闲置端口, 未知端口会让你先勾选"
echo "  4. 选 6 开启自动守护, 之后每天自动扫描+自动封, 不用人管"
echo "  5. 不想要了选 9 一键卸载, 防火墙恢复到安装前"
