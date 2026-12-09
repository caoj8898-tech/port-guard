#!/bin/bash
# portguard - VPS 端口自动扫描 / 封闭闲置端口 / 一键开放所有端口
# 版本 v1.13
# 适用: Debian / Ubuntu (iptables / nft 后端均可用 iptables 命令)
# 设计原则:
#   1. SSH 端口永不封, 先备份防火墙再动规则, 封之前先列出未知监听端口让用户勾选
#   2. 白名单动态生成: sshd 端口 + sing-box 配置端口 + 节点软件正在监听的端口(实测)
#      + 已知面板/服务端口 + 用户勾选保留的端口; 节点端口永不进封闭选项, 也永不释放
#   3. 一键开放所有端口只是 60 分钟装机模式, 到时自动封回, 不过夜;
#      封回之前先重新扫描一遍所有监听端口, 这 1 小时内新装程序正在用的
#      端口会自动保留下来 (记在 auto-keep.conf, 日志里列出来), 不会被误封
#   4. 自动守护每天定时重申白名单, 只记日志, 不静默封掉正在监听的未知端口
#   5. 一键卸载: 恢复安装前防火墙备份, 删定时任务, 删脚本/配置/日志
#   6. 封完全量验证: 白名单每个端口的 TCP/UDP 放行规则 (v4+v6) 都必须真的在,
#      任何一个缺失就恢复快照、拒绝封闭并点名是哪个端口, 绝不静默断节点
#   7. 端口来源先清洗再用: install.env 的值去单双引号再判空, 所有端口列表只接受
#      合法端口/端口段; 封闭前显示白名单来源个数, sing-box 在跑但白名单里一个
#      sing-box 端口都没有时大声警告
#   8. sing-box 端口从 config.json 和 conf/ 目录一起读: 正在跑的 sing-box 用
#      -C /etc/sing-box/conf 目录加载配置, config.json 只是残留文件, 只读它会漏端口
#   9. 白名单端口 TCP 和 UDP 都放行: UDP 服务 (Hy2/TUIC/s-ui 入站) 不能只靠
#      一次 ss 快照来放行, 快照漏了规则就缺了、验证还跟着漏过去 (v1.9 就是这么
#      断了 Hy2/TUIC); 白名单里的每个端口封闭时 TCP 和 UDP 规则都下, 验证时也
#      逐条验. 节点识别再放宽: 单机代理进程 (hysteria/tuic/anytls 等) 都认,
#      所有非回环 UDP 监听都认 (UDP 上都是正在用的服务); sing-box 配置目录从
#      正在跑的进程 (-C 目录 / -c 文件) 里找, 不只认 config.json 和 conf/,
#      别的服务器 (比如 Oracle) 布局不同也能读到
#   10. v1.10.1: 手动放行 (菜单 4) 立刻下 TCP 和 UDP 两条规则, 不用等下次封闭
#      才补 UDP; 安装提示和 README 里的菜单号按实际菜单改 (自动守护 6, 卸载 9)
#   11. s-ui 入站也读: 直连节点 (Hy2/TUIC/AnyTLS/Reality/VLESS/Trojan) 可能在
#      sing-box 里, 也可能在 s-ui 里 (CF 类节点只走 sing-box + 8080, 不变);
#      s-ui 的入站定义存在 /usr/local/s-ui/db/s-ui.db (SQLite 文件, 但直接按
#      文本读, 不用 sqlite3 也不用 python3, grep -a 就够); 从节点 URI 里提
#      端口 (:PORT) 和 Hy2 跳段 (mport=起-止), 再加单独的 "起-止" 和 "port": N,
#      全部先清洗再判合法端口/端口段; 443 既是网站 HTTPS 又是 s-ui Hy2 不跳
#      端口时备注两个都写; 库文件没有/读不到时静默返回空, 绝不挡住封闭
#   12. ss 的列会变: 同时给 -t 和 -u 时第一列是 Netid (tcp/udp), 本地地址是
#      $5; 只给 -t 或只给 -u 时没有 Netid 列, 本地地址是 $4, $5 是对端地址
#      (监听时是 *). TCP-only (ss -tlnpH) 和 UDP-only (ss -ulnH) 的地方
#      必须用 $4, 用 $5 会解析出 * 而不是端口号; v1.11 就是这么在定时
#      任务里 (没有 SSH 会话可兜底) 找不到 SSH 端口, 每天重申白名单失败
#   13. fanout 进程名就是 fanout (不是 xray): 节点进程名出现的地方都要
#      列上它 — 正在监听的节点端口识别 (node_live_ports) 和释放保护,
#      否则 xray.json 端口段之外的 fanout 节点端口 (比如 CF VLESS-WS
#      的 8899) 会被当成未知端口; 8899 不在 /var/lib/fanout/xray.json
#      里, 端口段 (22888-59161) 盖不到它, 只能靠进程名认出来
#
# 用法:
#   portguard            菜单
#   portguard scan       只扫描, 不改规则
#   portguard open-all   一键开放所有端口 (60 分钟后自动封回)
#   portguard close      一键封闭闲置端口 (交互式勾选未知端口)
#   portguard allow 8080,9000-9010   手动放行指定端口 (以后不再封)
#   portguard status     查看防火墙状态
#   portguard log        查看日志
#   portguard --autoclose   供定时任务调用: 开放期满自动封回
#   portguard --autoguard   供每天定时任务调用: 重申白名单并记日志
#   PORTGUARD_DRY_RUN=1 portguard close   演练模式, 只打印将执行的规则, 不真正改防火墙

VERSION="v1.13"
PROG="portguard"
REPO_RAW="https://raw.githubusercontent.com/caoj8898-tech/port-guard/main"

STATE_DIR="/etc/portguard"
STATE_FILE="$STATE_DIR/state.conf"
WHITELIST_FILE="$STATE_DIR/whitelist.conf"
USER_KEEP_FILE="$STATE_DIR/user-keep.conf"
AUTO_KEEP_FILE="$STATE_DIR/auto-keep.conf"
BACKUP_DIR="$STATE_DIR/backup"
BACKUP_ORIG="$BACKUP_DIR/iptables.rules.orig"
BACKUP_ORIG_V6="$BACKUP_DIR/ip6tables.rules.orig"
LOG_FILE="/var/log/portguard.log"
INSTALL_BIN="/usr/local/bin/portguard"

OPEN_ALL_SECONDS=3600

# 颜色
C_GREEN='\033[1;32m'
C_YELLOW='\033[1;33m'
C_RED='\033[1;31m'
C_CYAN='\033[0;36m'
# 正文默认绿色: C_RESET 回到绿色而不是终端默认白色
C_RESET='\033[0;32m'
# 退出时把终端颜色恢复成默认, 不然提示符一直是绿的
trap 'printf "\033[0m"' EXIT

DRY_RUN="${PORTGUARD_DRY_RUN:-0}"

log_msg() {
    local line="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    echo "$line" >> "$LOG_FILE" 2>/dev/null || true
    [ "$DRY_RUN" = "1" ] || true
}

msg_ok()   { echo -e "${C_GREEN}$*${C_RESET}"; }
msg_warn() { echo -e "${C_YELLOW}$*${C_RESET}"; }
msg_err()  { echo -e "${C_RED}$*${C_RESET}" >&2; }
msg_info() { echo -e "${C_CYAN}$*${C_RESET}"; }

need_root() {
    if [ "$(id -u)" != "0" ]; then
        msg_err "请用 root 运行: sudo $PROG"
        exit 1
    fi
}

ensure_dirs() {
    mkdir -p "$STATE_DIR" "$BACKUP_DIR" 2>/dev/null || true
    touch "$LOG_FILE" 2>/dev/null || true
    [ -f "$STATE_FILE" ] || printf 'MODE=closed\nOPEN_ALL_UNTIL=0\nAUTO_GUARD=off\n' > "$STATE_FILE"
    [ -f "$USER_KEEP_FILE" ] || touch "$USER_KEEP_FILE"
    [ -f "$AUTO_KEEP_FILE" ] || touch "$AUTO_KEEP_FILE"
}

# ---------- 状态读写 ----------
state_get() {
    local key="$1"
    grep -E "^${key}=" "$STATE_FILE" 2>/dev/null | cut -d= -f2- | tail -n 1
}
state_set() {
    local key="$1" val="$2"
    if grep -qE "^${key}=" "$STATE_FILE" 2>/dev/null; then
        sed -i "s|^${key}=.*|${key}=${val}|" "$STATE_FILE"
    else
        echo "${key}=${val}" >> "$STATE_FILE"
    fi
}

# ---------- 防火墙后端 ----------
# 优先 iptables (在新系统上它走 nft 后端, 照常用). 没有 iptables 才用 nft.
detect_fw() {
    if command -v iptables >/dev/null 2>&1; then echo "iptables"; return 0; fi
    if command -v nft >/dev/null 2>&1; then echo "nft"; return 0; fi
    echo "none"
}

# 执行一条防火墙命令, DRY_RUN 时只打印
fw() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] $*"
        return 0
    fi
    "$@"
}

# 同一条规则同时下到 iptables 和 ip6tables (有 ip6tables 时才下 v6)
# HAVE_IP6 第一次调用时检测并缓存
fw46() {
    fw iptables "$@"
    if [ -z "$HAVE_IP6" ]; then
        if command -v ip6tables >/dev/null 2>&1; then HAVE_IP6=1; else HAVE_IP6=0; fi
    fi
    if [ "$HAVE_IP6" = "1" ]; then fw ip6tables "$@"; fi
    return 0
}

# 把某个防火墙 (iptables/ip6tables) 退到全放行
_fw_accept_all() {
    local cmd="$1"
    fw "$cmd" -P INPUT ACCEPT 2>/dev/null || true
    fw "$cmd" -P FORWARD ACCEPT 2>/dev/null || true
    fw "$cmd" -P OUTPUT ACCEPT 2>/dev/null || true
    fw "$cmd" -F 2>/dev/null || true
}

backup_firewall() {
    ensure_dirs
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] backup firewall to $BACKUP_ORIG"
        return 0
    fi
    if [ ! -f "$BACKUP_ORIG" ]; then
        if command -v iptables-save >/dev/null 2>&1; then
            iptables-save > "$BACKUP_ORIG" 2>/dev/null || echo "# empty" > "$BACKUP_ORIG"
        elif command -v nft >/dev/null 2>&1; then
            nft list ruleset > "$BACKUP_ORIG" 2>/dev/null || echo "# empty" > "$BACKUP_ORIG"
        else
            echo "# no firewall tool" > "$BACKUP_ORIG"
        fi
        log_msg "已备份安装前防火墙规则到 $BACKUP_ORIG"
    fi
    if [ ! -f "$BACKUP_ORIG_V6" ]; then
        if command -v ip6tables-save >/dev/null 2>&1; then
            ip6tables-save > "$BACKUP_ORIG_V6" 2>/dev/null || echo "# empty" > "$BACKUP_ORIG_V6"
        else
            echo "# no firewall tool" > "$BACKUP_ORIG_V6"
        fi
    fi
    # 每次改规则前再存一份带时间的快照, 方便回滚 (v4 和 v6 用同一个时间戳)
    local ts
    ts=$(date +%Y%m%d-%H%M%S)
    if command -v iptables-save >/dev/null 2>&1; then
        iptables-save > "$BACKUP_DIR/iptables.rules.$ts" 2>/dev/null || true
    fi
    if command -v ip6tables-save >/dev/null 2>&1; then
        ip6tables-save > "$BACKUP_DIR/ip6tables.rules.$ts" 2>/dev/null || true
    fi
    # 只留最近 10 份快照
    ls -t "$BACKUP_DIR"/iptables.rules.20* 2>/dev/null | tail -n +11 | xargs -r rm -f
    ls -t "$BACKUP_DIR"/ip6tables.rules.20* 2>/dev/null | tail -n +11 | xargs -r rm -f
}

restore_firewall() {
    local ok4=0 ok6=0
    if [ -s "$BACKUP_ORIG" ] && grep -qv "^# " "$BACKUP_ORIG" 2>/dev/null && command -v iptables-restore >/dev/null 2>&1; then
        iptables-restore < "$BACKUP_ORIG" 2>/dev/null && ok4=1
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        if [ -s "$BACKUP_ORIG_V6" ] && grep -qv "^# " "$BACKUP_ORIG_V6" 2>/dev/null && command -v ip6tables-restore >/dev/null 2>&1; then
            ip6tables-restore < "$BACKUP_ORIG_V6" 2>/dev/null && ok6=1
        fi
    else
        ok6=1
    fi
    # 没恢复上的那一份退到全放行, 绝不把机器锁在 DROP 里
    [ "$ok4" = "0" ] && _fw_accept_all iptables
    [ "$ok6" = "0" ] && _fw_accept_all ip6tables
    return 0
}

# 恢复最近一次改规则前的快照 (backup_firewall 每次改规则前都会存一份)
# 没有快照时退到安装前备份 / 全放行, 绝不把机器锁在 DROP 里
restore_latest_snapshot() {
    local latest latest6 restored4=0 restored6=0
    latest=$(ls -t "$BACKUP_DIR"/iptables.rules.20* 2>/dev/null | head -n 1)
    if [ -n "$latest" ] && [ -s "$latest" ] && command -v iptables-restore >/dev/null 2>&1; then
        iptables-restore < "$latest" 2>/dev/null && restored4=1 && log_msg "已恢复快照 $latest"
    fi
    latest6=$(ls -t "$BACKUP_DIR"/ip6tables.rules.20* 2>/dev/null | head -n 1)
    if [ -n "$latest6" ] && [ -s "$latest6" ] && command -v ip6tables-restore >/dev/null 2>&1; then
        ip6tables-restore < "$latest6" 2>/dev/null && restored6=1 && log_msg "已恢复快照 $latest6"
    fi
    if [ "$restored4" = "0" ] && [ "$restored6" = "0" ]; then
        # 两份都没恢复上, 退到安装前备份 / 全放行
        restore_firewall
        return 0
    fi
    # 只恢复上一份的, 另一份退到全放行
    [ "$restored4" = "0" ] && _fw_accept_all iptables
    if command -v ip6tables >/dev/null 2>&1 && [ "$restored6" = "0" ]; then
        _fw_accept_all ip6tables
    fi
    return 0
}

# ---------- 端口发现 ----------
# 输出: "端口 协议 进程" 每行一个, 仅监听态
# 只绑 127.0.0.1 / ::1 的不算: 本机才能连, 外网本来就碰不到, 不用进白名单也不用封
list_listening() {
    ss -tulnH 2>/dev/null | awk '
    {
        proto=$1
        local_addr=$5
        if (local_addr ~ /^127\./ || local_addr ~ /^\[::1\]/) next
        # 本地地址形如 0.0.0.0:25800 / [::]:8080 / 192.168.1.5:3306
        n=split(local_addr, a, ":")
        port=a[n]
        gsub(/[^0-9]/, "", port)
        if (port == "") next
        print port, proto
    }' | sort -u -n
}

# 带进程名和详情的监听表, 输出: "端口 协议 进程名 详情"
# 详情 = 程序路径, sing-box/xray 端口再加节点类型 (读配置文件查)
list_listening_verbose() {
    local sb_map xr_map exe detail t tg
    sb_map=$(singbox_port_types)
    xr_map=$(xray_port_protocols)
    ss -tulnpH 2>/dev/null | awk '
    {
        proto=$1
        local_addr=$5
        if (local_addr ~ /^127\./ || local_addr ~ /^\[::1\]/) next
        proc=$0
        name="-"; pid=""
        if (match(proc, /users:\(\("([^"]+)"/)) {
            name=substr(proc, RSTART+9, RLENGTH-10)
            sub(/".*/, "", name)
            if (name == "sui") name = "s-ui"
        }
        if (match(proc, /pid=[0-9]+/)) {
            pid=substr(proc, RSTART+4, RLENGTH-4)
        }
        n=split(local_addr, a, ":")
        port=a[n]
        gsub(/[^0-9]/, "", port)
        if (port == "") next
        if (pid == "") pid = "-"
        print port, proto, name, pid
    }' | sort -u -n -k1,1 | while read -r port proto name pid; do
        exe="-"
        if [ -n "$pid" ] && [ -e "/proc/$pid/exe" ]; then
            exe=$(readlink "/proc/$pid/exe" 2>/dev/null || echo "-")
        fi
        detail="$exe"
        if [ "$name" = "sing-box" ]; then
            t=$(echo "$sb_map" | awk -v p="$port" '$1==p {print $2; exit}')
            tg=$(echo "$sb_map" | awk -v p="$port" '$1==p {print $3; exit}')
            [ -n "$t" ] && detail="$exe $t"
            [ -n "$tg" ] && [ "$tg" != "$t" ] && detail="$detail ($tg)"
        elif [ "$name" = "xray" ]; then
            t=$(echo "$xr_map" | awk -v p="$port" '$1==p {print $2; exit}')
            [ -n "$t" ] && detail="$exe $t"
        fi
        printf '%s %s %s %s %s\n' "$port" "$proto" "$name" "$pid" "$detail"
    done
}

# 从配置文件里读 Port (忽略注释行, 只取端口号)
_sshd_config_ports() {
    grep -iE '^[[:space:]]*Port[[:space:]]+[0-9]+' "$1" 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+$'
}

# 发现所有 SSH 端口 (多来源取并集, 宁可多放一个, 绝不错放):
# 1) 正在跑的 sshd 实际监听端口 2) sshd_config 里的 Port (含 Include 的文件和 sshd_config.d/)
# 3) 当前 SSH 会话连进来的端口 (SSH_CONNECTION 第 4 段)
# 注意: 没有兜底 22 — 找不到任何 SSH 证据时返回空, 调用方必须拒绝封闭 (SSH 高于一切)
sshd_ports() {
    local found=""
    local p
    # 1) 正在跑的 sshd
    for p in $(ss -tlnpH 2>/dev/null | grep -i sshd | awk '{n=split($4,a,":"); print a[n]}' | grep -E '^[0-9]+$' | sort -n -u); do
        found="$found
$p"
    done
    # 2) sshd_config 里的 Port
    if [ -f /etc/ssh/sshd_config ]; then
        for p in $(_sshd_config_ports /etc/ssh/sshd_config); do
            found="$found
$p"
        done
        # Include 进来的文件 (一行可写多个路径)
        local inc f
        for inc in $(grep -iE '^[[:space:]]*Include[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | awk '{$1=""; print $0}'); do
            for f in $inc; do
                [ -f "$f" ] || continue
                for p in $(_sshd_config_ports "$f"); do
                    found="$found
$p"
                done
            done
        done
    fi
    # sshd_config.d/ 下的文件 (Debian/Ubuntu 默认 Include)
    local f
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] || continue
        for p in $(_sshd_config_ports "$f"); do
            found="$found
$p"
        done
    done
    # 3) 当前 SSH 会话的端口
    if [ -n "$SSH_CONNECTION" ]; then
        p=$(echo "$SSH_CONNECTION" | awk '{print $4}')
        case "$p" in
            ''|*[!0-9]*) ;;
            *) found="$found
$p" ;;
        esac
    fi
    echo "$found" | grep -E '^[0-9]+$' | sort -n -u
}

# 兼容: 只要第一个 SSH 端口 (展示用)
sshd_port() {
    sshd_ports | head -n 1
}

# 读一个进程的启动参数 (cmdline 是 NUL 分隔, 转空格后输出); 读不到返回空, 不报错
singbox_proc_args() {
    local pid="$1"
    tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true
}

# 正在跑的 sing-box 实际加载的配置来源 (从进程启动参数 -C 目录 / -c 文件读)
# 有的机器配置不在 /etc/sing-box/config.json 和 conf/ (比如 Oracle),
# 只认死路径会漏端口. 输出每行一个来源, 前缀 D: 是目录, F: 是单个文件, 已去重.
# 进程没在跑、cmdline 读不到/是空的 (DD 上见过 tr 输出为空), 都返回空,
# 调用方只用死路径兜底, 绝不报错、绝不挡住封闭.
singbox_config_sources() {
    local pid args prev a
    command -v pgrep >/dev/null 2>&1 || return 0
    for pid in $(pgrep -x sing-box 2>/dev/null); do
        case "$pid" in ''|*[!0-9]*) continue ;; esac
        args=$(singbox_proc_args "$pid")
        [ -n "$args" ] || continue
        prev=""
        for a in $args; do
            case "$prev" in
                -C) [ -n "$a" ] && printf '%s\n' "D:$a" ;;
                -c) [ -n "$a" ] && printf '%s\n' "F:$a" ;;
            esac
            # -C<目录> / -c<文件> 连写形式也认
            case "$a" in
                -C*) [ "${#a}" -gt 2 ] && printf '%s\n' "D:${a#-C}" ;;
                -c*) [ "${#a}" -gt 2 ] && printf '%s\n' "F:${a#-c}" ;;
            esac
            prev="$a"
        done
    done | sort -u
}

singbox_ports() {
    # 从 /etc/sing-box/config.json 和 /etc/sing-box/conf/*.json 读真实端口, 这是最准的来源
    # (v1.9: 正在跑的 sing-box 用 -C /etc/sing-box/conf 目录加载配置, config.json 只是个
    #  635 字节的残留文件, 只有 1 个 listen_port; 只读它会漏掉所有节点端口)
    # (v1.8: 输出统一过一遍合法端口过滤, 引号残留/空行/垃圾值都进不了白名单和规则)
    # (v1.10: 再加进程发现的配置来源, 布局不同的机器 (比如 Oracle) 也能读到)
    local discovered=""
    discovered=$(singbox_config_sources)
    {
    if [ -f /etc/sing-box/config.json ]; then
        grep -hoE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' /etc/sing-box/config.json 2>/dev/null \
            | grep -oE '[0-9]+$'
    fi
    if [ -d /etc/sing-box/conf ]; then
        grep -hoE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' /etc/sing-box/conf/*.json 2>/dev/null \
            | grep -oE '[0-9]+$'
    fi
    # 正在跑的 sing-box 实际加载的配置 (-C 目录 / -c 文件); 和死路径重复的跳过
    local src d f
    for src in $discovered; do
        case "$src" in
            D:*)
                d="${src#D:}"
                [ -d "$d" ] || continue
                [ "$d" = "/etc/sing-box/conf" ] && continue
                grep -hoE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' "$d"/*.json 2>/dev/null \
                    | grep -oE '[0-9]+$'
                ;;
            F:*)
                f="${src#F:}"
                [ -f "$f" ] || continue
                [ "$f" = "/etc/sing-box/config.json" ] && continue
                grep -hoE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' "$f" 2>/dev/null \
                    | grep -oE '[0-9]+$'
                ;;
        esac
    done
    # install.env 里的起始端口是兜底: 19 个协议从起始端口连续分配
    if [ -f /etc/sing-box/install.env ]; then
        local start="" n=""
        start=$(strip_quotes "$(grep -E '^WIZ_START_PORT=' /etc/sing-box/install.env 2>/dev/null | cut -d= -f2)")
        case "$start" in *[!0-9]*|"") start="" ;; esac
        if [ -n "$start" ]; then
            # 只在所有配置来源 (死路径 + 进程发现) 都读不到时才用起始端口推断, 避免重复
            if [ ! -f /etc/sing-box/config.json ] && [ ! -d /etc/sing-box/conf ] && [ -z "$discovered" ]; then
                seq "$start" $((start + 18))
            fi
        fi
        # Hysteria2 跳端口段, 形如 40000-40100 (v1.8: 空值常写成 '' , 必须先去引号再判空)
        local hop=""
        hop=$(strip_quotes "$(grep -E '^WIZ_HY2_HOP=' /etc/sing-box/install.env 2>/dev/null | cut -d= -f2)")
        [ -n "$hop" ] && printf '%s\n' "$hop"
    fi
    } | grep -E '^[0-9]+(-[0-9]+)?$'
}

fanout_ports() {
    # s-ui 的 fanout xray: inbounds 很多, 直接取端口段首尾, 不逐个展开
    if [ -f /var/lib/fanout/xray.json ]; then
        local ports
        ports=$(grep -oE '"port"[[:space:]]*:[[:space:]]*[0-9]+' /var/lib/fanout/xray.json 2>/dev/null | grep -oE '[0-9]+$' | sort -n -u)
        if [ -n "$ports" ]; then
            local lo hi
            lo=$(echo "$ports" | head -n 1)
            hi=$(echo "$ports" | tail -n 1)
            # fanout 端口是连续大段, 用一个范围表示, 避免上万条规则
            if [ "$lo" != "$hi" ]; then
                echo "${lo}-${hi}"
            else
                echo "$lo"
            fi
        fi
    fi
}

# s-ui 入站端口 (读 /usr/local/s-ui/db/s-ui.db)
# 直连节点 (Hy2/TUIC/AnyTLS/Reality/VLESS/Trojan) 可能在 sing-box 里, 也可能在
# s-ui 里; s-ui 的入站定义只存在这个库里, 不读它就漏端口 (CC 的 Hy2 跳段
# 20000-30000 就是这么漏掉的, sing-box 里根本没有 Hy2).
# 库是 SQLite 文件, 但直接按文本读 (grep -a): 不用 sqlite3 (CC 上没装),
# 不用 python3, 不装任何东西. 库没有/读不到时静默返回空, 绝不报错、绝不挡住封闭.
# 来源 (CC 实测文本为准):
#   (a) Hy2 跳段: 节点 URI 里的 mport=起-止 (如 mport=20000-30000)
#   (b) 单独的 "起-止" 字符串 (s-ui 设置里跳段常这么存, 如 "20000-30000")
#   (c) 节点 URI 里的端口: scheme://...@host:PORT (如 ...:19660?...#hysteria2-CC-tiaoyue)
#   (d) 设置 JSON 里的 "port": N
# 输出每行一个端口或一个范围, 已去重排序, 只接受合法端口/端口段
# (单端口 1-65535; 范围起止都在 1-65535 且起 < 止; 其余一律丢掉)
sui_ports() {
    local db="/usr/local/s-ui/db/s-ui.db"
    [ -f "$db" ] || return 0
    [ -r "$db" ] || return 0
    {
        grep -a -oE 'mport=[0-9]+-[0-9]+' "$db" 2>/dev/null | sed 's/^mport=//'
        grep -a -oE '"[0-9]+-[0-9]+"' "$db" 2>/dev/null | tr -d '"'
        grep -a -oE '(hysteria2|hysteria|tuic|vless|vmess|trojan|shadowsocks|anytls|naive)://[^"]*' "$db" 2>/dev/null \
            | grep -oE '@[^"/?#]*:[0-9]+' | sed 's/.*://'
        grep -a -oE '"port"[[:space:]]*:[[:space:]]*[0-9]+' "$db" 2>/dev/null | grep -oE '[0-9]+$'
    } 2>/dev/null | awk -F- '
        /^[0-9]+$/ { if ($1 >= 1 && $1 <= 65535) print $0; next }
        /^[0-9]+-[0-9]+$/ { if ($1 >= 1 && $1 <= 65535 && $2 >= 1 && $2 <= 65535 && $1 < $2) print $0 }
    ' | sort -u
}

# s-ui 入站端口 -> 协议, 每行 "端口 协议" 或 "端口段 协议 hop" (读 s-ui.db 里的节点 URI)
# 协议名取自 URI 的 scheme (hysteria2/tuic/vless/...); 只从 URI 读, "port": N
# 读到的端口没有协议名, 备注时按 "s-ui 节点" 兜底. 库没有/读不到时返回空.
sui_port_types() {
    local db="/usr/local/s-ui/db/s-ui.db"
    [ -f "$db" ] || return 0
    [ -r "$db" ] || return 0
    grep -a -oE '(hysteria2|hysteria|tuic|vless|vmess|trojan|shadowsocks|anytls|naive)://[^"]*' "$db" 2>/dev/null | sort -u | awk '
    {
        uri=$0
        scheme=uri; sub(/:\/\/.*/, "", scheme)
        if (match(uri, /@[^"/?#]*:[0-9]+/)) {
            s=substr(uri, RSTART, RLENGTH)
            sub(/^.*:/, "", s)
            print s, scheme
        }
        if (match(uri, /mport=[0-9]+-[0-9]+/)) {
            s=substr(uri, RSTART, RLENGTH)
            sub(/^mport=/, "", s)
            print s, scheme, "hop"
        }
    }'
}

# sing-box 入站端口 -> 类型和 tag, 每行 "端口 类型 tag" (读配置文件)
singbox_port_types() {
    local files=() src d f
    [ -f /etc/sing-box/config.json ] && files+=("/etc/sing-box/config.json")
    if [ -d /etc/sing-box/conf ]; then
        for f in /etc/sing-box/conf/*.json; do [ -f "$f" ] && files+=("$f"); done
    fi
    # 进程发现的配置 (-C 目录展开 *.json, -c 文件直接加; 和死路径重复的跳过)
    for src in $(singbox_config_sources); do
        case "$src" in
            D:*)
                d="${src#D:}"
                [ -d "$d" ] || continue
                [ "$d" = "/etc/sing-box/conf" ] && continue
                for f in "$d"/*.json; do [ -f "$f" ] && files+=("$f"); done
                ;;
            F:*)
                f="${src#F:}"
                [ -f "$f" ] || continue
                [ "$f" = "/etc/sing-box/config.json" ] && continue
                files+=("$f")
                ;;
        esac
    done
    [ "${#files[@]}" -eq 0 ] && return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 -c '
import json, sys
for f in sys.argv[1:]:
    try:
        cfg = json.load(open(f))
    except Exception:
        continue
    for ib in cfg.get("inbounds", []):
        p = ib.get("listen_port")
        if isinstance(p, int):
            print(p, ib.get("type", ""), ib.get("tag", ""))
' "${files[@]}" 2>/dev/null
}

# fanout xray 入站端口 -> 协议, 每行 "端口 协议" (读配置文件)
xray_port_protocols() {
    [ -f /var/lib/fanout/xray.json ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 -c '
import json, sys
try:
    cfg = json.load(open("/var/lib/fanout/xray.json"))
except Exception:
    sys.exit(0)
for ib in cfg.get("inbounds", []):
    p = ib.get("port")
    if isinstance(p, int):
        print(p, ib.get("protocol", ""))
' 2>/dev/null
}

# 节点软件正在监听的端口 (从实际 ss 结果读, 不依赖配置文件):
# sing-box / xray / fanout / s-ui / nginx 占着的端口, 一律自动放行, 永不提示封闭
# 哪怕配置文件漏了、端口改了, 只要程序在跑、端口在监听, 就不会被误封
# (v1.10: 单机代理进程也认; UDP 监听一律认, 不管哪个进程 -- UDP 上都是
#  正在用的服务 (代理/DNS/VPN/QUIC), 封了就断; TCP 只认已知节点软件,
#  未知 TCP 端口走菜单 3 勾选, 比如 1Panel 的 40482 照样能封)
# 返回: 每行一个端口 (TCP+UDP, 去重排序)
node_live_ports() {
    ss -tulnpH 2>/dev/null | awk '
    {
        local_addr=$5
        if (local_addr ~ /^127\./ || local_addr ~ /^\[::1\]/) next
        line=$0
        name=""
        if (match(line, /users:\(\("([^"]+)"/)) {
            name=substr(line, RSTART+9, RLENGTH-10)
            sub(/".*/, "", name)
        }
        if ($1 != "udp" && name != "sing-box" && name != "xray" && name != "fanout" && name != "sui" && name != "s-ui" && name != "nginx" && name != "hysteria" && name != "hysteria2" && name != "tuic" && name != "anytls" && name != "trojan" && name != "trojan-go" && name != "v2ray" && name != "v2fly" && name != "naive" && name != "naiveproxy") next
        n=split(local_addr, a, ":")
        port=a[n]
        gsub(/[^0-9]/, "", port)
        if (port != "") print port
    }' | sort -n -u
}

# 端口当前被哪些 pid 占着, 每行一个 pid
port_pids() {
    local p="$1"
    ss -tulnpH 2>/dev/null | awk -v p="$p" '
    {
        n=split($5, a, ":"); port=a[n]; gsub(/[^0-9]/, "", port)
        if (port != p) next
        line=$0
        while (match(line, /pid=[0-9]+/)) {
            print substr(line, RSTART+4, RLENGTH-4)
            line=substr(line, RSTART+RLENGTH)
        }
    }' | sort -n -u
}

# pid 当前占着哪些监听端口, 每行一个
pid_ports() {
    local target="$1"
    ss -tulnpH 2>/dev/null | awk -v target="$target" '
    {
        n=split($5, a, ":"); port=a[n]; gsub(/[^0-9]/, "", port)
        if (port == "") next
        line=$0
        while (match(line, /pid=[0-9]+/)) {
            p=substr(line, RSTART+4, RLENGTH-4)
            if (p == target) { print port; break }
            line=substr(line, RSTART+RLENGTH)
        }
    }' | sort -n -u
}

# iptables --dport 只认冒号范围 ("40000:40100"), 白名单里是横杠 ("40000-40100"), 这里转换
port_range_iptables() {
    case "$1" in
        *-*) echo "${1%-*}:${1#*-}" ;;
        *) echo "$1" ;;
    esac
}

# 去掉 install.env 里值的引号/反斜杠/空格 (v1.8: 空值常写成 '' 或 "", 只去双引号会漏掉单引号,
# 残留的 '' 会被当成一个端口传给 iptables, 导致封闭失败)
strip_quotes() {
    local v="$1"
    v=${v//[\"\'\\ ]/}
    printf '%s' "$v"
}

# sing-box 正在监听的端口 (只取 sing-box 进程, 用于诊断配置是否读到)
singbox_live_ports() {
    ss -tulnpH 2>/dev/null | awk '
    {
        local_addr=$5
        if (local_addr ~ /^127\./ || local_addr ~ /^\[::1\]/) next
        line=$0
        name=""
        if (match(line, /users:\(\("([^"]+)"/)) {
            name=substr(line, RSTART+9, RLENGTH-10)
            sub(/".*/, "", name)
        }
        if (name != "sing-box") next
        n=split(local_addr, a, ":")
        port=a[n]
        gsub(/[^0-9]/, "", port)
        if (port != "") print port
    }' | sort -n -u
}

# 端口是否在白名单里 (支持单个端口和 a-b 范围)
port_in_list() {
    local port="$1"; shift
    local item lo hi
    for item in "$@"; do
        case "$item" in
            *-*)
                lo="${item%-*}"; hi="${item#*-}"
                if [ "$port" -ge "$lo" ] 2>/dev/null && [ "$port" -le "$hi" ] 2>/dev/null; then return 0; fi
                ;;
            *)
                [ "$port" = "$item" ] && return 0
                ;;
        esac
    done
    return 1
}

# ---------- 白名单 ----------
# 动态生成, 每次封端口前重新算, 不吃旧缓存
# 输出到 stdout, 每行一个端口或一个范围, 已去重排序
build_whitelist() {
    local out=""
    local ssh_p
    ssh_p=$(sshd_ports)
    [ -n "$ssh_p" ] && out="$out
$ssh_p"
    # 常用端口
    out="$out
80
443
8080"
    # sing-box 直连协议端口 + Hy2 跳端口段
    local sb
    sb=$(singbox_ports)
    [ -n "$sb" ] && out="$out
$sb"
    # s-ui 入站端口 + Hy2 跳端口段 (读 s-ui.db; 直连节点可能在 s-ui 里, 不只在 sing-box 里)
    local sui
    sui=$(sui_ports)
    [ -n "$sui" ] && out="$out
$sui"
    # vps-panel 25800 (只在装了面板时加, 下同)
    if [ -f /opt/vps-panel/panel.py ] || ss -tlnH 2>/dev/null | grep -q ':25800 '; then
        out="$out
25800"
    fi
    # Oracle 面板 5887
    if [ -d /root/Oracle-mianban ] || [ -d ~/Oracle-mianban ] || ss -tlnH 2>/dev/null | grep -q ':5887 '; then
        out="$out
5887"
    fi
    # r-bot 9527
    if ss -tlnH 2>/dev/null | grep -q ':9527 '; then
        out="$out
9527"
    fi
    # s-ui 面板端口 (只在 s-ui 在跑时加)
    if systemctl is-active --quiet s-ui.service 2>/dev/null || [ -d /usr/local/s-ui ]; then
        out="$out
2095
2096
35957"
    fi
    # fanout xray 端口段
    local fo
    fo=$(fanout_ports)
    [ -n "$fo" ] && out="$out
$fo"
    # 节点软件正在监听的端口 (实测为准, 配置文件漏了也不怕)
    local nl
    nl=$(node_live_ports)
    [ -n "$nl" ] && out="$out
$nl"
    # sub-merge 走 Unix socket + 8080, 不单独占端口, 不加
    # 用户之前勾选保留的端口
    if [ -f "$USER_KEEP_FILE" ]; then
        out="$out
$(cat "$USER_KEEP_FILE" 2>/dev/null)"
    fi
    # 开放期内自动保留的端口 (自动封回时重新扫描发现的新监听端口)
    if [ -f "$AUTO_KEEP_FILE" ]; then
        out="$out
$(cat "$AUTO_KEEP_FILE" 2>/dev/null)"
    fi
    echo "$out" | grep -E '^[0-9]+(-[0-9]+)?$' | sort -u -t- -k1,1n
}

save_whitelist() {
    ensure_dirs
    build_whitelist > "$WHITELIST_FILE"
}

# 打印白名单, 每个端口带备注 (是谁的), 没在监听的标出来
# 用法: show_whitelist_annotated [白名单内容, 默认读 WHITELIST_FILE]
show_whitelist_annotated() {
    local wl="$1"
    [ -n "$wl" ] || wl=$(cat "$WHITELIST_FILE" 2>/dev/null)
    local ssh_p sb_map sui_map sui_list nl hop fo live
    ssh_p=$(sshd_ports)
    sb_map=$(singbox_port_types)
    sui_map=$(sui_port_types)
    sui_list=$(sui_ports)
    nl=$(node_live_ports)
    hop=$(strip_quotes "$(grep -E '^WIZ_HY2_HOP=' /etc/sing-box/install.env 2>/dev/null | cut -d= -f2)")
    fo=$(fanout_ports)
    live=$(list_listening | awk '{print $1}' | sort -n -u)
    local item note mark
    for item in $wl; do
        note=""
        if port_in_list "$item" $ssh_p; then note="SSH 登录";
        else case "$item" in
            80) note="网站 HTTP" ;;
            443) note="网站 HTTPS" ;;
            8080) note="订阅/节点入口" ;;
            25800) note="Vps Panel" ;;
            5887) note="Oracle 面板" ;;
            9527) note="r-bot" ;;
            2095|2096|35957) note="s-ui" ;;
        esac; fi
        # 基础端口同时也是 s-ui 入站时, 两个来源都标出来
        # (比如 443 既是网站 HTTPS 又是 s-ui Hy2 不跳端口)
        if [ -n "$note" ] && [ "$note" != "SSH 登录" ]; then
            local sui_proto=""
            sui_proto=$(echo "$sui_map" | awk -v p="$item" '$1==p && $3!="hop" {print $2; exit}')
            if [ -n "$sui_proto" ]; then
                sui_proto=$(printf '%s' "$sui_proto" | awk '{print toupper(substr($0,1,1)) substr($0,2)}')
                note="$note / s-ui $sui_proto"
            fi
        fi
        if [ -z "$note" ]; then
            note=$(echo "$sb_map" | awk -v p="$item" '$1==p {print "sing-box " $2; exit}')
        fi
        if [ -z "$note" ] && [ -n "$hop" ] && [ "$item" = "$hop" ]; then note="Hysteria2 端口跳跃"; fi
        # s-ui 入站 (读 s-ui.db): 跳段先标, 再标普通端口, 协议名首字母大写
        if [ -z "$note" ]; then
            note=$(echo "$sui_map" | awk -v p="$item" '$1==p && $3=="hop" {n=$2; n=toupper(substr(n,1,1)) substr(n,2); print "s-ui " n " 端口跳跃"; exit}')
        fi
        if [ -z "$note" ]; then
            note=$(echo "$sui_map" | awk -v p="$item" '$1==p && $3!="hop" {n=$2; n=toupper(substr(n,1,1)) substr(n,2); print "s-ui " n; exit}')
        fi
        if [ -z "$note" ] && [ -n "$fo" ]; then
            local f flo fhi
            for f in $fo; do
                if [[ "$f" == *-* ]]; then
                    flo="${f%-*}"; fhi="${f#*-}"
                    if [[ "$item" == *-* ]]; then
                        [ "$item" = "$f" ] && { note="s-ui 节点"; break; }
                    elif [ "$item" -ge "$flo" ] 2>/dev/null && [ "$item" -le "$fhi" ] 2>/dev/null; then
                        note="s-ui 节点"; break
                    fi
                elif [ "$item" = "$f" ]; then
                    note="s-ui 节点"; break
                fi
            done
        fi
        # s-ui 里有但没标出协议的端口 (比如只从 "port": N 读到的), 也算 s-ui 的
        if [ -z "$note" ]; then
            local s
            for s in $sui_list; do
                if [ "$item" = "$s" ]; then note="s-ui 节点"; break; fi
            done
            if [ -z "$note" ] && port_in_list "$item" $sui_list; then note="s-ui 节点"; fi
        fi
        if [ -z "$note" ] && port_in_list "$item" $nl; then note="节点软件正在监听"; fi
        if [ -z "$note" ] && [ -f "$USER_KEEP_FILE" ] && grep -qx "$item" "$USER_KEEP_FILE" 2>/dev/null; then note="手动保留"; fi
        if [ -z "$note" ] && [ -f "$AUTO_KEEP_FILE" ] && grep -qx "$item" "$AUTO_KEEP_FILE" 2>/dev/null; then note="自动保留"; fi
        [ -z "$note" ] && note="未知来源"
        # 范围端口: 只要有一个在监听就不标未监听
        mark=""
        if [[ "$item" == *-* ]]; then
            local lo="${item%-*}" hi="${item#*-}" found=0 lp
            for lp in $live; do
                if [ "$lp" -ge "$lo" ] 2>/dev/null && [ "$lp" -le "$hi" ] 2>/dev/null; then found=1; break; fi
            done
            [ "$found" = "0" ] && mark=" (当前未监听)"
        else
            port_in_list "$item" $live || mark=" (当前未监听)"
        fi
        printf '  %s (%s)%s\n' "$item" "$note" "$mark"
    done
}

# ---------- 扫描 ----------
do_scan() {
    save_whitelist
    local wl auto_keep
    wl=$(cat "$WHITELIST_FILE" 2>/dev/null)
    auto_keep=$(cat "$AUTO_KEEP_FILE" 2>/dev/null)
    echo -e "${C_YELLOW}=== 正在监听的端口 (ss -tulnp) ===${C_RESET}"
    printf '%-8s %-6s %-10s %-12s %s\n' "端口" "协议" "状态" "进程" "详情"
    local line port proto name pid status detail
    while read -r port proto name pid detail; do
        [ -z "$port" ] && continue
        if port_in_list "$port" $auto_keep; then status="自动保留"; elif port_in_list "$port" $wl; then status="白名单"; else status="未知"; fi
        printf '%-8s %-6s %-10s %-12s %s\n' "$port" "$proto" "$status" "$name" "$detail"
    done <<EOF
$(list_listening_verbose)
EOF
    echo ""
    echo "白名单端口 (每个端口都带备注):"
    show_whitelist_annotated "$wl"
    echo "说明: 白名单 = SSH + 80/443/8080 + sing-box 端口 + 已装面板/服务端口 + 你之前勾选保留的端口"
    echo "未知端口不代表一定有问题, 可能是你新装的软件, 封闭前会让你逐个勾选"
}

# 未知监听端口列表, 每行一个端口
unknown_listening_ports() {
    local wl
    wl=$(cat "$WHITELIST_FILE" 2>/dev/null)
    list_listening | awk '{print $1}' | sort -n -u | while read -r port; do
        port_in_list "$port" $wl || echo "$port"
    done
}

# 结束占着端口的程序, 把端口空出来: 先 SIGTERM, 3 秒后还活着再 SIGKILL, 最后确认端口已空
# 用法: release_port 端口 pid1 pid2...
# 杀之前会重新确认 pid 还占着这个端口, 防止 pid 已复用或进程已退出
release_port() {
    local port="$1"; shift
    if [ "$#" -eq 0 ]; then
        echo "  端口 $port: 没有找到占用进程, 跳过."
        return 1
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY RUN] 会结束端口 $port 的进程: $* (实际不执行)"
        return 0
    fi
    local pid fresh ok=0
    for pid in "$@"; do
        [ "$pid" = "-" ] && continue
        fresh=$(port_pids "$port")
        echo "$fresh" | grep -qx "$pid" || { echo "  端口 $port: pid $pid 已不在该端口上, 跳过."; continue; }
        kill -TERM "$pid" 2>/dev/null || { echo "  端口 $port: 结束 pid $pid 失败 (权限不足或进程已退出)."; continue; }
        ok=1
    done
    [ "$ok" = "0" ] && return 1
    sleep 3
    for pid in "$@"; do
        [ "$pid" = "-" ] && continue
        kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null
    done
    sleep 1
    if ss -tulnH 2>/dev/null | awk -v p="$port" '{n=split($5,a,":"); gsub(/[^0-9]/,"",a[n]); if (a[n]==p) found=1} END {exit !found}'; then
        echo "  端口 $port 还被占着, 释放失败."
        return 1
    fi
    echo "  端口 $port 已释放."
    return 0
}

# ---------- 封闭 ----------
apply_close_rules() {
    local wl="$1"
    local fw_type
    fw_type=$(detect_fw)
    if [ "$fw_type" = "none" ]; then
        msg_err "没找到 iptables 或 nft, 装不上防火墙规则"
        return 1
    fi
    # 硬检查: 白名单是空的, 坚决不封 (白名单坏了也不能把自己锁外面)
    if [ -z "$(echo "$wl" | tr -d ' \n\t')" ]; then
        msg_err "白名单是空的, 拒绝封闭, 规则没有改动."
        return 1
    fi
    # SSH 高于白名单: SSH 端口是独立保障, 不是白名单里的一项
    # 多来源发现所有 SSH 端口; 一个都找不到就拒绝封闭, 绝不赌
    local ssh_ports
    ssh_ports=$(sshd_ports)
    if [ -z "$(echo "$ssh_ports" | tr -d ' \n\t')" ]; then
        msg_err "没找到任何 SSH 端口 (sshd 没在跑、也没有配置文件和 SSH 会话), 为防止把自己锁外面, 拒绝封闭, 规则没有改动."
        return 1
    fi
    # SSH 端口也放进白名单 (保持白名单完整, 供菜单 3/状态显示用)
    local sp
    for sp in $ssh_ports; do
        if ! port_in_list "$sp" $wl; then
            wl="$wl
$sp"
            log_msg "封闭时补上 SSH 端口 $sp (白名单里没有)"
        fi
    done
    backup_firewall
    log_msg "封闭闲置端口, 白名单: $(echo "$wl" | tr '\n' ' ')"
    # 先放行, 再收紧: 避免中间状态把自己锁外面 (v4 和 v6 同一套规则)
    fw46 -P INPUT ACCEPT
    fw46 -P FORWARD DROP
    fw46 -P OUTPUT ACCEPT
    fw46 -F INPUT 2>/dev/null || true
    fw46 -F FORWARD 2>/dev/null || true
    # 本机回环 + 已建立连接, 永远放行
    fw46 -A INPUT -i lo -j ACCEPT
    fw46 -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fw iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/s -j ACCEPT
    if command -v ip6tables >/dev/null 2>&1; then
        fw ip6tables -A INPUT -p ipv6-icmp --icmpv6-type echo-request -m limit --limit 5/s -j ACCEPT
    fi
    # SSH 端口先放行 (高于白名单, 独立保障)
    local sp
    for sp in $ssh_ports; do
        [ -z "$sp" ] && continue
        fw46 -A INPUT -p tcp --dport "$sp" -j ACCEPT
    done
    # 白名单: TCP 全放 (范围端口转成 iptables 认的冒号写法; SSH 端口上面已放, 这里跳过, 避免重复规则)
    local item
    for item in $wl; do
        [ -z "$item" ] && continue
        if port_in_list "$item" $ssh_ports; then continue; fi
        fw46 -A INPUT -p tcp --dport "$(port_range_iptables "$item")" -j ACCEPT
    done
    # 白名单: UDP 全放 (v1.10: 白名单里的每个端口 TCP 和 UDP 都放行, 不能只靠
    # sing-box 端口和一次 ss 快照来放 UDP; s-ui 的 443/58174 就是这么漏掉的,
    # 封闭后 Hy2/TUIC 超时. SSH 端口也放 UDP, 和验证逐条对应, 规则本身无害)
    for item in $wl; do
        [ -z "$item" ] && continue
        fw46 -A INPUT -p udp --dport "$(port_range_iptables "$item")" -j ACCEPT
    done
    # UDP: sing-box 的端口和跳段照旧放行
    local sb
    sb=$(singbox_ports)
    for item in $sb; do
        [ -z "$item" ] && continue
        fw46 -A INPUT -p udp --dport "$(port_range_iptables "$item")" -j ACCEPT
    done
    # UDP: 白名单里正在 UDP 监听的端口也放行 (自动保留/手动放行的 UDP 服务才不会被误封)
    local udp_listening p
    udp_listening=$(ss -ulnH 2>/dev/null | awk '{n=split($4,a,":"); p=a[n]; gsub(/[^0-9]/,"",p); if (p!="") print p}' | sort -n -u)
    for p in $udp_listening; do
        [ -z "$p" ] && continue
        if port_in_list "$p" $wl; then
            fw46 -A INPUT -p udp --dport "$p" -j ACCEPT
        fi
    done
    # 默认拒绝其余入站 (REJECT 比 DROP 好排错, 但扫描器能立刻知道端口关了; 用 DROP 更安静)
    fw46 -P INPUT DROP
    if [ "$DRY_RUN" != "1" ]; then
        # 封完验证: 每个 SSH 端口都必须放行、INPUT 必须是 DROP (v4 和 v6 都验), 否则恢复快照
        local ok=1
        for sp in $ssh_ports; do
            [ -z "$sp" ] && continue
            if ! iptables -C INPUT -p tcp --dport "$sp" -j ACCEPT 2>/dev/null; then
                msg_err "验证失败: SSH 端口 $sp 没有放行, 正在恢复封闭前的快照."
                ok=0
                break
            fi
        done
        if [ "$ok" = "1" ]; then
            local policy
            policy=$(iptables -S INPUT 2>/dev/null | head -n 1)
            if [ "$policy" != "-P INPUT DROP" ]; then
                msg_err "验证失败: INPUT 策略不是 DROP ($policy), 正在恢复封闭前的快照."
                ok=0
            fi
        fi
        if [ "$ok" = "1" ] && [ "$HAVE_IP6" = "1" ]; then
            for sp in $ssh_ports; do
                [ -z "$sp" ] && continue
                if ! ip6tables -C INPUT -p tcp --dport "$sp" -j ACCEPT 2>/dev/null; then
                    msg_err "验证失败: IPv6 上 SSH 端口 $sp 没有放行, 正在恢复封闭前的快照."
                    ok=0
                    break
                fi
            done
            if [ "$ok" = "1" ]; then
                local policy6
                policy6=$(ip6tables -S INPUT 2>/dev/null | head -n 1)
                if [ "$policy6" != "-P INPUT DROP" ]; then
                    msg_err "验证失败: IPv6 INPUT 策略不是 DROP ($policy6), 正在恢复封闭前的快照."
                    ok=0
                fi
            fi
        fi
        # 全量验证 (v1.7): 白名单每个端口都必须真的放行了, 按加规则的原样逐条验:
        # TCP 每条白名单规则、UDP 每条 sing-box 规则、UDP 每条白名单规则
        # (v1.10: 不再按 ss 快照验 UDP, 快照漏了就验不到、静默放过),
        # v4 和 v6 都验. 任何一个缺失就恢复快照、拒绝封闭并点名是哪个端口.
        if [ "$ok" = "1" ]; then
            local vit vdport vsb
            vsb=$(singbox_ports)
            # (a) 白名单每条 TCP 规则
            for vit in $wl; do
                [ -z "$vit" ] && continue
                vdport=$(port_range_iptables "$vit")
                if ! iptables -C INPUT -p tcp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                    msg_err "验证失败: 白名单端口 $vit (TCP) 在 IPv4 上没有放行, 正在恢复封闭前的快照."
                    ok=0; break
                fi
                if [ "$HAVE_IP6" = "1" ] && ! ip6tables -C INPUT -p tcp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                    msg_err "验证失败: 白名单端口 $vit (TCP) 在 IPv6 上没有放行, 正在恢复封闭前的快照."
                    ok=0; break
                fi
            done
            # (b) sing-box 每条 UDP 规则 (含跳段)
            if [ "$ok" = "1" ]; then
                for vit in $vsb; do
                    [ -z "$vit" ] && continue
                    vdport=$(port_range_iptables "$vit")
                    if ! iptables -C INPUT -p udp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                        msg_err "验证失败: sing-box 端口 $vit (UDP) 在 IPv4 上没有放行, 正在恢复封闭前的快照."
                        ok=0; break
                    fi
                    if [ "$HAVE_IP6" = "1" ] && ! ip6tables -C INPUT -p udp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                        msg_err "验证失败: sing-box 端口 $vit (UDP) 在 IPv6 上没有放行, 正在恢复封闭前的快照."
                        ok=0; break
                    fi
                done
            fi
            # (c) 白名单每个端口的 UDP 规则 (v1.10: 按白名单逐条验, 不依赖 ss 快照;
            # 快照漏了就验不到、静默放过, 这正是 v1.9 断 Hy2/TUIC 的原因)
            if [ "$ok" = "1" ]; then
                for vit in $wl; do
                    [ -z "$vit" ] && continue
                    vdport=$(port_range_iptables "$vit")
                    if ! iptables -C INPUT -p udp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                        msg_err "验证失败: 白名单端口 $vit (UDP) 在 IPv4 上没有放行, 正在恢复封闭前的快照."
                        ok=0; break
                    fi
                    if [ "$HAVE_IP6" = "1" ] && ! ip6tables -C INPUT -p udp --dport "$vdport" -j ACCEPT 2>/dev/null; then
                        msg_err "验证失败: 白名单端口 $vit (UDP) 在 IPv6 上没有放行, 正在恢复封闭前的快照."
                        ok=0; break
                    fi
                done
            fi
        fi
        if [ "$ok" = "0" ]; then
            restore_latest_snapshot
            return 1
        fi
        # 规则落盘, 重启后还在 (v4 和 v6 都存)
        if command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        elif command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
            iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
            command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
        fi
    fi
    state_set MODE closed
    state_set OPEN_ALL_UNTIL 0
    log_msg "已封闭闲置端口, 默认 INPUT DROP, 白名单已放行"
    return 0
}

# 交互式封闭: 列出未知监听端口, 让用户勾选保留
do_close() {
    need_root
    ensure_dirs
    save_whitelist
    echo -e "${C_YELLOW}=== 第 1 步: 扫描 ===${C_RESET}"
    do_scan
    echo ""
    local unknown verbose
    unknown=$(unknown_listening_ports)
    verbose=$(list_listening_verbose)
    if [ -n "$unknown" ]; then
        echo -e "${C_YELLOW}=== 第 2 步: 未知监听端口, 请勾选要保留的 ===${C_RESET}"
        echo "下面这些端口正在监听, 但不在白名单里. 可能是你新装的软件."
        echo "不勾选的, 封闭后外网就连不上了; 本机自己访问不受影响."
        local i=1
        local port
        for port in $unknown; do
            local pname pdetail
            pname=$(echo "$verbose" | awk -v p="$port" '$1==p {print $3; exit}')
            pdetail=$(echo "$verbose" | awk -v p="$port" '$1==p {for(j=5;j<=NF;j++){printf "%s%s",$j,(j<NF?" ":"")}; exit}')
            printf '  %d) %s  %s  %s\n' "$i" "$port" "${pname:--}" "${pdetail:--}"
            i=$((i+1))
        done
        echo "  输入要保留的编号, 多个用逗号或空格隔开, 支持 1-3 这样的范围"
        echo "  输入 all 保留全部, 直接回车 = 一个都不保留, 输入 0 退出 (不封闭)"
        local tries=0 ans="" chosen=""
        while [ "$tries" -lt 3 ]; do
            printf '保留哪些? > '
            read -r ans || ans=""
            case "$ans" in
                "") break ;;
                0) echo "已取消, 没有改防火墙规则."; return 0 ;;
                all|ALL) echo "$unknown" | tr ' ' '\n' >> "$USER_KEEP_FILE"; break ;;
                *)
                    if chosen=$(parse_selection "$ans" "$unknown"); then
                        echo "$chosen" >> "$USER_KEEP_FILE"
                        break
                    fi
                    tries=$((tries+1))
                    [ "$tries" -lt 3 ] && echo "输入不对, 再试一次 (还剩 $((3-tries)) 次)"
                    ;;
            esac
        done
        if [ "$tries" -ge 3 ]; then
            msg_warn "输错 3 次, 这次不改保留清单, 只按原白名单封闭."
        fi
        sort -u -o "$USER_KEEP_FILE" "$USER_KEEP_FILE" 2>/dev/null || true
        save_whitelist
    else
        echo "没有未知监听端口, 直接按白名单封闭."
    fi
    # 自动保留的端口复查: 开放期内自动保留下来的, 这里可以取消保留
    local autokept
    autokept=$(cat "$AUTO_KEEP_FILE" 2>/dev/null | grep -E '^[0-9]+$' | tr '\n' ' ')
    if [ -n "$autokept" ]; then
        echo ""
        echo -e "${C_YELLOW}=== 第 2 步补充: 自动保留的端口复查 ===${C_RESET}"
        echo "下面这些是之前开放期内新出现、自动封回时保留下来的端口."
        local i=1
        local port pname pdetail
        for port in $autokept; do
            pname=$(echo "$verbose" | awk -v p="$port" '$1==p {print $3; exit}')
            pdetail=$(echo "$verbose" | awk -v p="$port" '$1==p {for(j=5;j<=NF;j++){printf "%s%s",$j,(j<NF?" ":"")}; exit}')
            printf '  %d) %s  %s  %s\n' "$i" "$port" "${pname:--}" "${pdetail:--}"
            i=$((i+1))
        done
        echo "  输入编号取消保留 (多个用逗号或空格隔开, 支持 1-3; 输入 all 全部取消)"
        echo "  直接回车 = 全部继续保留, 输入 0 退出 (不封闭)"
        printf '取消保留哪些? > '
        local ans2="" removed=""
        read -r ans2 || ans2=""
        case "$ans2" in
            "") ;;
            0) echo "已取消, 没有改防火墙规则."; return 0 ;;
            all|ALL)
                : > "$AUTO_KEEP_FILE"
                echo "已取消全部自动保留."
                save_whitelist
                ;;
            *)
                if removed=$(parse_selection "$ans2" "$autokept"); then
                    for port in $removed; do sed -i "/^${port}$/d" "$AUTO_KEEP_FILE"; done
                    sort -u -o "$AUTO_KEEP_FILE" "$AUTO_KEEP_FILE" 2>/dev/null || true
                    echo "已取消保留: $(echo "$removed" | tr '\n' ' ')"
                    save_whitelist
                else
                    echo "输入不对, 自动保留的端口全部继续保留."
                fi
                ;;
        esac
    fi
    # 第 3 步: 释放端口 (可选): 结束占着要封端口的程序, 把端口空出来
    local to_close
    to_close=$(unknown_listening_ports)
    if [ -n "$to_close" ]; then
        echo ""
        echo -e "${C_YELLOW}=== 第 3 步: 释放端口 (可选) ===${C_RESET}"
        echo "下面这些端口马上要封. 封只是防火墙挡住, 程序还在跑, 端口还被占着, 别的程序用不了."
        echo "这里可以同时结束占着端口的程序, 把端口空出来给别的程序用."
        local wl2 verbose2
        wl2=$(cat "$WHITELIST_FILE" 2>/dev/null)
        verbose2=$(list_listening_verbose)
        local ssh_ports
        ssh_ports=$(sshd_ports)
        local releasable="" rel_lines="" prot_lines=""
        local port
        for port in $to_close; do
            local pname pdetail pids pid blocked also pp
            pname=$(echo "$verbose2" | awk -v p="$port" '$1==p {print $3; exit}')
            pdetail=$(echo "$verbose2" | awk -v p="$port" '$1==p {for(j=5;j<=NF;j++){printf "%s%s",$j,(j<NF?" ":"")}; exit}')
            pids=$(port_pids "$port" | tr '\n' ' ' | sed 's/ $//')
            blocked=""; also=""
            for pid in $pids; do
                [ "$pid" = "-" ] && continue
                for pp in $(pid_ports "$pid"); do
                    [ "$pp" = "$port" ] && continue
                    if port_in_list "$pp" $wl2; then blocked="$blocked $pp"; else also="$also $pp"; fi
                done
            done
            blocked=$(echo "$blocked" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -n -u | tr '\n' ' ' | sed 's/ $//')
            also=$(echo "$also" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -n -u | tr '\n' ' ' | sed 's/ $//')
            # SSH 端口和 sshd 进程永远不能释放 (SSH 高于一切)
            if port_in_list "$port" $ssh_ports; then
                prot_lines="$prot_lines
  $port  ${pname:--}  ${pdetail:--}  pid ${pids:--} (SSH 端口, 不能释放)"
            elif [ "$pname" = "sshd" ]; then
                prot_lines="$prot_lines
  $port  ${pname:--}  ${pdetail:--}  pid ${pids:--} (sshd 进程, 不能释放)"
            elif [ "$pname" = "sing-box" ] || [ "$pname" = "xray" ] || [ "$pname" = "fanout" ] || [ "$pname" = "s-ui" ] || [ "$pname" = "nginx" ]; then
                prot_lines="$prot_lines
  $port  ${pname:--}  ${pdetail:--}  pid ${pids:--} (节点软件, 不能释放)"
            elif [ -n "$blocked" ]; then
                prot_lines="$prot_lines
  $port  ${pname:--}  ${pdetail:--}  pid ${pids:--} (还占着白名单端口 $blocked)"
            else
                releasable="$releasable $port"
                if [ -n "$also" ]; then
                    rel_lines="$rel_lines
$port  ${pname:--}  ${pdetail:--}  pid ${pids:--} (还占着 $also, 杀了会一起释放)"
                else
                    rel_lines="$rel_lines
$port  ${pname:--}  ${pdetail:--}  pid ${pids:--}"
                fi
            fi
        done
        releasable=$(echo "$releasable" | sed 's/^ //')
        if [ -n "$releasable" ]; then
            echo "可释放:"
            local i=1
            echo "$rel_lines" | while read -r line; do
                [ -z "$line" ] && continue
                printf '  %d) %s\n' "$i" "$line"
                i=$((i+1))
            done
            echo "  输入要释放的编号, 多个用逗号或空格隔开, 支持 1-3 这样的范围"
            echo "  输入 all 全部释放, 直接回车 = 一个都不释放, 输入 0 退出 (不封闭)"
            local tries=0 ans="" chosen=""
            while [ "$tries" -lt 3 ]; do
                printf '释放哪些? > '
                read -r ans || ans=""
                case "$ans" in
                    "") break ;;
                    0) echo "已取消, 没有改防火墙规则."; return 0 ;;
                    all|ALL) chosen="$releasable"; break ;;
                    *)
                        if chosen=$(parse_selection "$ans" "$releasable"); then
                            break
                        fi
                        tries=$((tries+1))
                        [ "$tries" -lt 3 ] && echo "输入不对, 再试一次 (还剩 $((3-tries)) 次)"
                        ;;
                esac
            done
            if [ "$tries" -ge 3 ]; then
                echo "输错 3 次, 这次不释放任何端口."
                chosen=""
            fi
            for port in $chosen; do
                local pids
                pids=$(port_pids "$port")
                release_port "$port" $pids
            done
        else
            echo "没有可释放的端口."
        fi
        if [ -n "$prot_lines" ]; then
            echo "不能释放 (程序还占着白名单端口, 杀了会影响正常服务):"
            echo "$prot_lines" | while read -r line; do [ -n "$line" ] && echo "  $line"; done
        fi
    fi
    echo ""
    echo -e "${C_YELLOW}=== 第 4 步: 确认后封闭 ===${C_RESET}"
    echo "将放行的端口 (每个端口都带备注, 正在用的节点端口一定在里面):"
    show_whitelist_annotated "$(cat "$WHITELIST_FILE")"
    local sb_cfg_n sb_live_n
    sb_cfg_n=$(singbox_ports | grep -c . 2>/dev/null)
    sb_live_n=$(singbox_live_ports | grep -c . 2>/dev/null)
    echo "白名单来源: sing-box 配置端口 ${sb_cfg_n:-0} 个, 节点软件实测端口 ${sb_live_n:-0} 个."
    if pgrep -x sing-box >/dev/null 2>&1 || ss -tulnpH 2>/dev/null | grep -q 'sing-box'; then
        if [ "${sb_cfg_n:-0}" = "0" ] && [ "${sb_live_n:-0}" = "0" ]; then
            msg_err "警告: sing-box 正在运行, 但白名单里一个 sing-box 端口都没有! 可能是配置文件读不到, 封闭会断节点, 请先检查再继续."
            log_msg "警告: sing-box 在跑但白名单无 sing-box 端口, 用户仍确认封闭"
        fi
    fi
    echo "其余所有入站端口将被封闭 (INPUT 默认 DROP)."
    echo "SSH 端口 $(sshd_ports | tr '\n' ' ')一定在白名单里, 不会把自己锁外面."
    printf '确认封闭吗? 输入 yes 继续: '
    local confirm=""
    read -r confirm || confirm=""
    if [ "$confirm" != "yes" ]; then
        echo "已取消, 没有改任何规则."
        return 0
    fi
    if apply_close_rules "$(cat "$WHITELIST_FILE")"; then
        msg_ok "已封闭闲置端口. 现在只有白名单端口对外开放."
        stop_open_all_timer
    else
        msg_err "封闭失败, 规则没有改动, 请看上面的报错."
        return 1
    fi
}

# 解析 "1,3 / 1-3,5" 这类选择, 成功时把选中的端口每行一个打印到 stdout
# 调用方自己决定拿去保留还是取消保留; 失败返回 1
# $1=用户输入 $2=端口列表(空格分隔)
parse_selection() {
    local ans="$1" ports="$2"
    local -a arr
    # shellcheck disable=SC2206
    arr=($ports)
    local total="${#arr[@]}"
    local part lo hi n ok=1
    local chosen=""
    # shellcheck disable=SC2206
    local items=(${ans//,/ })
    for part in "${items[@]}"; do
        case "$part" in
            *-*)
                lo="${part%-*}"; hi="${part#*-}"
                if ! [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || [ "$lo" -lt 1 ] || [ "$hi" -gt "$total" ] || [ "$lo" -gt "$hi" ]; then ok=0; break; fi
                for ((n=lo; n<=hi; n++)); do chosen="$chosen ${arr[$((n-1))]}"; done
                ;;
            *)
                if ! [[ "$part" =~ ^[0-9]+$ ]] || [ "$part" -lt 1 ] || [ "$part" -gt "$total" ]; then ok=0; break; fi
                chosen="$chosen ${arr[$((part-1))]}"
                ;;
        esac
    done
    [ "$ok" = "1" ] || return 1
    for n in $chosen; do echo "$n"; done
    return 0
}

# 解析 "8080, 9000-9010 443" 这类端口清单, 成功时把端口每行一个打印到 stdout
# 展开范围, 校验 1-65535, 单次最多 200 个端口; 失败返回 1
parse_port_list() {
    local input="$1"
    local -a out=()
    local token lo hi n
    # shellcheck disable=SC2206
    local items=(${input//,/ })
    for token in "${items[@]}"; do
        case "$token" in
            *-*)
                lo="${token%-*}"; hi="${token#*-}"
                if ! [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || [ "$lo" -lt 1 ] || [ "$hi" -gt 65535 ] || [ "$lo" -gt "$hi" ] || [ $((hi - lo)) -ge 200 ]; then return 1; fi
                for ((n=lo; n<=hi; n++)); do out+=("$n"); done
                ;;
            *)
                if ! [[ "$token" =~ ^[0-9]+$ ]] || [ "$token" -lt 1 ] || [ "$token" -gt 65535 ]; then return 1; fi
                out+=("$token")
                ;;
        esac
    done
    [ "${#out[@]}" -eq 0 ] && return 1
    printf '%s\n' "${out[@]}" | sort -n -u
    return 0
}

# 手动放行指定端口: 输入端口号, 记进放行清单, 以后封闭不再封 (只放 TCP)
# $1 非空时直接用它当输入 (命令行用法: portguard allow 8080,9000-9010)
do_allow_ports() {
    need_root
    ensure_dirs
    echo -e "${C_YELLOW}=== 手动放行指定端口 ===${C_RESET}"
    echo "放行的端口会记进放行清单, 以后封闭时不再封 (TCP 和 UDP 都放)."
    local kept
    kept=$(cat "$USER_KEEP_FILE" 2>/dev/null | grep -E '^[0-9]+$' | tr '\n' ' ')
    if [ -n "$kept" ]; then
        echo "当前已手动放行的端口: $kept"
    else
        echo "当前还没有手动放行的端口."
    fi
    local ans="${1:-}"
    if [ -z "$ans" ]; then
        echo "输入端口号, 多个用逗号或空格隔开, 支持 9000-9010 这样的范围"
        echo "直接回车或输入 0 = 取消"
        printf '放行哪些端口? > '
        read -r ans || ans=""
        [ -z "$ans" ] && { echo "已取消."; return 0; }
    fi
    [ "$ans" = "0" ] && { echo "已取消."; return 0; }
    local ports new_ports
    if ! ports=$(parse_port_list "$ans"); then
        msg_err "输入不对, 只要 1-65535 的端口号, 范围一次最多 200 个."
        return 1
    fi
    new_ports=$(comm -23 <(echo "$ports") <(sort -n -u "$USER_KEEP_FILE" 2>/dev/null))
    if [ -z "$new_ports" ]; then
        echo "这些端口已经在放行清单里了."
        return 0
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] 将放行: $(echo "$new_ports" | tr '\n' ' '), 记进 $USER_KEEP_FILE"
        return 0
    fi
    echo "$new_ports" >> "$USER_KEEP_FILE"
    sort -n -u -o "$USER_KEEP_FILE" "$USER_KEEP_FILE" 2>/dev/null || true
    save_whitelist
    # 当前已是封闭状态才需要立刻补规则; 开放中本来就全通
    if [ "$(state_get MODE)" = "closed" ]; then
        if [ "$(detect_fw)" = "none" ]; then
            msg_warn "没找到 iptables, 规则没加上, 但已记进清单, 下次封闭时会放行."
        else
            local p
            for p in $new_ports; do
                fw46 -A INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
                fw46 -A INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
            done
            if command -v netfilter-persistent >/dev/null 2>&1; then
                netfilter-persistent save >/dev/null 2>&1 || true
            elif command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
                iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
                command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
            fi
        fi
    fi
    log_msg "手动放行端口: $(echo "$new_ports" | tr '\n' ' ')"
    msg_ok "已放行: $(echo "$new_ports" | tr '\n' ' ')"
    echo "已记进放行清单, 以后封闭不再封这些端口."
}

# ---------- 一键开放所有端口 ----------
start_open_all_timer() {
    # systemd 有就用 systemd timer, 没有就用后台 sleep 兜底
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        cat > /etc/systemd/system/portguard-autoclose.service <<'EOF'
[Unit]
Description=portguard auto close after open-all window
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/portguard --autoclose
EOF
        cat > /etc/systemd/system/portguard-autoclose.timer <<EOF
[Unit]
Description=portguard auto close timer (60 min after open-all)

[Timer]
OnActiveSec=${OPEN_ALL_SECONDS}
Unit=portguard-autoclose.service

[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable --now portguard-autoclose.timer 2>/dev/null || systemctl start portguard-autoclose.timer 2>/dev/null || true
    else
        nohup bash -c "sleep $OPEN_ALL_SECONDS; /usr/local/bin/portguard --autoclose" >/dev/null 2>&1 &
    fi
}

stop_open_all_timer() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop portguard-autoclose.timer 2>/dev/null || true
        systemctl disable portguard-autoclose.timer 2>/dev/null || true
    fi
    pkill -f "portguard --autoclose" 2>/dev/null || true
}

do_open_all() {
    need_root
    ensure_dirs
    backup_firewall
    local until
    until=$(( $(date +%s) + OPEN_ALL_SECONDS ))
    echo -e "${C_YELLOW}=== 一键开放所有端口 (装机模式) ===${C_RESET}"
    msg_warn "注意: 开放期间所有端口都对外可见, 扫描器 1 分钟内就会找上门."
    msg_warn "只建议在装软件这段时间用, 60 分钟后自动封回, 别过夜."
    echo "SSH 是密钥登录的机器相对安全, 但面板 25800/5887、订阅 8080 仍靠密码, 装完请马上封回."
    printf '确认开放吗? 输入 yes 继续: '
    local confirm=""
    read -r confirm || confirm=""
    if [ "$confirm" != "yes" ]; then echo "已取消."; return 0; fi
    fw46 -P INPUT ACCEPT
    fw46 -P FORWARD ACCEPT
    fw46 -P OUTPUT ACCEPT
    fw46 -F INPUT 2>/dev/null || true
    fw46 -F FORWARD 2>/dev/null || true
    state_set MODE open-all
    state_set OPEN_ALL_UNTIL "$until"
    log_msg "已开放所有端口, 将于 $(date -d "@$until" '+%Y-%m-%d %H:%M:%S') 自动封回"
    start_open_all_timer
    msg_ok "已开放所有端口. 60 分钟后自动封回, 也可以随时在菜单里选 3 手动封回."
    echo "到期时间: $(date -d "@$until" '+%Y-%m-%d %H:%M:%S')"
}

# 定时任务调用: 开放期满自动封回
# 封回之前先重新扫描一遍所有监听端口: 这 1 小时内新装程序正在用的端口
# 会自动保留下来 (记进 auto-keep.conf, 日志里列出进程名), 不会被误封.
# 代价: 这期间任何开始监听的程序都会被保留, 包括没注意到的,
# 事后可以在菜单 3 里复查并取消保留.
do_autoclose() {
    ensure_dirs
    local mode until now
    mode=$(state_get MODE)
    until=$(state_get OPEN_ALL_UNTIL)
    now=$(date +%s)
    if [ "$mode" != "open-all" ]; then
        log_msg "autoclose: 当前不是开放模式 ($mode), 不用封回"
        return 0
    fi
    if [ -n "$until" ] && [ "$until" != "0" ] && [ "$now" -lt "$until" ]; then
        log_msg "autoclose: 开放期还没到, 不封回"
        return 0
    fi
    save_whitelist
    local unknown
    unknown=$(unknown_listening_ports)
    if [ -n "$unknown" ]; then
        echo "开放期内新出现的监听端口, 自动保留, 避免误封:"
        local port pname
        for port in $unknown; do
            pname=$(list_listening_verbose | awk -v p="$port" '$1==p {print $3; exit}')
            echo "  $port  ${pname:--}"
            log_msg "autoclose: 开放期内新出现监听端口 $port (${pname:--}), 已自动保留"
        done
        echo "$unknown" | tr ' ' '\n' >> "$AUTO_KEEP_FILE"
        sort -u -o "$AUTO_KEEP_FILE" "$AUTO_KEEP_FILE" 2>/dev/null || true
        save_whitelist
    fi
    if apply_close_rules "$(cat "$WHITELIST_FILE")"; then
        stop_open_all_timer
        log_msg "autoclose: 开放期满, 已重新扫描并自动封回白名单"
    else
        log_msg "autoclose: 自动封回失败, 需要人工检查"
    fi
}

# 每天自动守护: 重申白名单, 记下新出现的未知监听端口, 不静默封监听中的端口
do_autoguard() {
    ensure_dirs
    save_whitelist
    local mode
    mode=$(state_get MODE)
    if [ "$mode" = "open-all" ]; then
        log_msg "autoguard: 当前是开放模式, 不动规则, 等自动封回"
        return 0
    fi
    local unknown
    unknown=$(unknown_listening_ports)
    if [ -n "$unknown" ]; then
        log_msg "autoguard: 发现新的未知监听端口: $(echo "$unknown" | tr '\n' ' '), 已记日志, 未自动封 (请在菜单 3 里勾选)"
    fi
    if apply_close_rules "$(cat "$WHITELIST_FILE")"; then
        log_msg "autoguard: 已重申白名单"
    else
        log_msg "autoguard: 重申白名单失败"
    fi
}

# 恢复防火墙: 列出每次改规则前的快照 + 安装前备份, 选一个恢复 (恢复后立即生效)
do_restore() {
    need_root
    ensure_dirs
    echo -e "${C_YELLOW}=== 恢复防火墙 ===${C_RESET}"
    echo "每次改规则前都存了一份快照, 选一个恢复 (恢复后立即生效)."
    local snaps
    snaps=$(ls -t "$BACKUP_DIR"/iptables.rules.20* 2>/dev/null)
    local i=1
    local f ts
    for f in $snaps; do
        ts=$(basename "$f" | sed 's/^iptables.rules\.//; s/^\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)$/\1-\2-\3 \4:\5:\6/')
        printf '  %d) %s  改规则前快照\n' "$i" "$ts"
        i=$((i+1))
    done
    local n_snaps=$((i-1))
    if [ -f "$BACKUP_ORIG" ] && grep -q '^\*filter' "$BACKUP_ORIG" 2>/dev/null; then
        printf '  %d) 安装前备份 (刚装 portguard 时的防火墙状态)\n' "$i"
        i=$((i+1))
    fi
    local total=$((i-1))
    if [ "$total" -eq 0 ]; then
        echo "没有可恢复的快照."
        return 0
    fi
    echo "  输入编号恢复, 直接回车或输入 0 = 取消"
    local tries=0 ans=""
    while [ "$tries" -lt 3 ]; do
        printf '恢复哪一份? > '
        read -r ans || ans=""
        case "$ans" in
            ""|0) echo "已取消."; return 0 ;;
            *)
                if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le "$total" ]; then
                    break
                fi
                tries=$((tries+1))
                [ "$tries" -lt 3 ] && echo "输入不对, 再试一次 (还剩 $((3-tries)) 次)"
                ;;
        esac
    done
    if [ "$tries" -ge 3 ]; then
        echo "输错 3 次, 已取消."
        return 0
    fi
    local choice_file
    if [ "$ans" -le "$n_snaps" ]; then
        choice_file=$(echo "$snaps" | sed -n "${ans}p")
    else
        choice_file="$BACKUP_ORIG"
    fi
    local choice_file6
    choice_file6=$(echo "$choice_file" | sed 's/iptables\.rules\./ip6tables.rules./')
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY RUN] 会恢复 $choice_file (实际不执行)"
        [ -s "$choice_file6" ] && echo "[DRY RUN] 会同时恢复 $choice_file6 (实际不执行)"
        return 0
    fi
    if [ ! -s "$choice_file" ] || ! command -v iptables-restore >/dev/null 2>&1; then
        msg_err "恢复失败: 备份文件不可用或没有 iptables-restore."
        return 1
    fi
    if ! iptables-restore < "$choice_file" 2>/dev/null; then
        msg_err "恢复失败, 规则没有改动."
        return 1
    fi
    if [ -s "$choice_file6" ] && command -v ip6tables-restore >/dev/null 2>&1; then
        if ! ip6tables-restore < "$choice_file6" 2>/dev/null; then
            msg_warn "IPv6 快照恢复失败, IPv6 规则没有改动 (IPv4 已恢复)."
        fi
    fi
    # 恢复后按快照里的 INPUT 策略同步模式, 并落盘 (重启后还在)
    local policy
    policy=$(grep -E '^:INPUT ' "$choice_file" 2>/dev/null | head -n 1)
    case "$policy" in
        ":INPUT DROP"*) state_set MODE closed ;;
        *) state_set MODE open-all; stop_open_all_timer ;;
    esac
    state_set OPEN_ALL_UNTIL 0
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    elif command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
        command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
    fi
    log_msg "已恢复防火墙快照 $choice_file"
    msg_ok "已恢复: $choice_file"
    echo "当前模式: $(state_get MODE). 有问题再跑菜单 3 重新封闭, 或再恢复一份."
}

# ---------- 状态 / 自动守护开关 / 卸载 ----------
do_status() {
    ensure_dirs
    echo -e "${C_YELLOW}=== portguard $VERSION 状态 ===${C_RESET}"
    echo "模式: $(state_get MODE)"
    local until now left
    until=$(state_get OPEN_ALL_UNTIL)
    if [ "$(state_get MODE)" = "open-all" ] && [ -n "$until" ] && [ "$until" != "0" ]; then
        now=$(date +%s)
        left=$(( until - now ))
        [ "$left" -lt 0 ] && left=0
        echo "开放到期: $(date -d "@$until" '+%Y-%m-%d %H:%M:%S') (还剩 $((left/60)) 分 $((left%60)) 秒)"
    fi
    echo "自动守护: $(state_get AUTO_GUARD)"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active portguard-autoguard.timer 2>/dev/null | sed 's/^/  autoguard timer: /'
        systemctl is-active portguard-autoclose.timer 2>/dev/null | sed 's/^/  autoclose timer: /'
    fi
    echo ""
    echo "--- 当前 INPUT 策略 ---"
    iptables -S INPUT 2>/dev/null | head -n 40 || nft list ruleset 2>/dev/null | head -n 40 || echo "无防火墙工具"
    if command -v ip6tables >/dev/null 2>&1; then
        echo ""
        echo "--- 当前 INPUT 策略 (IPv6) ---"
        ip6tables -S INPUT 2>/dev/null | head -n 40 || echo "无 IPv6 防火墙规则"
    fi
    echo ""
    echo "--- 白名单 ---"
    show_whitelist_annotated
    echo ""
    echo "--- 自动保留的端口 (开放期内新出现, 可在菜单 3 里取消) ---"
    cat "$AUTO_KEEP_FILE" 2>/dev/null | tr '\n' ' '; echo ""
    echo ""
    echo "--- 最近日志 ---"
    tail -n 15 "$LOG_FILE" 2>/dev/null || echo "(暂无日志)"
}

# 查看日志 (只看, 不改规则)
do_log() {
    while true; do
        echo -e "${C_YELLOW}=== 查看日志 ($LOG_FILE) ===${C_RESET}"
        echo "  1  最近 50 行"
        echo "  2  全部日志"
        echo "  3  清空日志"
        echo "  0  返回"
        echo -e "$C_RESET"
        printf '请选择 [0-3]: '
        local ans=""
        read -r ans || ans=""
        case "$ans" in
            1) tail -n 50 "$LOG_FILE" 2>/dev/null || echo "(暂无日志)" ;;
            2) cat "$LOG_FILE" 2>/dev/null || echo "(暂无日志)" ;;
            3)
                printf '确认清空日志吗? 输入 yes 继续: '
                local c=""
                read -r c || c=""
                if [ "$c" = "yes" ]; then
                    : > "$LOG_FILE" 2>/dev/null
                    echo "日志已清空."
                    log_msg "日志已清空"
                else
                    echo "已取消."
                fi
                ;;
            0) return 0 ;;
            *) echo "输入不对, 请输入 0-3." ;;
        esac
        echo ""
    done
}

set_autoguard() {
    local want="$1"
    need_root
    ensure_dirs
    if [ "$want" = "on" ]; then
        if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
            msg_err "这台机器没有 systemd, 装不了每天定时任务. 可以用 cron 手动加: 0 3 * * * /usr/local/bin/portguard --autoguard"
            return 1
        fi
        cat > /etc/systemd/system/portguard-autoguard.service <<'EOF'
[Unit]
Description=portguard daily auto guard
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/portguard --autoguard
EOF
        cat > /etc/systemd/system/portguard-autoguard.timer <<'EOF'
[Unit]
Description=portguard daily auto guard timer

[Timer]
OnCalendar=daily
Persistent=true
Unit=portguard-autoguard.service

[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable --now portguard-autoguard.timer 2>/dev/null || true
        state_set AUTO_GUARD on
        log_msg "自动守护已开启 (每天一次)"
        msg_ok "自动守护已开启: 每天自动扫描一次, 重申白名单, 新出现的未知端口只记日志不静默封."
    else
        systemctl stop portguard-autoguard.timer 2>/dev/null || true
        systemctl disable portguard-autoguard.timer 2>/dev/null || true
        rm -f /etc/systemd/system/portguard-autoguard.service /etc/systemd/system/portguard-autoguard.timer
        systemctl daemon-reload 2>/dev/null || true
        state_set AUTO_GUARD off
        log_msg "自动守护已关闭"
        msg_ok "自动守护已关闭."
    fi
}

do_uninstall() {
    need_root
    echo -e "${C_YELLOW}=== 一键卸载 ===${C_RESET}"
    echo "将做这 4 件事:"
    echo "  1. 恢复安装前的防火墙备份 ($BACKUP_ORIG)"
    echo "  2. 删掉自动封回定时任务和每天自动守护定时任务"
    echo "  3. 删掉脚本 /usr/local/bin/portguard 和快捷命令 sm"
    echo "  4. 删掉配置 $STATE_DIR 和日志 $LOG_FILE"
    printf '确认卸载吗? 输入 yes 继续: '
    local confirm=""
    read -r confirm || confirm=""
    if [ "$confirm" != "yes" ]; then echo "已取消."; return 0; fi
    systemctl stop portguard-autoclose.timer portguard-autoguard.timer 2>/dev/null || true
    systemctl disable portguard-autoclose.timer portguard-autoguard.timer 2>/dev/null || true
    rm -f /etc/systemd/system/portguard-autoclose.service /etc/systemd/system/portguard-autoclose.timer
    rm -f /etc/systemd/system/portguard-autoguard.service /etc/systemd/system/portguard-autoguard.timer
    systemctl daemon-reload 2>/dev/null || true
    pkill -f "portguard --autoclose" 2>/dev/null || true
    restore_firewall
    rm -rf "$STATE_DIR"
    rm -f "$LOG_FILE"
    rm -f /usr/local/bin/sm /usr/local/bin/pg
    msg_ok "已卸载, 防火墙已恢复到安装前状态."
    # 最后删自己
    rm -f "$INSTALL_BIN"
    echo "portguard 已删除. 再见."
}

do_upgrade() {
    need_root
    ensure_dirs
    echo -e "${C_YELLOW}=== 一键升级 ===${C_RESET}"
    echo "当前版本: $VERSION"
    local tmp new_ver
    tmp="$(mktemp)"
    echo "正在从仓库下载最新版..."
    if ! curl -fsSL "$REPO_RAW/portguard.sh" -o "$tmp" || [ ! -s "$tmp" ]; then
        msg_err "下载失败, 请检查网络或仓库地址, 没改任何东西."
        rm -f "$tmp"
        return 1
    fi
    if ! head -n 1 "$tmp" | grep -q "^#!/bin/bash"; then
        msg_err "下载的文件不是 portguard 脚本, 已取消升级."
        rm -f "$tmp"
        return 1
    fi
    if ! bash -n "$tmp"; then
        msg_err "新版语法检查没过, 已取消升级, 当前版本没动."
        rm -f "$tmp"
        return 1
    fi
    new_ver="$(grep -m1 '^VERSION=' "$tmp" | cut -d'"' -f2)"
    if [ -n "$new_ver" ] && [ "$new_ver" = "$VERSION" ]; then
        echo "已经是最新版 $VERSION, 不用升级."
        rm -f "$tmp"
        return 0
    fi
    if [ -n "$new_ver" ] && [ "$(printf '%s\n%s\n' "$VERSION" "$new_ver" | sort -V | head -n 1)" = "$new_ver" ]; then
        msg_err "仓库还是旧版 $new_ver, 比当前 $VERSION 还低, 不升级. 先把新版传到仓库再升."
        rm -f "$tmp"
        return 1
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] 将从 $VERSION 升到 ${new_ver:-未知版本}, 不真正替换."
        rm -f "$tmp"
        return 0
    fi
    cp "$INSTALL_BIN" "$STATE_DIR/portguard.bak" 2>/dev/null || true
    cp "$tmp" "$INSTALL_BIN"
    chmod +x "$INSTALL_BIN"
    rm -f "$tmp"
    log_msg "已从 $VERSION 升级到 ${new_ver:-未知版本}"
    msg_ok "已升级到 ${new_ver:-最新版}. 旧版备份在 $STATE_DIR/portguard.bak."
    echo "重新跑 portguard 就进新版菜单."
    exit 0
}

# ---------- 菜单 ----------
show_menu() {
    clear 2>/dev/null || true
    ensure_dirs
    # 每次打开菜单先自检: 开放期满了就自动封回, 避免菜单还显示开放中
    local mode until now
    mode=$(state_get MODE)
    until=$(state_get OPEN_ALL_UNTIL)
    now=$(date +%s)
    if [ "$mode" = "open-all" ] && [ -n "$until" ] && [ "$until" != "0" ] && [ "$now" -ge "$until" ]; then
        echo "开放期已到, 正在自动封回..."
        do_autoclose
    fi
    echo -en "$C_YELLOW"
    echo "======================================"
    echo "  portguard $VERSION  端口守护"
    echo "  模式: $(state_get MODE)  自动守护: $(state_get AUTO_GUARD)"
    echo "======================================"
    echo "  1  扫描端口 (只看不封)"
    echo "  2  一键开放所有端口 (装软件前用, 60 分钟自动封回)"
    echo "  3  一键封闭闲置端口 (装完后用, 未知端口先让你勾选)"
    echo "  4  手动放行指定端口 (输入端口号, 以后不再自动封)"
    echo "  5  查看防火墙状态"
    if [ "$(state_get AUTO_GUARD)" = "on" ]; then
        echo "  6  关闭自动守护 (每天自动扫描+自动封)"
    else
        echo "  6  开启自动守护 (每天自动扫描+自动封)"
    fi
    echo "  7  一键升级 (从仓库拉最新版)"
    echo "  8  恢复防火墙 (回滚到之前改规则前的状态)"
    echo "  9  一键卸载 (恢复安装前防火墙, 删定时任务/脚本/配置/日志)"
    echo "  10  查看日志"
    echo "  0  退出"
    echo "======================================"
    echo -e "$C_RESET"
    printf '请选择 [0-10]: '
}

main_menu() {
    need_root
    while true; do
        show_menu
        local choice=""
        read -r choice || choice="0"
        case "$choice" in
            1) do_scan; echo ""; read -rp "按回车返回菜单..." _ ;;
            2) do_open_all; echo ""; read -rp "按回车返回菜单..." _ ;;
            3) do_close; echo ""; read -rp "按回车返回菜单..." _ ;;
            4) do_allow_ports; echo ""; read -rp "按回车返回菜单..." _ ;;
            5) do_status; echo ""; read -rp "按回车返回菜单..." _ ;;
            6)
                if [ "$(state_get AUTO_GUARD)" = "on" ]; then set_autoguard off; else set_autoguard on; fi
                echo ""; read -rp "按回车返回菜单..." _
                ;;
            7) do_upgrade; echo ""; read -rp "按回车返回菜单..." _ ;;
            8) do_restore; echo ""; read -rp "按回车返回菜单..." _ ;;
            9) do_uninstall; exit 0 ;;
            10) do_log; echo ""; read -rp "按回车返回菜单..." _ ;;
            0) exit 0 ;;
            *) echo "输入不对, 请选 0-10"; sleep 1 ;;
        esac
    done
}

usage() {
    echo "portguard $VERSION"
    echo "用法: portguard [scan|open-all|close|allow|status|log|upgrade|restore|--autoclose|--autoguard|--uninstall]"
    echo "  不带参数打开菜单. 安装后快捷命令: sm"
}

# ---------- 入口 ----------
case "${1:-}" in
    "") main_menu ;;
    scan) need_root; do_scan ;;
    open-all) do_open_all ;;
    close) do_close ;;
    allow) shift; do_allow_ports "$*" ;;
    status) do_status ;;
    log) do_log ;;
    upgrade) do_upgrade ;;
    restore) need_root; do_restore ;;
    --autoclose) do_autoclose ;;
    --autoguard) do_autoguard ;;
    --uninstall) do_uninstall ;;
    -h|--help|help) usage ;;
    *) usage; exit 1 ;;
esac
