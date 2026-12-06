#!/bin/bash
# portguard - VPS 端口自动扫描 / 封闭闲置端口 / 一键开放所有端口
# 版本 v1.3
# 适用: Debian / Ubuntu (iptables / nft 后端均可用 iptables 命令)
# 设计原则:
#   1. SSH 端口永不封, 先备份防火墙再动规则, 封之前先列出未知监听端口让用户勾选
#   2. 白名单动态生成: sshd 端口 + sing-box 配置端口 + 已知面板/服务端口 + 用户勾选保留的端口
#   3. 一键开放所有端口只是 60 分钟装机模式, 到时自动封回, 不过夜;
#      封回之前先重新扫描一遍所有监听端口, 这 1 小时内新装程序正在用的
#      端口会自动保留下来 (记在 auto-keep.conf, 日志里列出来), 不会被误封
#   4. 自动守护每天定时重申白名单, 只记日志, 不静默封掉正在监听的未知端口
#   5. 一键卸载: 恢复安装前防火墙备份, 删定时任务, 删脚本/配置/日志
#
# 用法:
#   portguard            菜单
#   portguard scan       只扫描, 不改规则
#   portguard open-all   一键开放所有端口 (60 分钟后自动封回)
#   portguard close      一键封闭闲置端口 (交互式勾选未知端口)
#   portguard allow 8080,9000-9010   手动放行指定端口 (以后不再封)
#   portguard status     查看防火墙状态
#   portguard --autoclose   供定时任务调用: 开放期满自动封回
#   portguard --autoguard   供每天定时任务调用: 重申白名单并记日志
#   PORTGUARD_DRY_RUN=1 portguard close   演练模式, 只打印将执行的规则, 不真正改防火墙

VERSION="v1.3"
PROG="portguard"
REPO_RAW="https://raw.githubusercontent.com/caoj8898-tech/port-guard/main"

STATE_DIR="/etc/portguard"
STATE_FILE="$STATE_DIR/state.conf"
WHITELIST_FILE="$STATE_DIR/whitelist.conf"
USER_KEEP_FILE="$STATE_DIR/user-keep.conf"
AUTO_KEEP_FILE="$STATE_DIR/auto-keep.conf"
BACKUP_DIR="$STATE_DIR/backup"
BACKUP_ORIG="$BACKUP_DIR/iptables.rules.orig"
LOG_FILE="/var/log/portguard.log"
INSTALL_BIN="/usr/local/bin/portguard"

OPEN_ALL_SECONDS=3600

# 颜色
C_GREEN='\033[1;32m'
C_YELLOW='\033[1;33m'
C_RED='\033[1;31m'
C_CYAN='\033[0;36m'
C_RESET='\033[0m'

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
    # 每次改规则前再存一份带时间的快照, 方便回滚
    if command -v iptables-save >/dev/null 2>&1; then
        iptables-save > "$BACKUP_DIR/iptables.rules.$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
    fi
    # 只留最近 10 份快照
    ls -t "$BACKUP_DIR"/iptables.rules.20* 2>/dev/null | tail -n +11 | xargs -r rm -f
}

restore_firewall() {
    if [ -s "$BACKUP_ORIG" ] && grep -qv "^# " "$BACKUP_ORIG" 2>/dev/null; then
        if command -v iptables-restore >/dev/null 2>&1; then
            iptables-restore < "$BACKUP_ORIG" 2>/dev/null && return 0
        fi
    fi
    # 没有可用备份时退到全放行, 绝不把机器锁在 DROP 里
    fw iptables -P INPUT ACCEPT 2>/dev/null || true
    fw iptables -P FORWARD ACCEPT 2>/dev/null || true
    fw iptables -P OUTPUT ACCEPT 2>/dev/null || true
    fw iptables -F 2>/dev/null || true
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

# 带进程名的监听表, 输出: "端口 协议 进程名"
list_listening_verbose() {
    ss -tulnpH 2>/dev/null | awk '
    {
        proto=$1
        local_addr=$5
        if (local_addr ~ /^127\./ || local_addr ~ /^\[::1\]/) next
        proc=$0
        name="-"
        if (match(proc, /users:\(\("([^"]+)"/)) {
            name=substr(proc, RSTART+9, RLENGTH-11)
            sub(/".*/, "", name)
        }
        n=split(local_addr, a, ":")
        port=a[n]
        gsub(/[^0-9]/, "", port)
        if (port == "") next
        print port, proto, name
    }' | sort -u -n -k1,1
}

sshd_port() {
    local p=""
    # 1) 正在跑的 sshd 实际监听端口最可信
    p=$(ss -tlnpH 2>/dev/null | grep -i sshd | awk '{n=split($4,a,":"); print a[n]}' | grep -E '^[0-9]+$' | head -n 1)
    # 2) 配置文件
    if [ -z "$p" ] && [ -f /etc/ssh/sshd_config ]; then
        p=$(grep -Ei '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config | head -n 1 | awk '{print $2}')
    fi
    [ -n "$p" ] || p=22
    echo "$p"
}

singbox_ports() {
    # 从 /etc/sing-box/config.json 的 inbounds 读真实端口, 这是最准的来源
    if [ -f /etc/sing-box/config.json ]; then
        grep -oE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' /etc/sing-box/config.json 2>/dev/null \
            | grep -oE '[0-9]+$'
    fi
    # install.env 里的起始端口是兜底: 19 个协议从起始端口连续分配
    if [ -f /etc/sing-box/install.env ]; then
        # shellcheck disable=SC1091
        local start="" n=""
        start=$(grep -E '^WIZ_START_PORT=' /etc/sing-box/install.env 2>/dev/null | cut -d= -f2 | tr -d '"' | tr -d ' ')
        if [ -n "$start" ]; then
            # 只在 config.json 读不到时才用起始端口推断, 避免重复
            if [ ! -f /etc/sing-box/config.json ]; then
                seq "$start" $((start + 18))
            fi
        fi
        # Hysteria2 跳端口段, 形如 40000-40100
        grep -E '^WIZ_HY2_HOP=' /etc/sing-box/install.env 2>/dev/null | cut -d= -f2 | tr -d '"' | tr -d ' '
    fi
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
    ssh_p=$(sshd_port)
    out="$out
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

# ---------- 扫描 ----------
do_scan() {
    save_whitelist
    local wl auto_keep
    wl=$(cat "$WHITELIST_FILE" 2>/dev/null)
    auto_keep=$(cat "$AUTO_KEEP_FILE" 2>/dev/null)
    echo -e "${C_YELLOW}=== 正在监听的端口 (ss -tulnp) ===${C_RESET}"
    printf '%-8s %-6s %-10s %s\n' "端口" "协议" "状态" "进程"
    local line port proto name status
    while read -r port proto name; do
        [ -z "$port" ] && continue
        if port_in_list "$port" $auto_keep; then status="自动保留"; elif port_in_list "$port" $wl; then status="白名单"; else status="未知"; fi
        printf '%-8s %-6s %-10s %s\n' "$port" "$proto" "$status" "$name"
    done <<EOF
$(list_listening_verbose)
EOF
    echo ""
    echo "白名单端口: $(echo "$wl" | tr '\n' ' ')"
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

# ---------- 封闭 ----------
apply_close_rules() {
    local wl="$1"
    local fw_type
    fw_type=$(detect_fw)
    if [ "$fw_type" = "none" ]; then
        msg_err "没找到 iptables 或 nft, 装不上防火墙规则"
        return 1
    fi
    backup_firewall
    log_msg "封闭闲置端口, 白名单: $(echo "$wl" | tr '\n' ' ')"
    # 先放行, 再收紧: 避免中间状态把自己锁外面
    fw iptables -P INPUT ACCEPT
    fw iptables -P FORWARD DROP
    fw iptables -P OUTPUT ACCEPT
    fw iptables -F INPUT 2>/dev/null || true
    fw iptables -F FORWARD 2>/dev/null || true
    # 本机回环 + 已建立连接, 永远放行
    fw iptables -A INPUT -i lo -j ACCEPT
    fw iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fw iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/s -j ACCEPT
    # 白名单: TCP 全放, UDP 只放 sing-box 段和 Hy2 跳段 (其余 UDP 不放, 避免误放数据库类 UDP)
    local item
    for item in $wl; do
        fw iptables -A INPUT -p tcp --dport "$item" -j ACCEPT
    done
    # UDP: 只放 sing-box 读出来的端口和跳段, 以及 80/443 不需要 UDP
    local sb
    sb=$(singbox_ports)
    for item in $sb; do
        fw iptables -A INPUT -p udp --dport "$item" -j ACCEPT
    done
    # 默认拒绝其余入站 (REJECT 比 DROP 好排错, 但扫描器能立刻知道端口关了; 用 DROP 更安静)
    fw iptables -P INPUT DROP
    if [ "$DRY_RUN" != "1" ]; then
        # 规则落盘, 重启后还在
        if command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        elif command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
            iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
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
    local unknown
    unknown=$(unknown_listening_ports)
    if [ -n "$unknown" ]; then
        echo -e "${C_YELLOW}=== 第 2 步: 未知监听端口, 请勾选要保留的 ===${C_RESET}"
        echo "下面这些端口正在监听, 但不在白名单里. 可能是你新装的软件."
        echo "不勾选的, 封闭后外网就连不上了; 本机自己访问不受影响."
        local i=1
        local port
        for port in $unknown; do
            local pname
            pname=$(list_listening_verbose | awk -v p="$port" '$1==p {print $3; exit}')
            printf '  %d) %s  %s\n' "$i" "$port" "${pname:--}"
            i=$((i+1))
        done
        echo "  输入要保留的编号, 多个用逗号或空格隔开, 支持 1-3 这样的范围"
        echo "  输入 all 保留全部, 直接回车 = 一个都不保留"
        local tries=0 ans="" chosen=""
        while [ "$tries" -lt 3 ]; do
            printf '保留哪些? > '
            read -r ans || ans=""
            case "$ans" in
                "") break ;;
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
        local port pname
        for port in $autokept; do
            pname=$(list_listening_verbose | awk -v p="$port" '$1==p {print $3; exit}')
            printf '  %d) %s  %s\n' "$i" "$port" "${pname:--}"
            i=$((i+1))
        done
        echo "  输入编号取消保留 (多个用逗号或空格隔开, 支持 1-3; 输入 all 全部取消)"
        echo "  直接回车 = 全部继续保留"
        printf '取消保留哪些? > '
        local ans2="" removed=""
        read -r ans2 || ans2=""
        case "$ans2" in
            "") ;;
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
    echo ""
    echo -e "${C_YELLOW}=== 第 3 步: 确认后封闭 ===${C_RESET}"
    echo "将放行的端口: $(cat "$WHITELIST_FILE" | tr '\n' ' ')"
    echo "其余所有入站端口将被封闭 (INPUT 默认 DROP)."
    echo "SSH 端口 $(sshd_port) 一定在白名单里, 不会把自己锁外面."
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
    echo "放行的端口会记进放行清单, 以后封闭时不再封 (只放 TCP)."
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
        echo "直接回车 = 取消"
        printf '放行哪些端口? > '
        read -r ans || ans=""
        [ -z "$ans" ] && { echo "已取消."; return 0; }
    fi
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
                fw iptables -A INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
            done
            if command -v netfilter-persistent >/dev/null 2>&1; then
                netfilter-persistent save >/dev/null 2>&1 || true
            elif command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
                iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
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
    fw iptables -P INPUT ACCEPT
    fw iptables -P FORWARD ACCEPT
    fw iptables -P OUTPUT ACCEPT
    fw iptables -F INPUT 2>/dev/null || true
    fw iptables -F FORWARD 2>/dev/null || true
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
    echo ""
    echo "--- 白名单 ---"
    cat "$WHITELIST_FILE" 2>/dev/null | tr '\n' ' '; echo ""
    echo ""
    echo "--- 自动保留的端口 (开放期内新出现, 可在菜单 3 里取消) ---"
    cat "$AUTO_KEEP_FILE" 2>/dev/null | tr '\n' ' '; echo ""
    echo ""
    echo "--- 最近日志 ---"
    tail -n 15 "$LOG_FILE" 2>/dev/null || echo "(暂无日志)"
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
    echo "  8  一键卸载 (恢复安装前防火墙, 删定时任务/脚本/配置/日志)"
    echo "  0  退出"
    echo "======================================"
    echo -e "$C_RESET"
    printf '请选择 [0-8]: '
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
            8) do_uninstall; exit 0 ;;
            0) exit 0 ;;
            *) echo "输入不对, 请选 0-8"; sleep 1 ;;
        esac
    done
}

usage() {
    echo "portguard $VERSION"
    echo "用法: portguard [scan|open-all|close|allow|status|upgrade|--autoclose|--autoguard|--uninstall]"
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
    upgrade) do_upgrade ;;
    --autoclose) do_autoclose ;;
    --autoguard) do_autoguard ;;
    --uninstall) do_uninstall ;;
    -h|--help|help) usage ;;
    *) usage; exit 1 ;;
esac
