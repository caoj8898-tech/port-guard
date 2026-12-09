# portguard v1.13 — VPS 端口守护

自动扫描服务器上哪些端口在开放, 封住不用的 / 不被程序占用的端口, 也能一键开放所有端口 (装机模式, 60 分钟自动封回)。

## 菜单

| 编号 | 功能 |
| --- | --- |
| 1 | 扫描端口 (只看不封, 带程序路径和节点类型) |
| 2 | 一键开放所有端口 (装软件前用, 60 分钟自动封回) |
| 3 | 一键封闭闲置端口 (装完后用, 未知端口先让你勾选保留, 带程序路径和节点类型; 之前自动保留的端口可在这里复查取消; 可同时结束占用程序释放端口) |
| 4 | 手动放行指定端口 (输入端口号, 记进放行清单, 以后封闭不再封) |
| 5 | 查看防火墙状态 |
| 6 | 开启 / 关闭自动守护 (每天自动扫描 + 自动封) |
| 7 | 一键升级 (从仓库拉最新版, 下载后验语法, 旧版有备份) |
| 8 | 恢复防火墙 (回滚到之前改规则前的快照) |
| 9 | 一键卸载 (恢复安装前防火墙, 删定时任务 / 脚本 / 配置 / 日志) |
| 10 | 查看日志 (最近 50 行 / 全部 / 清空) |
| 0 | 退出 |

快捷命令: `portguard`, 或 `sm`。

## 安装

```bash
bash install-portguard.sh
```

远程一键安装:

```bash
curl -fsSL https://raw.githubusercontent.com/caoj8898-tech/port-guard/main/install-portguard.sh | bash
```

安装只装脚本, 不改任何防火墙规则。

## 建议流程

1. 先跑菜单 1 扫描, 核对白名单。
2. 装软件前选 2 开放所有端口; 装完选 3 封闭。
3. 选 6 开启自动守护, 之后每天自动扫描、重申白名单, 不用人再手动调用。

## 白名单 (每次封闭前动态生成, 不吃旧缓存)

- SSH: 多来源发现实际端口 (正在跑的 sshd、sshd_config 含 Include 的文件、当前 SSH 会话), 不是 22 也能发现; SSH 是最高优先级, 规则先于白名单单独下发
- IPv6 也一起封: 规则同时下到 ip6tables (没有 ip6tables 的机器跳过); 备份、快照、恢复都是 v4+v6 双份
- 常用: 80、443、8080
- sing-box: 从 `/etc/sing-box/config.json` 和 `/etc/sing-box/conf/*.json` 读真实 inbounds 端口 (正在跑的 sing-box 用 `-C /etc/sing-box/conf` 目录加载配置, config.json 只是残留文件, 只读它会漏端口), 再加正在跑的进程实际加载的配置 (从启动参数 `-C` 目录 / `-c` 文件读, 布局不同的机器比如 Oracle 也能读到); 加 Hysteria2 跳端口段; install.env 的值先去单双引号再用 (空值常写成 `''`, 不去单引号会残留一个 `''` 端口导致封闭失败), 所有端口来源只输出合法端口/端口段
- s-ui: 从 `/usr/local/s-ui/db/s-ui.db` 读入站端口和 Hy2 跳段 (直连节点可能在 s-ui 里, 不只在 sing-box 里; CC 的 Hy2 跳段 20000-30000 就只在 s-ui 里)。库是 SQLite 文件, 但直接按文本读 (`grep -a`, 不用 sqlite3 也不用 python3, 不装任何东西): 从节点 URI 里提端口 (`:PORT`) 和 Hy2 跳段 (`mport=起-止`), 再加单独的 `"起-止"` 和 `"port": N`; 全部先清洗再判合法端口/端口段 (单端口 1-65535, 范围起止都在 1-65535 且起 < 止); 库文件没有/读不到时静默返回空, 不挡住封闭。443 既是网站 HTTPS 又是 s-ui Hy2 不跳端口时, 备注两个都写 (`443 (网站 HTTPS / s-ui Hysteria2)`)
- 节点软件正在监听的端口 (实测): sing-box / xray / s-ui / nginx / 单机代理进程 (hysteria、tuic、anytls、trojan、v2ray、naive 等) 实际占着的端口, 直接从 `ss` 结果读, 配置文件漏了、端口改了也不怕; 所有非回环 UDP 监听都认 (UDP 上都是正在用的服务, 代理/DNS/VPN/QUIC), 不管哪个进程; 这些端口永不进封闭选项, 释放步骤里也不能杀
- 白名单每个端口都带备注 (菜单 1 扫描、菜单 3 确认页和菜单 5 状态里显示, 如 `35957 (s-ui)`、`25800 (Vps Panel)`、sing-box 端口显示协议名), 没在监听的标 `当前未监听`; 菜单 3 确认页还显示白名单来源个数 (sing-box 配置端口、节点软件实测端口各多少个), sing-box 在跑但白名单里一个 sing-box 端口都没有时会大声警告
- vps-panel 25800、Oracle 面板 5887、r-bot 9527 (只在装了对应服务时加)
- s-ui 2095 / 2096 / 35957、fanout xray 端口段 (只在 s-ui 在跑时加)
- 你在封闭时勾选保留的端口, 和菜单 4 手动放行的端口 (都存在 `/etc/portguard/user-keep.conf`; 菜单 4 放行时 TCP 和 UDP 规则立刻都下, 不用等下次封闭)
- 开放期内自动保留的端口 (存在 `/etc/portguard/auto-keep.conf`, 见下)

sub-merge 走 Unix socket + 8080, 不单独占端口。

## 安全要点

- 改规则前先备份防火墙, 第一份备份永久保留在 `/etc/portguard/backup/iptables.rules.orig` (IPv6 是 `ip6tables.rules.orig`), 卸载时用它恢复; 每次改规则前还存一份带时间的快照 (最近 10 次, v4 和 v6 各一份), 菜单 8 可以挑一份恢复。
- 封闭前硬检查: 白名单为空、或找不到任何 SSH 端口, 坚决不封; 封完验证每个 SSH 端口确实放行且 INPUT 是 DROP (v4 和 v6 都验), 否则自动恢复封闭前的快照。
- 封完全量验证: 白名单每个端口的 TCP 和 UDP 放行规则、sing-box 每条 UDP 规则, v4 和 v6 逐条验, 任何一个缺失就恢复快照、拒绝封闭并点名是哪个端口, 绝不静默断节点; UDP 按白名单逐条验, 不依赖一次 `ss` 快照 (快照漏了就验不到); 所有下规则、验规则的循环都会跳过空项, 端口来源里的引号残留/空行进不了规则。
- `ss` 解析注意列会变: 同时给 `-t` 和 `-u` 时本地地址是第 5 列, 只给 `-t` 或只给 `-u` 时没有 Netid 列、本地地址是第 4 列 (第 5 列是对端地址, 监听时是 `*`); TCP-only / UDP-only 的地方用错列会解析出 `*` 而不是端口号, 定时任务里没有 SSH 会话可兜底时会找不到 SSH 端口、拒绝封闭。
- 释放端口时 SSH 端口和 sshd 进程永远不能杀, 节点软件 (sing-box / xray / fanout / s-ui / nginx) 的进程也不能杀。
- fanout 二进制的进程名就是 fanout (不是 xray): 节点进程名出现的地方 (正在监听的节点端口识别、释放保护) 都要列上它, 否则 xray.json 端口段之外的 fanout 节点端口 (比如 CF VLESS-WS 的 8899) 会被当成未知端口; 8899 不在 /var/lib/fanout/xray.json 里, 端口段盖不到它, 只能靠进程名认出来。
- 范围端口 (Hy2 跳段、fanout 段) 会转成 iptables 认的冒号写法再下规则, 不会静默失效; 白名单里的端口 TCP 和 UDP 都放行, 不只看是不是正在监听 (UDP 服务不能靠一次扫描快照来决定放不放)。
- 封闭是 INPUT 默认 DROP, 但永远放行本机回环、已建立连接和 SSH 端口。
- 封闭第 2 步会把正在监听、但不在白名单里的端口逐个列出来让你勾选保留, 不静默封掉; 第 3 步可以同时结束占用端口的程序、把端口空出来 (还占着白名单端口的程序不会让你杀)。
- 每个子菜单里输入 0 都是退出 (不做任何改动), 主菜单 0 退出。
- 开放所有端口只是 60 分钟装机模式, 到时由 systemd timer (或后台 sleep 兜底) 自动封回; 重新打开菜单时如果已到期也会立刻封回。封回之前会重新扫描一遍所有监听端口, 这 1 小时内新装程序正在用的端口会自动保留下来 (记在 `/etc/portguard/auto-keep.conf`, 日志 `/var/log/portguard.log` 里会列出端口和进程名), 不会被误封。注意: 这期间任何开始监听的程序都会被保留, 包括你没注意到的, 事后可以在菜单 3 里复查并取消保留, 也可以在菜单 4 状态里看到。
- 只绑 127.0.0.1 / ::1 的端口不算在扫描里: 本机才能连, 外网本来就碰不到, 不用进白名单也不用封。
- 自动守护每天跑一次: 重申白名单, 新出现的未知监听端口只记日志 (`/var/log/portguard.log`), 不静默封。

## 非交互用法

```bash
portguard scan        # 只扫描
portguard open-all    # 开放所有端口
portguard close       # 封闭闲置端口
portguard allow 8080,9000-9010  # 手动放行指定端口 (以后不再封)
portguard status      # 看状态
portguard log         # 看日志
portguard upgrade     # 一键升级到仓库最新版
portguard --autoclose # 定时任务: 开放期满自动封回
portguard --autoguard # 定时任务: 每天自动守护
```

演练模式 (不真正改防火墙, 只打印规则): `PORTGUARD_DRY_RUN=1 portguard close`

## 文件

- `portguard.sh` — 主程序, 装到 `/usr/local/bin/portguard`
- `install-portguard.sh` — 一键安装脚本
- 状态: `/etc/portguard/` (白名单、用户保留端口、备份)
- 日志: `/var/log/portguard.log`
- 定时任务: `portguard-autoclose.timer`、`portguard-autoguard.timer`

## 限制

- 需要 root, 需要 iptables (新系统走 nft 后端也照常用) 和 `ss`。
- 没有 systemd 的机器装不了每天定时任务, 安装脚本会提示改用 cron: `0 3 * * * /usr/local/bin/portguard --autoguard`。
- 只在实验室 VPS 上先试菜单 1 和演练模式, 确认白名单没问题再在正式机器上跑 3。
