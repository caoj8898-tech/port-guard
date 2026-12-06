# portguard v1.3 — VPS 端口守护

自动扫描服务器上哪些端口在开放, 封住不用的 / 不被程序占用的端口, 也能一键开放所有端口 (装机模式, 60 分钟自动封回)。

## 菜单

| 编号 | 功能 |
| --- | --- |
| 1 | 扫描端口 (只看不封) |
| 2 | 一键开放所有端口 (装软件前用, 60 分钟自动封回) |
| 3 | 一键封闭闲置端口 (装完后用, 未知端口先让你勾选保留; 之前自动保留的端口可在这里复查取消) |
| 4 | 手动放行指定端口 (输入端口号, 记进放行清单, 以后封闭不再封) |
| 5 | 查看防火墙状态 |
| 6 | 开启 / 关闭自动守护 (每天自动扫描 + 自动封) |
| 7 | 一键升级 (从仓库拉最新版, 下载后验语法, 旧版有备份) |
| 8 | 一键卸载 (恢复安装前防火墙, 删定时任务 / 脚本 / 配置 / 日志) |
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
3. 选 5 开启自动守护, 之后每天自动扫描、重申白名单, 不用人再手动调用。

## 白名单 (每次封闭前动态生成, 不吃旧缓存)

- SSH: 自动检测 sshd 正在用的端口, 永不封
- 常用: 80、443、8080
- sing-box: 从 `/etc/sing-box/config.json` 读真实 inbounds 端口, 加 Hysteria2 跳端口段
- vps-panel 25800、Oracle 面板 5887、r-bot 9527 (只在装了对应服务时加)
- s-ui 2095 / 2096 / 35957、fanout xray 端口段 (只在 s-ui 在跑时加)
- 你在封闭时勾选保留的端口, 和菜单 4 手动放行的端口 (都存在 `/etc/portguard/user-keep.conf`)
- 开放期内自动保留的端口 (存在 `/etc/portguard/auto-keep.conf`, 见下)

sub-merge 走 Unix socket + 8080, 不单独占端口。

## 安全要点

- 改规则前先备份防火墙, 第一份备份永久保留在 `/etc/portguard/backup/iptables.rules.orig`, 卸载时用它恢复。
- 封闭是 INPUT 默认 DROP, 但永远放行本机回环、已建立连接和 SSH 端口。
- 封闭第 2 步会把正在监听、但不在白名单里的端口逐个列出来让你勾选保留, 不静默封掉。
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
