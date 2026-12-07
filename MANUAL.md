# VPS Guard 使用手册

VPS Guard 提供防火墙端口、SSH 端口及 Fail2ban 管理，不依赖面板或额外部署的数据库；Fail2ban 使用其自身的本地封禁数据库。操作前预览并输入 Y/y 才执行；**成功后立即生效**，没有变更后的二次确认、待确认锁定、超时回退或手工回退入口。普通操作可在同一 SSH 会话连续执行，关闭原登录方式需从已验证的新连接执行。

## 安装与启动

在 Linux SSH 交互终端运行，需要 root 或 sudo、Bash 4.4+、curl、GNU coreutils/tar、flock、OpenSSH、ss 和发行版服务管理工具：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/daoyi666/vps-guard/main/bootstrap.sh)
vps-guard
```

安装器校验固定提交及 SHA256 后安装脚本，不启用防火墙或修改 SSH 配置。已有旧版时重新执行上述安装命令即可更新。普通用户启动时通过 sudo 提权，保留 SSH_CONNECTION 与 NO_COLOR。

支持 Debian 11+、Ubuntu 22.04+、Rocky/AlmaLinux/RHEL 8+、CentOS Stream 9+；不支持 CentOS 7。需要修改防火墙时，还需相应管理器命令及持久化服务；只读查询不要求持久化组件。防火墙管理（1 → 1）可安装防火墙，Fail2ban 防护（4 → 2/3）可安装 Fail2ban。

## 菜单与颜色

主菜单顶部显示只读实时仪表盘（防火墙、SSH、Fail2ban 当前状态及下一步提示），下方分为 7 个一级模块：

SSH 摘要来自 `sshd -T` 的全局配置，不覆盖特定账户或来源的 `Match` 规则。密码认证与键盘交互认证均会检查；读取失败或无法确认可用的公钥认证时提示进一步检查。关闭原登录方式前仍需用独立连接验证。

| 一级菜单 | 路径 | 功能 |
| --- | --- | --- |
| **1** 防火墙管理 | `1 → 1` | 安装并启用防火墙 |
| **1** 防火墙管理 | `1 → 2` | 启动防火墙，加载已保存规则 |
| **1** 防火墙管理 | `1 → 3` | 重启/重载防火墙 |
| **1** 防火墙管理 | `1 → 4` | 关闭防火墙并禁用开机启动，保留已保存规则 |
| **1** 防火墙管理 | `1 → 5` | 清空本工具端口（保留 SSH） |
| **1** 防火墙管理 | `1 → 6` | 清空全部受支持规则（需输入 `CLEAR` 确认） |
| **2** 端口管理 | `2 → 1` | 查看 SSH 保护端口及本工具 TCP/UDP 端口 |
| **2** 端口管理 | `2 → 2` | 添加放行端口或范围（支持 `tcp`/`udp`/`both`、范围 `30000-30010/udp` 与自动去重批量） |
| **2** 端口管理 | `2 → 3` | 修改本工具 TCP/UDP 端口或范围 |
| **2** 端口管理 | `2 → 4` | 删除本工具普通 TCP/UDP 端口或范围（支持批量） |
| **3** SSH 与公钥管理 | `3 → 1` | 查看 SSH 配置、监听地址、激活模式与认证状态 |
| **3** SSH 与公钥管理 | `3 → 2` | 公钥管理：查看指纹、导入、删除指定行公钥（检测当前会话密钥告警）、切换目标账户 |
| **3** SSH 与公钥管理 | `3 → 3` | 新增 SSH 端口并同步防护，保留原端口并输出测试连接命令 |
| **3** SSH 与公钥管理 | `3 → 4` | 核实公钥登录后关闭密码和键盘交互认证 |
| **3** SSH 与公钥管理 | `3 → 5` | 从新端口连接中关闭旧 SSH 端口（展示候选旧端口） |
| **4** Fail2ban 防护 | `4 → 1` | 查看状态与封禁列表 |
| **4** Fail2ban 防护 | `4 → 2` | 安装并启用本工具 SSH 防护 |
| **4** Fail2ban 防护 | `4 → 3` | 配置防护参数并启用（交互支持 `10m`/`1h`/`1d`） |
| **4** Fail2ban 防护 | `4 → 4` | 停用本工具 SSH jail |
| **4** Fail2ban 防护 | `4 → 5` | 重启整个 Fail2ban 服务 |
| **4** Fail2ban 防护 | `4 → 6` | 解封 IP（带编号封禁列表，支持输入编号、IP 或 `all` 一键全解） |
| **4** Fail2ban 防护 | `4 → 7` | 添加持久白名单 IP 或 CIDR 网段 |
| **4** Fail2ban 防护 | `4 → 8` | 查看日志 |
| **4** Fail2ban 防护 | `4 → 9` | 递增封禁设置（交互支持 `y/n` 及 `7d`） |
| **4** Fail2ban 防护 | `4 → 10` | 移除白名单 IP 或 CIDR 网段（保护环回与当前管理 IP） |
| **5** 状态与备份 | `5 → 1` | 查看综合状态 |
| **5** 状态与备份 | `5 → 2` | 查看完整防火墙规则 |
| **5** 状态与备份 | `5 → 3` | 查看配置备份及执行结果 |
| **5** 状态与备份 | `5 → 4` | 公网暴露监听端口与基础安全体检（只读） |
| **5** 状态与备份 | `5 → 5` | 清理旧备份（保留最近 N 份，默认 10 份） |
| **5** 状态与备份 | `5 → 6` | 卸载 VPS Guard 工具本体（自动识别安装目录并在卸载后退出） |
| **6** 新机加固向导 | `6` | 实时 Checklist 引导完成首次基础加固 |
| **7** 时间同步 | `7 → 1` / `7 → 2` | 分别执行只读检查、预览后确认修复 |
| **0** 退出 / 返回 | `0` | 退出主菜单；子菜单中返回上级 |

时间同步检查只读取 `timedatectl` 和时间服务状态，显示 `NTP`、`NTPSynchronized`、服务名称及开机自启状态；未同步或未自启时返回非零状态。修复前可单独预览，执行需 `--apply` 或菜单确认。Debian/Ubuntu 优先使用已有时间服务，否则安装并启用 `systemd-timesyncd`；RHEL 系默认安装并启用 `chronyd`。运行中的其他时间服务不会被替换；已安装但停用的传统 `ntp/ntpd` 需要人工处理。修复后最多等待 60 秒验证同步，超时会报错。此功能不会直接将硬件时钟写入系统时钟，也不创建防火墙/SSH 配置备份。

恢复、确认和回退功能已移除。命令行动作名称不变，自动化调用应使用这些名称。操作前使用 `[y/N]`，Y/y 执行，N/n、回车或输入结束取消，其他输入重新提示。交互终端下执行操作或查看输出后会提示“按回车键继续”，防止结果被菜单顶出屏幕；非交互管道输入不会阻塞等待。

菜单清空全部受支持规则使用 `CLEAR` 确认。删除公钥时，若账户不允许单独使用密码认证（包括 root 的 `PermitRootLogin prohibit-password` 或要求公钥的组合认证），禁止删除最后一条有效公钥；应用前持锁重新核对配置和文件摘要。

青蓝色用于标题和查看信息，绿色用于启用及成功状态，黄色用于提醒或执行前确认，红色用于错误、删除和清空，紫色用于输入，灰色用于退出或取消。重定向、管道、TERM=dumb 或非空 NO_COLOR 使用纯文本；错误颜色按 stderr 是否连接终端判断。例如 `NO_COLOR=1 vps-guard`。

## 立即执行与旧版迁移

端口、SSH及Fail2ban变更使用进程锁防止同时运行，保存配置和运行规则备份后执行。完成后显示“已生效”和备份编号，不创建 pending、回退 timer、启动回退 service 或独立 runner。普通操作可连续执行；`3 → 4`/`3 → 5`（`ssh-key-only`/`ssh-close-port`）必须从新建且已验证的 SSH 连接执行，这是关闭原登录方式前的访问验证，不是执行后的确认或回退流程。

失败时记录 `failed` 并报告备份编号，**不自动恢复之前的配置或规则**；部分已完成的步骤会保留当前结果。SSH 候选配置在修改防火墙和主配置前先运行 `sshd -t` 校验；安装阶段清理临时服务 mask 的行为仍保留。

升级后首次进入菜单或执行变更时，会在锁内停用本工具旧版的 `server-guard-rollback.timer`、`server-guard-rollback.service` 和 `server-guard-boot.service`，将旧 pending 记录归档为 `/var/lib/server-guard/legacy-pending.*`，保留当前配置及原备份。停止旧任务失败时中止新操作，不悄悄删记录。只读 status/ports/rules/backups 不执行迁移。

旧 confirm、rollback、firewall-restore 和 --timeout/--id 参数已移除。`recover --apply` 仅作为兼容入口停用旧任务并归档记录，不会恢复防火墙、SSH 或 SELinux 配置。

## 命令行

菜单只接受 `--lang zh/en`，默认中文。非交互使用明确的子命令，写操作必须加 --apply：

```bash
vps-guard --help
vps-guard --version
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh ports
sudo bash ./server-guard.sh rules
sudo bash ./server-guard.sh backups
sudo bash ./server-guard.sh status
sudo bash ./server-guard.sh audit
sudo bash ./server-guard.sh ssh-status
sudo bash ./server-guard.sh time-check
sudo bash ./server-guard.sh plan time-repair
sudo bash ./server-guard.sh apply time-repair --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh plan firewall-allow --port 8443
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-allow --port 8443 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-allow --port 51820 --proto udp --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-allow --port 30000-30010 --proto udp --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-allow --port 443 --proto both --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-edit --port 8443 --to-port 8543 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-delete --port 8543 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply ssh-port --port 2222 --apply
# 以下两项必须在5分钟内新建的独立SSH连接中执行：
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh plan ssh-key-only
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply ssh-key-only --apply
# 从新端口（例如2222）连接后，关闭旧端口22：
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply ssh-close-port --port 22 --apply
# 删除指定行公钥：
sudo bash ./server-guard.sh plan ssh-key-delete --user root --key-line 2
sudo bash ./server-guard.sh apply ssh-key-delete --user root --key-line 2 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply fail2ban-enable --maxretry 5 --findtime 600 --bantime 3600 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-disable --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-start --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply firewall-restart --apply
sudo bash ./server-guard.sh fail2ban-status
sudo bash ./server-guard.sh fail2ban-logs
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply fail2ban-unban --ip 198.51.100.7 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply fail2ban-unban --ip all --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply fail2ban-whitelist --ip 198.51.100.0/24 --apply
sudo --preserve-env=SSH_CONNECTION bash ./server-guard.sh apply fail2ban-whitelist-remove --ip 198.51.100.0/24 --apply
sudo bash ./server-guard.sh apply backups-prune --keep 10 --apply
sudo bash ./server-guard.sh apply uninstall --apply
```

plan 和 --dry-run 仅预览，不安装、不创建备份、不迁移旧任务。ports 列出 SSH 保护端口及本工具 TCP/UDP 端口和范围；rules 显示实际管理器规则，包括本工具之外的规则。UFW 同时显示编号规则和 show raw；iptables 输出双栈运行快照；nftables 输出运行规则；firewalld 输出运行与永久区域。修改端口时保持原协议；切换 TCP/UDP 应分别添加新规则和删除旧规则。

`--scope all` 仅用于 `firewall-clear`；`--port` 仅用于端口新增、修改、删除及 SSH 新增/关闭端口，不能用于限定清空范围。`plan` 不接受 `--apply`，只读查询不接受 `--dry-run` 等执行选项。旧版兼容入口 `recover --apply` 不接受其他动作、端口或后端参数。

firewalld 停用后，`ports` 显示 inactive，`rules` 通过离线查询显示已保存区域规则；不会启动服务，也不把保存规则误称为当前正在生效的规则。

`ssh-status` 只读显示配置中的 SSH 端口、SSH_CONNECTION 中的当前端口（如有）和全局认证设置，无需防火墙后端或 SSH 会话即可查询。Match 条件和服务启动参数可能影响实际行为，因此状态展示不替代登录验证。`3 → 3/4/5` 在操作前自动显示这些信息，`5 → 1` 的整体状态也包含它们。

`2 → 1` 单独显示 UFW 实际 active/inactive 状态，避免把 ufw.service 的活动状态等同于启用过滤。UFW 后端同时通过 systemd 和 ufw status 检测。只读查询不会因为停用 UFW、其他 Fail2ban nft 表或缺少 iptables 持久化组件而单独拒绝。UFW show raw 可能初始化两张没有链或规则的空 ip/ip6 filter 表，不会因此启用 UFW。

关闭 UFW 与停用 Fail2ban 是独立操作。`1 → 4` 关闭 UFW 后，Fail2ban 仍运行并继续封禁 SSH 来源；需要停用本工具防护时使用 `4 → 4`，解封单个 IP 使用 `4 → 6`。不要把 UFW 显示 inactive 等同于内核中所有过滤规则已清空。

## Fail2ban 递增封禁

Fail2ban 子菜单 **4 → 9** 管理递增封禁，保存会启用本工具 jail。命令行可使用：

```bash
vps-guard plan fail2ban-enable --increment true --ban-factor 1 --ban-maxtime 604800
vps-guard apply fail2ban-enable --increment true --ban-factor 1 --ban-maxtime 604800 --apply
vps-guard apply fail2ban-enable --increment false --apply
```

`--increment` 为 true/false，`--ban-factor` 为 1–100（最多三位小数），`--ban-maxtime` 为 1–31536000 秒。首次开启且未指定时，系数为 1，上限为 604800 秒。已有参数和自定义公式会保留，SSH 端口同步也保留这些值。只写本工具 jail 的 bantime.increment/factor/maxtime。启用前检查持久数据库，禁用或内存数据库会被拒绝。实际重复封禁依据数据库历史和清理期限，dbfile/dbpurgeage 由管理员在 Fail2Ban 主配置维护。

## SSH 公钥管理

SSH 子菜单 **3 → 2** 提供查看、文件导入、HTTPS 导入和 GitHub 用户公钥导入。账户需明确选择，菜单默认 root。查询支持 `vps-guard ssh-keys --user 用户名`，显示 SHA256 指纹、类型、注释和无效行提示，不显示私钥内容。

```bash
vps-guard plan ssh-key-import --user root --key-file /root/new-keys.pub
vps-guard apply ssh-key-import --user root --key-file /root/new-keys.pub --apply
vps-guard plan ssh-key-import --user root --github 用户名
vps-guard plan ssh-key-import --user root --key-url https://你的地址/keys
```

每次选择一种来源。下载仅允许 HTTPS，连接超时 15 秒，总超时 45 秒，上限 256 KiB。导入逐行验证普通公钥，拒绝混入的坏行、私钥、证书及带选项前缀的输入。文件中的已有授权和限制保留，按 SHA256 指纹去重，最后原子替换文件。首次创建 .ssh 和 authorized_keys 时采用目标账户属主及 0700/0600 权限。

路径按目标账户的家目录解析，要求 SSH 配置已启用标准 .ssh/authorized_keys，拒绝不安全权限和符号链接。当前入口要求全局配置不含 Match，其他授权路径需人工管理。导入本身不会调整认证开关。导入后验证一次新密钥登录，再进行 `3 → 4` 的仅密钥加固。

预览输出 key-source-sha256。命令行执行可带 `--key-sha256 摘要` 绑定已审阅的来源，菜单自动使用该摘要，远程源或文件发生变化时拒绝。未传摘要的命令行 apply 校验并导入当次读取内容。备份位于本工具 root 私有状态目录，包含操作前的授权文件。

## Fail2ban 安装与运行

`4 → 2`/`4 → 3` 在缺少客户端时，先预览，输入 Y 后通过系统软件源安装：Debian/Ubuntu 使用 `apt-get update` 和 `apt-get -y install fail2ban python3-systemd`；RHEL 家族使用 `dnf -y install fail2ban-server python3-systemd`。RHEL 系列需预先配置提供软件包的仓库（通常为 EPEL），工具不自动添加仓库。

安装期间临时 mask Fail2ban，防止软件包安装提前启动封禁；已安装时的启用/重启也会在写入前尊重管理员已有 mask。完成后校验现有配置，备份、写入本工具 jail、设置开机启动，并最多等待 10 秒验证 jail 就绪。服务已运行时，通过 `reload --restart --if-exists server-guard-sshd` 仅重建本工具 jail；服务停用时启动服务，所有配置为启用的 jail 会随之加载。失败时保留已安装的软件包；仅清理安装阶段的临时 mask，不执行配置回退。

只写 `/etc/fail2ban/jail.d/server-guard.local` 中的 `[server-guard-sshd]`，使用 sshd filter/systemd backend，覆盖识别出的全部 SSH 端口，ignoreip 包含当前管理来源和环回地址，不改写其他 jail。已有其他 jail 无效时需先修复。

本工具 jail 未显式配置 `action` 或 `banaction` 时，会按可用命令写入默认封禁动作：有 `nft` 时使用 `nftables-multiport`，否则要求同时存在 `iptables` 和 `ip6tables`，使用 `iptables-multiport`。两者都不可用时拒绝启用，避免只显示已封禁却没有实际过滤规则。已显式配置的动作保持原样，其依赖与实际效果仍需管理员验证。

`4 → 3` 回车保留当前值；确认保存参数会同时启用本工具 SSH jail，界面会明确提示。首次使用为 5 次失败、600 秒统计窗口、3600 秒封禁。--maxretry 范围 1–100，--findtime 为 1–604800 秒，--bantime 为 1–31536000 秒。命令未指定的值保留本工具已有设置，首次启用采用 5/600/3600。停用再启用不会丢失这些参数。

菜单留空时不重新传入该参数，所以手工配置的 `10m`、`1h` 等 Fail2ban 有效表达式也会保留；新输入仍要求上述范围内的整数秒。已有 enabled 的布尔别名（yes/on/1、no/off/0）及大小写、尾部空格会按同一启停含义处理，避免 SSH 端口同步遗漏运行中的防护。

主菜单 **4** 进入 Fail2ban 防护子菜单，集中提供：1 状态及封禁列表、2 安装启用、3 参数并启用、4 停用本工具 jail、5 重启整个 Fail2ban 服务、6 解封 IP、7 添加持久白名单、8 日志、9 递增封禁、10 移除白名单、0 返回主菜单。查看不要求 SSH_CONNECTION，也不自动安装。白名单接受 IPv4/IPv6 地址或 CIDR 网段（拒绝 /0），更新时保留其他条目、环回及当前管理来源。向启用的 jail 添加单个地址时会解封该地址；添加网段时不执行网段内已有封禁的批量解封。解封支持编号、地址或 `all`，仅作用于本工具 jail，不加入白名单。

启用及同步仅管理 `[server-guard-sshd]`，保留同文件中的其他节及本工具未知设置，不修改其他配置文件。停用使用 `reload --if-exists server-guard-sshd`，不停止或重新加载其他 jail，重复停用也可执行。启用或 SSH 同步重建本工具 jail 时，未到期封禁依赖其持久数据库恢复，可能有短暂间隙。`4 → 5` 的服务重启会涉及全部 jail，执行前明确提示；不会卸载软件。日志同时显示最近 80 条 systemd 记录及存在时的最近 40 行 `/var/log/fail2ban.log`。

启用 Fail2ban 不要求先启用 UFW/firewalld。jail 启动与实际封禁效果需要分别验证，后者取决于系统可用的 banaction 和过滤规则。包信息见 [Ubuntu](https://packages.ubuntu.com/noble/fail2ban)、[EPEL](https://packages.fedoraproject.org/pkgs/fail2ban/fail2ban-server/epel-9.html)。

## 防火墙与 SSH 范围

| 后端 | 持久化与支持边界 |
| --- | --- |
| nftables | inet filter 表，允许独立的 inet f2b-table；普通优先级 input base chain，拒绝额外 hook、复杂 jump/map/set/include 或输出过滤 |
| iptables | 双栈 filter 表；Debian 需要 netfilter-persistent，RHEL 需要 iptables/ip6tables services；拒绝 raw/mangle/nat/security 表及竞争管理器 |
| UFW | 标准 before.rules/before6.rules、IPV6=yes；保护链放在 before-input/output 前方；拒绝不明确的早期拒绝或后续覆盖链 |
| firewalld | 原生 nftables 后端及 inet firewalld 表，允许独立的 inet f2b-table；逐区域处理，保留运行/永久配置一致的普通 forward、masquerade，拒绝复杂 direct、policy、rich、端口转发及无法可靠查询的配置 |

实际变更继续执行上述检查，--backend 不能绕过管理器冲突。不会接管 Docker/Kubernetes、额外命名空间、tc/XDP 或其他进程并发写入的规则。只读查看的限制比写操作少。

UFW 标准 `user.rules/user6.rules` 中对 logging-deny 链插入 INVALID/RETURN 的日志规则可正常识别，其他无法确认安全的插入仍拒绝。iptables-save 导出时自动添加的 `-m tcp` 与脚本生成的普通 TCP 规则等价处理，避免后续新增端口时遗漏已有自有端口，也保证修改、删除与重启后的归属识别一致。

UFW/iptables 同样允许默认名称为 `inet f2b-table` 的独立 Fail2ban 表；不会操作该表。其他未知 nft 表仍拒绝写入。nftables 普通规则更新仅替换 `inet filter`；其系统服务启停可能全局清空规则，因此生命周期操作会暂存独立 `inet f2b-table`，发现该表被清空时恢复，失败退出路径也会尝试保留这份防护。iptables 重载、关闭和启动会将运行中的标准 `f2b-*` 链及跳转合入最终加载的规则，不把动态封禁新增到持久文件。

部分发行版的 Fail2ban 服务声明了 `PartOf=firewalld.service`，停止 firewalld 会连带停止 Fail2ban。本工具会恢复原先运行的 Fail2ban 服务；关闭前要求存在持久封禁数据库，且配置中不能有依赖 `firewall-cmd` 的封禁动作，否则拒绝变更。原本未运行的 Fail2ban 不会被自动启动。firewalld 默认拒绝目标的 `%%REJECT%%`/`REJECT` 显示差异按相同含义处理；普通 masquerade 不会因端口操作被改变，但运行与永久状态必须一致。

这些措施用于操作结束后的防护恢复。底层服务清空规则、恢复规则或重新启动 Fail2ban 期间可能有短暂防护空档；并发产生的新封禁、非标准自定义动作及复杂规则需另行核对。需要零空档保障时，应另有独立于这些服务的上游过滤措施。

防火墙管理 `1 → 4` 关闭过滤并禁用开机启动，保存端口配置和备份；`1 → 2` 从已保存规则启动，先补齐全部已识别 SSH 端口；`1 → 3` 重新加载规则。UFW 使用 reload，firewalld 使用 firewall-cmd --reload，因此 firewalld 未保存的临时业务规则不会保留；预览会提示加载已保存规则。清空规则使用 `1 → 5/6`。工具记录最近管理器，停用后不会把 UFW 错认成裸 iptables。管理员 mask 的服务不会被自动解除。

`1 → 5` 清理普通自有端口，保留 SSH；firewalld 不会先删除再补回 SSH 放行，并保留其归属记录。`1 → 6` 清空受支持防火墙规则并改为放行策略，仍保留可识别的标准 Fail2ban `f2b-*` 链和独立 `inet f2b-table`，不会把这些动态封禁写入新的永久规则。iptables 普通端口变更在持久化文件缺失时同样过滤动态封禁。非标准自定义封禁动作仍需人工核对；停用本工具防爆破应使用 `4 → 4`。

排查 firewalld 切换期间的 SSH 断连时，应区分原连接是否仍可执行命令、新连接是否成功，以及 SSH 服务是否重启。仅凭新连接成功不能证明旧连接一直存活。记录操作时间，并查看同一时段的完整 journal：

```bash
sudo journalctl --since "10 minutes ago" --no-pager -o short-precise \
  | grep -E 'sshd(-session)?\[|firewalld|systemd-logind|Out of memory|Killed process'
```

排查连接问题时，仅用 `journalctl -u ssh` 会漏掉部分已登录会话的断连记录；`pam_unix(...): session closed` 也只是会话结束结果，应同时查看此前的 `Connection closed`、`reset`、`timed out` 和服务生命周期记录。对端关闭日志不能单独区分客户端进程退出与中间网络行为。普通重载使用 `firewall-cmd --reload`，不要为了排查而改用会清除连接状态的 `--complete-reload`。

SSH 保护端口取当前 SSH_CONNECTION、sshd -T、ss -ltnp 实际 sshd 监听端口和请求新端口的并集；不能识别时拒绝，环境丢失不会猜测 22。普通端口菜单禁止修改或删除 SSH 保护端口。`3 → 3` 保留旧 SSH 端口；关闭旧端口使用 `3 → 5`，仅密钥登录使用 `3 → 4`。工具不自动禁止 root 登录。

检测到 ssh.socket/sshd.socket 激活时，预检要求对应 SSH 服务未被 mask、KillMode=process 且 SendSIGHUP=no；不满足时提前拒绝。预览说明将切换为服务监听。配置校验及防火墙放行之后，清除 socket 的持久和运行时启用状态并停止它，启用及重启对应 SSH 服务，再检查端口监听。会话保留依据 systemd 的进程管理设置。

SSH 改端口先拒绝其他进程占用的 TCP 端口，生成并校验候选配置，再准备 SELinux 授权和防火墙放行。写入后重载 SSH，最多等待 5 秒核对新端口确实由 sshd 监听，随后更新本工具 Fail2ban 的端口列表并校验配置；服务及 jail 已启用时，使用 `reload --restart server-guard-sshd` 重建本工具 jail 的封禁动作并检查就绪，避免仅更新配置而保留旧端口规则。Fail2ban 会按其数据库配置恢复未到期封禁，重建期间可能存在短暂过滤间隙。服务停止或 jail 停用时只保存新端口，不自动启用。未配置本工具 jail 时提示使用 `4 → 2`，外部 sshd jail 仍由管理员管理。监听失败或防护同步失败都会报告失败，保留原 SSH 端口及当前结果和备份，不自动回退。

`1 → 1` 是首次安装/启用准备入口，不创建编号备份；根据发行版安装 UFW/firewalld，先准备全部识别出的 SSH 放行，再启用并验证。已有其他管理器或不支持的过滤规则时拒绝安装。其他业务端口需单独放行，云安全组由管理员维护。

SELinux 保留 Enforcing/Permissive 状态，校验完整/本地策略、活动上下文、端口范围及 MLS/MCS，拒绝其他服务类型或不明确的覆盖。Disabled 不需要 semanage；其他模式需要 getenforce、semanage、seinfo、restorecon、matchpathcon、chcon。只新增确有必要的 SSH 单端口授权，不导入整库或修改其他服务类型。保存策略快照及新增意图，立即读回核对并保留 SSH 文件上下文；失败时不自动删除新增授权。备份使用 GNU tar --selinux 保留标签。

## SSH 登录加固

推荐按 `3 → 2 导入公钥 → 3 → 3 新增端口 → 新连接验证 → 3 → 4 仅密钥登录 → 再次验证全新登录 → 3 → 5 关闭旧端口` 完成迁移。`3 → 3` 只新增监听并保留旧端口，不会直接替换掉当前入口；`3 → 4`/`3 → 5` 分别核实公钥认证和当前连接端口，不能仅凭状态展示绕过预检。已完成的步骤可跳过，普通业务端口仍由 `2 → 2/3/4` 管理。

`ssh-key-only`（`3 → 4`）只改变认证策略，不生成、读取私钥或改写 `authorized_keys`。先在客户端配置公钥并使用它新建连接，再从该连接执行。预检要求当前 shell 的父进程链中存在 sshd/sshd-session，对应 PID 在本次系统启动、最近 5 分钟的 journal 中有匹配客户端地址和源端口的 `Accepted publickey` 记录；单独设置 SSH_CONNECTION 或输入“已验证”无法代替该检查。

工具读取当前账号的有效 AuthorizedKeysFile，匹配此次登录公钥的 SHA256 指纹，并检查文件及上级路径的属主、写权限和符号链接。支持普通 Ed25519、RSA、ECDSA 公钥及 `%h/%u/%U` 路径占位符；不支持 SSH 证书或仅依赖 AuthorizedKeysCommand/CA 的认证。私钥始终留在客户端，当前管理员之外的账号也会受到全局仅公钥策略影响，需预先配置其公钥。

候选配置将全局 AuthenticationMethods 设置为 publickey、PubkeyAuthentication 设置为 yes、PasswordAuthentication 和 KbdInteractiveAuthentication/ChallengeResponseAuthentication 设置为 no。递归检查 Include；存在 Match 条件块、Include 循环、引号或转义路径时拒绝，避免留下允许密码的条件例外。配置先通过真实 `sshd -t` 和带当前连接条件的 `sshd -T -C` 检查，再在同一目录准备保留原文件元数据的临时文件，校验后原子替换并重载，保留属主、权限及可复制的 SELinux 标签。

`ssh-close-port --port 旧端口`（`3 → 5`）要求从另一个端口的新连接执行，认证日志可为公钥、密码或 PAM 键盘交互。它保留其他已识别 SSH 端口，拒绝删除当前连接端口，也拒绝 Include/ListenAddress 中仍然指定旧端口的配置。重载后先核对当前 SSH 端口监听、旧 TCP 端口不再监听，再删除运行及持久化状态一致的本工具旧端口放行规则，最后同步本工具 Fail2ban，避免防火墙写入旧快照覆盖新封禁规则。UFW/iptables 普通端口变更保留已有 `f2b-*` INPUT 跳转在本工具放行之前。外部规则和云安全组需自行整理；不会删除 SELinux 端口标签。

两项操作均只执行 SSH reload，不重启 SSH 服务。socket 激活需先通过 `3 → 3` 切换为服务监听；自定义 SSH `-f/-o/-p` 参数拒绝自动处理。必须通过新的独立 SSH 连接操作，禁用连接复用（客户端 `-o ControlMaster=no -o ControlPath=none`），不要从 tmux/screen 执行。缺少 journal、日志过期、密码登录试图启用仅密钥、权限不安全或无法证明访问条件时均停止。

预览和应用前各执行一次预检，应用时持有操作锁。仍需保留原会话，完成后再建立全新连接验证；脚本不提供自动回退。服务重载或后续步骤失败会报告失败并保留备份，已写入的配置可能仍保留，需在原会话或云控制台处理。

## 备份与结果

状态目录 `/var/lib/server-guard` 为 root 0700，备份及元数据为 0600，拒绝符号链接状态树。为了兼容旧版，备份仍存储在 `transactions/编号/`，其目录名不是待确认流程。

采用**按需轻量化备份 + 自动滚动保留**：

- **创建备份的操作**：端口增改删清、SSH 改端口/仅密钥/关旧端口、公钥导入/删除、Fail2ban 启用/停用/白名单增删，按本次涉及的文件范围创建备份（例如改公钥备份 `sshd_config` 与目标 `authorized_keys`，改 Fail2ban 备份 `server-guard.local`）。
- **不创建编号备份的操作**：Fail2ban 解封/重启、防火墙启停/重载及首次安装。防火墙启停/重载仍可能补齐持久化 SSH 放行规则、调整服务自启状态，并非仅修改内存规则；操作中的临时快照会在结束后清理。
- **自动滚动保留**：每次创建备份成功后自动保留最近 **20** 份（可通过环境变量 `GUARD_BACKUP_KEEP` 调整，或通过 `5 → 5` / `backups-prune --keep N` 手动清理），始终保留 `latest` 指向的最新备份。

latest 记录最近一次配置备份的编号，result 为 running/applied/failed，audit.log 记录变更及备份清理结果。日志不记录密码。

backups 验证备份校验和并显示动作、后端和结果，不显示保存的 SSH 会话地址。编号前 14 位是 UTC 创建时间。备份保存操作前状态；损坏或不完整的备份显示 integrity=invalid。保留旧 schema-2/3 的只读校验，新备份使用 schema-4。没有脚本内恢复入口。

## 分发与验证

bootstrap 固定同一提交的文件并校验 SHA256。fetch.sh 只下载、校验、解包固定 release 或离线包，不执行下载内容，拒绝链接、设备文件、重复或非预期成员；在线模式需要明确 --repo、固定 --version 和可信 --sha256，不能使用 main/latest/HEAD。

本地修改尚未发布时，在代码目录执行 `sudo bash install.sh` 安装本地版本；在线 bootstrap 仍会安装它所固定的已发布版本。自行发布时，先提交功能代码，再用项目虚拟环境运行 `tools/pin-bootstrap.py` 更新 bootstrap 的固定提交及五个文件的 SHA256，审核并提交 bootstrap 后一并推送。该辅助脚本不会提交或推送；功能脚本有未提交修改时拒绝更新。推送后运行 `bash bootstrap.sh --check` 验证在线下载。

Linux 隔离夹具需要 root 和独立 TMPDIR，真实 Unix 权限必须有效。网络及服务命令经过严格适配器，检查配置备份或服务操作锁及审计流程，不会操作宿主真实防火墙或 SSH。测试命令：

```bash
TMPDIR=/path/to/isolated-tmp bash tests/guard_test.sh
TMPDIR=/path/to/isolated-tmp GUARD_TEST_FOCUS=operations bash tests/guard_test.sh
TMPDIR=/path/to/isolated-tmp GUARD_TEST_FOCUS=fail2ban bash tests/guard_test.sh
TMPDIR=/path/to/isolated-tmp GUARD_TEST_FOCUS=workflow bash tests/guard_test.sh
TMPDIR=/path/to/isolated-tmp GUARD_TEST_FOCUS=ssh_hardening bash tests/guard_test.sh
TMPDIR=/path/to/isolated-tmp python3 tests/ssh_live_test.py
TMPDIR=/path/to/isolated-tmp python3 tests/fail2ban_live_test.py
```

`ssh_live_test.py` 在独立 TMPDIR 中生成一次性测试密钥，临时 SSH 服务仅绑定 127.0.0.1；它使用生产代码的候选配置生成函数，验证真实 SSH 公钥登录、密码认证不再被提供、旧端口关闭、新端口可用及已有旧端口会话存活，结束时停止临时服务并清理测试密钥。它不覆盖生产 systemd 重载、防火墙规则变更、socket 迁移、系统重启或 SELinux Enforcing 内核行为。

`fail2ban_live_test.py` 需要测试环境已安装 Fail2ban 及 systemd Python 绑定；使用独立配置、数据库、套接字和仅写临时日志的封禁动作，调用生产配置更新、端口同步与启停函数，验证启用、重复启用、SSH 端口同步、重复停用不影响另一个 jail 的运行参数或封禁，并核对封禁恢复和动作端口。它不会调用宿主系统服务或防火墙命令，不代表新改动已通过宿主防火墙实测。
