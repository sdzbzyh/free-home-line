# 在 OpenWrt 上自动给 Open-Box 提供 URnetwork 出口

```
终端 → Open-Box → 127.0.0.1:18388（本服务的固定节点）→ URnetwork 住宅出口
```

服务自己挑出口、巡检、掉线后更换。节点地址和密码固定，Open-Box 不需要跟着改。
不需要 Docker、PaaS 或另一台电脑。

## 安装（路由器 SSH，root）

```sh
cd /tmp
curl -fsSL https://raw.githubusercontent.com/sdzbzyh/free-home-line/arena/8b2969a4-free-home-line/openwrt/install.sh -o urx-install.sh
sh urx-install.sh
```

按提示输入 API key（在 ur.io 账号里生成）和国家代码。安装脚本会打印一条 `ss://` 链接。
仓库是私有的话，上面的链接访问不到：把 `openwrt/` 目录用 `scp -O -r` 传到路由器，执行 `sh install.sh`。

## 在 Open-Box 里设置（只做一次）

1. 订阅管理 → 用“节点”方式添加那条 `ss://` 链接。
2. 出站节点 → 新建手动选择组 `住宅`，只放这个节点。
3. 目标分流 → 把需要住宅 IP 的服务指向 `住宅`。
4. 这个节点不要开节点评分（下载测速会消耗志愿者的带宽）。“屏蔽 QUIC”保持开启。
5. 兜底“其他”不要指向 `住宅`。本服务连接出口的流量也可能被 Open-Box 接管，指回自己会形成环路。
   如果必须指向它，先加一条前置自定义分流：`status` 里显示的 `proxy_host` 域名后缀 → 直连。

## 日常

```sh
python3 /usr/lib/urx/urx.py status   # 当前出口
logread -e urx                       # 日志
sh urx-install.sh uninstall          # 卸载并释放代理
```

配置在 `/etc/urx/config.json`，改后执行 `/etc/init.d/urx restart`。常用项：

| 键 | 默认 | 说明 |
|---|---|---|
| `country` | `US` | 出口国家 |
| `max_fraud_score` | `10` | IPPure 分数上限 |
| `require_residential` | `true` | 要求 IPPure 判定为住宅 |
| `check_interval` | `120` | 巡检间隔（秒） |

固件升级（sysupgrade）保留 `/etc/urx/`，但 Python 和本服务要重新运行安装脚本。

## 行为与限制

- **阻断优先**：没有通过检查的出口时，节点拒绝所有连接，配置里没有直连出口。
  Open-Box 的节点组遇到节点失败时会不会改走别处，取决于 Open-Box，请只放这一个节点并实测。
- **只有 TCP**，UDP 不支持。
- 检查项是 ip-api 和 IPPure，查不到按不合格处理。没有 Scamalytics、IP2Location 和测速：选第一个合格的出口，不保证最快。
- 免费账号同时只能有 1 个代理（官方 API 说明）。账号里另有代理时本服务无法创建，且不会删除别人的代理。
- 换出口时会中断几十秒到几分钟。找不到合格出口时按 15 分钟起、最长 2 小时的间隔重试。
- 切换出口会改变 IP，已登录的网站可能要求重新验证。

## 测试

`test_urx.py` 用真实 sing-box 1.14.10、模拟的 URnetwork API 和模拟出口做端到端测试：

```sh
SINGBOX_BIN=/path/to/sing-box python3 openwrt/test_urx.py
```

尚未在真实 OpenWrt、Open-Box 和 URnetwork 账号上验证。
