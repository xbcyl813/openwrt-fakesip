[中文说明] | [English](./README_EN.md)

FakeSIP — OpenWrt UDP 流量伪装插件

基于 nftables（fw4）与 NFQUEUE 的 OpenWrt UDP 流量伪装服务，配套提供 LuCI JavaScript 管理界面。

🧩 架构拆解：后端引擎 + 前端面板

fakesip（后端核心包） 编译并运行 C 守护进程，提供 procd 进程托管、参数校验、24 小时轻量日志裁剪，以及接口 ifup 与防火墙 reload 联动。

luci-app-fakesip（LuCI 前端包） 提供 LuCI JavaScript 配置视图、菜单与 ACL 权限定义、rpcd 状态与日志接口，以及简体中文（zh_Hans）本地化翻译。

🚀 核心亮点功能

•	协议与方向控制：支持双栈（IPv4 + IPv6）、仅 IPv4 或仅 IPv6 模式，并可按需选择双向、仅出站或仅入站 UDP 处理。

•	伪装负载模式：支持内置与用户维护的 SIP URI 列表伪装（可随时增删条目），同时支持自定义二进制负载文件。

•	高级参数与掩码校验：支持调整队列号、发包重复次数、固定 TTL、跳数估算开关及动态 TTL 百分比；fwmask 提供按位掩码校验与“一键对齐 fwmark”功能，降低配置出错概率。

•	24 小时轻量日志（默认关闭）：日志功能默认关闭；开启后写入 /tmp/fakesip.log 并仅保留最近 24 小时记录，支持界面刷新与清空。

•	上游源码修复：已合入 IPv6 UDP 长度与字节序处理、ip6tables 规则匹配、重复 nft 调用清理、自定义负载长度读取以及 E_INFO 宏安全封装等修复。

📁 目录与文件结构

•	fakesip/：包含 Makefile、src/（源码与构建 Makefile）以及 files/（默认 UCI 配置、procd 启动脚本、接口热插拔与防火墙联动脚本）。

•	luci-app-fakesip/：包含 Makefile、po/zh_Hans/ 翻译文件，以及 root/ 目录下按目标路径组织的 LuCI JS 视图、menu.d、acl.d 与 rpcd 脚本。

🛠️ 编译与使用说明

•	GitHub Actions 构建：支持通过工作流结合 OpenWrt SDK 编译生成安装包，兼容手动触发与标签发布流程。

•	状态核查顺序：启用服务后，建议先查看顶部运行状态与 nft 表生效情况，再根据实际网络环境调整接口与高级参数。

