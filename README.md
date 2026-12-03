# SSH SOCKS5 代理管理器

## 下载和使用

从 Releases 下载当前版本：Windows 下载 `SSHSOCKS5Manager.exe`，双击运行；Intel Mac 下载 `SSHSOCKS5Manager-macOS-Intel.zip`，解压后运行应用。无需另行安装 Python。macOS 包未经过 Apple 公证，首次打开可能需要在「系统设置 → 隐私与安全性」中允许打开；Windows 可能显示 SmartScreen 提示。

新增代理时填写 SSH 地址、端口、用户名、密码和本地 SOCKS5 端口。启动后在浏览器或其他应用中配置 SOCKS5 代理 `127.0.0.1:端口`，域名需要通过代理解析时使用客户端的远程 DNS / SOCKS5 hostname 选项。

**安全提示：**密码仅经过 Base64 编码，不能防止本机用户读取；程序自动接受 SSH 服务器主机密钥，不校验服务器身份。请只在可信环境使用，不要在不可信网络连接敏感服务器。

当前 Actions 构建 `ssh_socks5_manager.py`；下面的旧版说明针对独立的固定端口转发程序 `ssh_tunnel_manager.py`，并非当前发布的 SOCKS5 应用。

# 旧版 SSH 隧道管理器

给普通同事用的极简 SSH 端口转发工具。Windows / macOS 通用，单个可执行文件，双击即用。

## 功能

- 弹窗填写：SSH 地址、端口、用户名、密码
- 转发规则每行一条：`本地端口:远程主机:远程端口`（例 `3306:192.168.1.10:3306`）
- 列表管理多条隧道：启动 / 停止 / 编辑 / 删除，双击行可快速启停
- 配置保存在本地（Windows: `%APPDATA%\SSHTunnelManager\config.json`；macOS: `~/.ssh-tunnel-manager/config.json`），密码仅 base64 混淆存储

## 打包成可执行文件（交给同事）

依赖：Python 3.9+

```bash
pip install paramiko pyinstaller
```

Windows 上打包（产出 `dist\SSHTunnelManager.exe`，单文件无窗口黑框）：

```bat
pyinstaller -F -w -n SSHTunnelManager ssh_tunnel_manager.py
```

macOS 上打包（产出 `dist/SSHTunnelManager.app`）：

```bash
pyinstaller -F -w -n SSHTunnelManager ssh_tunnel_manager.py
# -w 在 mac 上自动生成 .app；如需命令行版去掉 -w
```

注意：exe 要在 Windows 机器上打包，.app 要在 mac 上打包，不能跨平台产出。可以用 GitHub Actions 之类的 CI 各跑一份。

## 直接运行（开发者）

```bash
pip install paramiko
python ssh_tunnel_manager.py
```

## 使用示例

同事要访问内网 192.168.1.10 的 MySQL(3306)：

1. 新增隧道 → 填跳板机 SSH 信息
2. 转发规则写 `3306:192.168.1.10:3306`
3. 点「启动」，本地连 `127.0.0.1:3306` 即可
