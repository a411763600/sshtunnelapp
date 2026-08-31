#!/bin/bash
echo "正在安装依赖..."
pip3 install paramiko pyinstaller -q

echo "正在打包 macOS 应用..."
pyinstaller -F -w -n SSHTunnelManager ssh_tunnel_manager.py

if [ -d "dist/SSHTunnelManager.app" ]; then
    echo ""
    echo "========================================"
    echo "打包成功！"
    echo "文件位置: dist/SSHTunnelManager.app"
    echo "========================================"
else
    echo "打包失败，请检查错误信息"
fi
