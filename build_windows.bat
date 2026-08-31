@echo off
chcp 65001 >nul
echo 正在安装依赖...
pip install paramiko pyinstaller -q

echo 正在打包 Windows 可执行文件...
pyinstaller -F -w -n SSHTunnelManager ssh_tunnel_manager.py

if exist dist\SSHTunnelManager.exe (
    echo.
    echo ========================================
    echo 打包成功！
    echo 文件位置: dist\SSHTunnelManager.exe
    echo ========================================
) else (
    echo 打包失败，请检查错误信息
)
pause
