# -*- coding: utf-8 -*-
"""
SSH SOCKS5 代理管理器 (Windows / macOS 通用)
单文件，仅依赖 paramiko。打包: pyinstaller -F -w ssh_socks5_manager.py
"""
import json
import os
import socket
import struct
import threading
import base64
import tkinter as tk
from tkinter import ttk, messagebox

import paramiko

APP_NAME = "SSH SOCKS5 代理"
if os.name == "nt":
    CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "SSHSocks5Manager")
else:
    CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".ssh-socks5-manager")
os.makedirs(CONFIG_DIR, exist_ok=True)
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")


def enc(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def dec(s):
    try:
        return base64.b64decode(s.encode("ascii")).decode("utf-8")
    except Exception:
        return ""


# ---------------- SOCKS5 核心 ----------------
class Socks5Server(threading.Thread):
    """本地 SOCKS5 代理服务器，通过 SSH transport 转发所有请求"""

    def __init__(self, local_port, transport, on_error):
        super().__init__(daemon=True)
        self.local_port = local_port
        self.transport = transport
        self.on_error = on_error
        self._stop = threading.Event()
        self.sock = None

    def run(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", self.local_port))
            self.sock.listen(100)
            self.sock.settimeout(1.0)
        except Exception as e:
            self.on_error(f"SOCKS5 端口 {self.local_port} 监听失败: {e}")
            return
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        try:
            # SOCKS5 握手
            ver, nmethods = struct.unpack("!BB", client.recv(2))
            if ver != 5:
                client.close()
                return
            methods = client.recv(nmethods)
            # 无需认证
            client.sendall(struct.pack("!BB", 5, 0))

            # 请求
            ver, cmd, rsv, atyp = struct.unpack("!BBBB", client.recv(4))
            if ver != 5 or cmd != 1:  # 只支持 CONNECT
                client.sendall(struct.pack("!BBBBIH", 5, 7, 0, 1, 0, 0))
                client.close()
                return

            # 解析目标地址
            if atyp == 1:  # IPv4
                addr = socket.inet_ntoa(client.recv(4))
            elif atyp == 3:  # 域名
                addr_len = client.recv(1)[0]
                addr = client.recv(addr_len).decode()
            elif atyp == 4:  # IPv6
                addr = socket.inet_ntop(socket.AF_INET6, client.recv(16))
            else:
                client.close()
                return
            port = struct.unpack("!H", client.recv(2))[0]

            # 通过 SSH 隧道连接目标
            chan = self.transport.open_channel(
                "direct-tcpip",
                (addr, port),
                client.getpeername(),
            )

            # 成功响应
            client.sendall(struct.pack("!BBBBIH", 5, 0, 0, 1, 0, 0))

            # 双向转发
            def pump(src, dst):
                try:
                    while True:
                        data = src.recv(32768)
                        if not data:
                            break
                        dst.sendall(data)
                except Exception:
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:
                        pass

            threading.Thread(target=pump, args=(client, chan), daemon=True).start()
            threading.Thread(target=pump, args=(chan, client), daemon=True).start()

        except Exception:
            try:
                client.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass


class Socks5Connection:
    """SSH 连接 + SOCKS5 代理"""

    def __init__(self, profile, on_status):
        self.profile = profile
        self.on_status = on_status
        self.client = None
        self.server = None
        self.running = False
        self.error = ""

    def start(self):
        threading.Thread(target=self._start, daemon=True).start()

    def _start(self):
        try:
            self.on_status("连接中…")
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(
                hostname=self.profile["host"],
                port=int(self.profile["port"]),
                username=self.profile["user"],
                password=dec(self.profile.get("password", "")),
                timeout=10,
                banner_timeout=15,
                auth_timeout=15,
                allow_agent=False,
                look_for_keys=False,
            )
            c.get_transport().set_keepalive(15)
            self.client = c

            # 启动 SOCKS5
            local_port = int(self.profile.get("local_port", 1080))
            self.server = Socks5Server(
                local_port,
                c.get_transport(),
                lambda msg: self.on_status(f"失败: {msg}"),
            )
            self.server.start()

            # 确认启动成功
            import time
            time.sleep(0.2)
            if self.server.sock is None:
                raise RuntimeError(f"SOCKS5 端口 {local_port} 启动失败")

            self.running = True
            self.on_status(f"已连接 (127.0.0.1:{local_port})")
        except Exception as e:
            self.error = str(e)
            self.stop()
            self.on_status(f"失败: {e}")

    def stop(self):
        if self.server:
            self.server.stop()
            self.server = None
        try:
            if self.client:
                self.client.close()
        except Exception:
            pass
        self.client = None
        self.running = False


# ---------------- GUI ----------------
class ProfileDialog(tk.Toplevel):
    """新增/编辑配置弹窗"""

    def __init__(self, master, profile=None, on_save=None):
        super().__init__(master)
        self.title("SOCKS5 代理配置")
        self.resizable(False, False)
        self.on_save = on_save
        self.transient(master)
        self.grab_set()

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)

        def row(r, label, default="", show=None):
            ttk.Label(frm, text=label).grid(row=r, column=0, sticky="e", padx=4, pady=3)
            v = tk.StringVar(value=default)
            e = ttk.Entry(frm, textvariable=v, width=30, show=show)
            e.grid(row=r, column=1, padx=4, pady=3)
            return v

        p = profile or {}
        self.v_name = row(0, "名称:", p.get("name", ""))
        self.v_host = row(1, "SSH 地址:", p.get("host", ""))
        self.v_port = row(2, "SSH 端口:", str(p.get("port", 22)))
        self.v_user = row(3, "用户名:", p.get("user", ""))
        self.v_pass = row(4, "密码:", dec(p.get("password", "")), show="•")
        self.v_local_port = row(5, "本地 SOCKS5 端口:", str(p.get("local_port", 1080)))

        hint = ttk.Label(frm, text="浏览器代理设置: SOCKS5 127.0.0.1:1080", foreground="#888")
        hint.grid(row=6, column=1, sticky="w")

        btns = ttk.Frame(frm)
        btns.grid(row=7, column=0, columnspan=2, pady=(10, 0))
        ttk.Button(btns, text="保存", command=self._save).pack(side="left", padx=6)
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="left", padx=6)
        self.bind("<Return>", lambda e: self._save())

    def _save(self):
        name = self.v_name.get().strip() or self.v_host.get().strip()
        host = self.v_host.get().strip()
        user = self.v_user.get().strip()
        try:
            port = int(self.v_port.get().strip())
            local_port = int(self.v_local_port.get().strip())
        except ValueError:
            messagebox.showerror("错误", "端口必须是数字", parent=self)
            return
        if not host or not user:
            messagebox.showerror("错误", "请填写 SSH 地址和用户名", parent=self)
            return
        profile = {
            "name": name, "host": host, "port": port, "user": user,
            "password": enc(self.v_pass.get()), "local_port": local_port,
        }
        if self.on_save:
            self.on_save(profile)
        self.destroy()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("640x400")
        self.minsize(600, 350)

        self.profiles = self._load()
        self.conns = {}

        # 主容器
        main = ttk.Frame(self, padding=8)
        main.pack(fill="both", expand=True)

        # 顶部按钮
        top = ttk.Frame(main)
        top.pack(fill="x", pady=(0, 8))
        ttk.Button(top, text="＋ 新增代理", command=self.add_profile).pack(side="left")
        ttk.Button(top, text="清理本地端口", command=self.cleanup_port).pack(side="left", padx=(8, 0))

        # 表格
        cols = ("name", "addr", "local_port", "status")
        self.tree = ttk.Treeview(main, columns=cols, show="headings", height=10)
        self.tree.heading("name", text="名称")
        self.tree.heading("addr", text="SSH 服务器")
        self.tree.heading("local_port", text="本地 SOCKS5")
        self.tree.heading("status", text="状态")
        self.tree.column("name", width=100)
        self.tree.column("addr", width=220)
        self.tree.column("local_port", width=90)
        self.tree.column("status", width=120)
        self.tree.pack(fill="both", expand=True, pady=4)

        # 底部按钮 - 使用 grid 防止遮挡
        bar = ttk.Frame(main)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="启动", width=8, command=self.start_sel).grid(row=0, column=0, padx=2)
        ttk.Button(bar, text="停止", width=8, command=self.stop_sel).grid(row=0, column=1, padx=2)
        ttk.Button(bar, text="编辑", width=8, command=self.edit_sel).grid(row=0, column=2, padx=2)
        ttk.Button(bar, text="删除", width=8, command=self.del_sel).grid(row=0, column=3, padx=2)
        ttk.Button(bar, text="复制代理地址", width=12, command=self.copy_proxy).grid(row=0, column=4, padx=2)
        self.tree.bind("<Double-1>", lambda e: self.toggle_sel())

        # 底部提示
        hint = ttk.Label(main, text="启动后，浏览器代理: SOCKS5 主机 127.0.0.1 端口 1080", foreground="#666")
        hint.pack(pady=(8, 0))

        self._refresh()
        self.protocol("WM_DELETE_WINDOW", self._quit)

    def _load(self):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []

    def _save_file(self):
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(self.profiles, f, ensure_ascii=False, indent=2)

    def _refresh(self):
        self.tree.delete(*self.tree.get_children())
        for p in self.profiles:
            conn = self.conns.get(p["name"])
            status = f"已连接 :{p['local_port']}" if (conn and conn.running) else ("连接中…" if conn else "未连接")
            self.tree.insert("", "end", iid=p["name"],
                             values=(p["name"], f"{p['user']}@{p['host']}:{p['port']}", p["local_port"], status))

    def _set_status(self, name, text):
        def _do():
            if self.tree.exists(name):
                self.tree.set(name, "status", text[:50])
        self.after(0, _do)

    def _sel_name(self):
        sel = self.tree.selection()
        return sel[0] if sel else None

    def _profile(self, name):
        return next((p for p in self.profiles if p["name"] == name), None)

    def add_profile(self):
        def save(p):
            if any(x["name"] == p["name"] for x in self.profiles):
                messagebox.showerror("错误", "名称已存在")
                return
            self.profiles.append(p)
            self._save_file()
            self._refresh()
        ProfileDialog(self, on_save=save)

    def edit_sel(self):
        name = self._sel_name()
        if not name:
            return
        p = self._profile(name)
        if name in self.conns:
            messagebox.showinfo("提示", "请先停止该代理再编辑")
            return
        def save(np):
            self.profiles = [np if x["name"] == name else x for x in self.profiles]
            if np["name"] != name:
                self.tree.delete(name)
            self._save_file()
            self._refresh()
        ProfileDialog(self, profile=p, on_save=save)

    def del_sel(self):
        name = self._sel_name()
        if not name:
            return
        if not messagebox.askyesno("确认", f"删除代理「{name}」？"):
            return
        self._stop(name)
        self.profiles = [p for p in self.profiles if p["name"] != name]
        self._save_file()
        self._refresh()

    def start_sel(self):
        name = self._sel_name()
        if not name or name in self.conns:
            return
        p = self._profile(name)
        conn = Socks5Connection(p, lambda text, n=name: self._set_status(n, text))
        self.conns[name] = conn
        conn.start()
        self._set_status(name, "连接中…")

    def _stop(self, name):
        conn = self.conns.pop(name, None)
        if conn:
            conn.stop()
        self._set_status(name, "未连接")

    def stop_sel(self):
        name = self._sel_name()
        if name:
            self._stop(name)

    def toggle_sel(self):
        name = self._sel_name()
        if not name:
            return
        if name in self.conns:
            self._stop(name)
        else:
            self.start_sel()

    def _quit(self):
        for name in list(self.conns):
            self._stop(name)
        self.destroy()

    def cleanup_port(self):
        """清理本地 SOCKS5 端口占用"""
        import subprocess
        import sys
        
        # 获取当前选中的端口，默认 1080
        name = self._sel_name()
        port = 1080
        if name:
            p = self._profile(name)
            if p:
                port = int(p.get("local_port", 1080))
        
        try:
            if sys.platform == "win32":
                # Windows: 查找并杀掉占用端口的进程
                result = subprocess.run(
                    ["netstat", "-ano"],
                    capture_output=True, text=True
                )
                killed = []
                for line in result.stdout.splitlines():
                    if f":{port}" in line and "LISTENING" in line:
                        parts = line.split()
                        if len(parts) >= 5:
                            pid = parts[-1]
                            # 不杀自己
                            if pid != str(os.getpid()):
                                subprocess.run(["taskkill", "/F", "/PID", pid], 
                                             capture_output=True)
                                killed.append(pid)
                if killed:
                    messagebox.showinfo("完成", f"已清理端口 {port}，结束进程: {', '.join(killed)}")
                else:
                    messagebox.showinfo("提示", f"端口 {port} 未被占用或无法清理")
            else:
                # Mac/Linux: 使用 lsof
                result = subprocess.run(
                    ["lsof", "-ti", f":{port}"],
                    capture_output=True, text=True
                )
                if result.stdout.strip():
                    pids = result.stdout.strip().split()
                    for pid in pids:
                        if pid != str(os.getpid()):
                            subprocess.run(["kill", "-9", pid], capture_output=True)
                    messagebox.showinfo("完成", f"已清理端口 {port}，结束进程: {', '.join(pids)}")
                else:
                    messagebox.showinfo("提示", f"端口 {port} 未被占用")
        except Exception as e:
            messagebox.showerror("错误", f"清理失败: {e}")

    def copy_proxy(self):
        """复制代理地址到剪贴板"""
        name = self._sel_name()
        port = 1080
        if name:
            p = self._profile(name)
            if p:
                port = int(p.get("local_port", 1080))
        proxy = f"127.0.0.1:{port}"
        self.clipboard_clear()
        self.clipboard_append(proxy)
        self._set_status(name or "", f"已复制 {proxy}")


if __name__ == "__main__":
    App().mainloop()
