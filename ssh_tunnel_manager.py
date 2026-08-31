# -*- coding: utf-8 -*-
"""
简易 SSH 隧道管理器 (Windows / macOS 通用)
单文件，仅依赖 paramiko。打包: pyinstaller -F -w ssh_tunnel_manager.py
"""
import json
import os
import socket
import threading
import base64
import tkinter as tk
from tkinter import ttk, messagebox

import paramiko

APP_NAME = "SSH 隧道管理器"
if os.name == "nt":
    CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "SSHTunnelManager")
else:
    CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".ssh-tunnel-manager")
os.makedirs(CONFIG_DIR, exist_ok=True)
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")


def enc(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def dec(s):
    try:
        return base64.b64decode(s.encode("ascii")).decode("utf-8")
    except Exception:
        return ""


# ---------------- 隧道核心 ----------------
class ForwardServer(threading.Thread):
    """本地端口监听，把连接通过 SSH transport 转发到 remote_host:remote_port"""

    def __init__(self, local_port, remote_host, remote_port, transport, on_error):
        super().__init__(daemon=True)
        self.local_port = local_port
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.transport = transport
        self.on_error = on_error
        self._stop = threading.Event()
        self.sock = None

    def run(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", self.local_port))
            self.sock.listen(50)
            self.sock.settimeout(1.0)
        except Exception as e:
            self.on_error(f"本地端口 {self.local_port} 监听失败: {e}")
            return
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                chan = self.transport.open_channel(
                    "direct-tcpip",
                    (self.remote_host, self.remote_port),
                    client.getpeername(),
                )
            except Exception:
                client.close()
                continue
            threading.Thread(target=self._pipe, args=(client, chan), daemon=True).start()

    def _pipe(self, client, chan):
        def a2b(src, dst):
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

        threading.Thread(target=a2b, args=(client, chan), daemon=True).start()
        threading.Thread(target=a2b, args=(chan, client), daemon=True).start()

    def stop(self):
        self._stop.set()
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass


class TunnelConnection:
    """一个 SSH 连接 + 它的所有转发"""

    def __init__(self, profile, on_status):
        self.profile = profile
        self.on_status = on_status
        self.client = None
        self.servers = []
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
            for t in self.profile["tunnels"]:
                srv = ForwardServer(
                    int(t["local_port"]), t["remote_host"], int(t["remote_port"]),
                    c.get_transport(), lambda msg: None,
                )
                srv.start()
                # 确认监听成功
                err_holder = []
                def _cb(msg, h=err_holder):
                    h.append(msg)
                srv.on_error = _cb
                srv.sock_ready_wait = True
                import time
                time.sleep(0.15)
                if err_holder:
                    raise RuntimeError(err_holder[0])
                self.servers.append(srv)
            self.running = True
            self.on_status("已连接")
        except Exception as e:
            self.error = str(e)
            self.stop()
            self.on_status(f"失败: {e}")

    def stop(self):
        for s in self.servers:
            s.stop()
        self.servers = []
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
        self.title("隧道配置")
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

        ttk.Label(frm, text="转发规则 (每行一条):").grid(row=5, column=0, sticky="ne", padx=4, pady=3)
        self.txt = tk.Text(frm, width=32, height=5, font=("Consolas", 10))
        self.txt.grid(row=5, column=1, padx=4, pady=3)
        hint = ttk.Label(frm, text="格式: 本地端口:远程主机:远程端口\n例: 3306:192.168.1.10:3306", foreground="#888")
        hint.grid(row=6, column=1, sticky="w")
        if p.get("tunnels"):
            self.txt.insert("1.0", "\n".join(
                f"{t['local_port']}:{t['remote_host']}:{t['remote_port']}" for t in p["tunnels"]))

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
        except ValueError:
            messagebox.showerror("错误", "SSH 端口必须是数字", parent=self)
            return
        if not host or not user:
            messagebox.showerror("错误", "请填写 SSH 地址和用户名", parent=self)
            return
        tunnels = []
        for line in self.txt.get("1.0", "end").strip().splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(":")
            if len(parts) != 3:
                messagebox.showerror("错误", f"转发规则格式错误: {line}", parent=self)
                return
            try:
                tunnels.append({
                    "local_port": int(parts[0]),
                    "remote_host": parts[1].strip(),
                    "remote_port": int(parts[2]),
                })
            except ValueError:
                messagebox.showerror("错误", f"端口必须是数字: {line}", parent=self)
                return
        if not tunnels:
            messagebox.showerror("错误", "至少填写一条转发规则", parent=self)
            return
        profile = {
            "name": name, "host": host, "port": port, "user": user,
            "password": enc(self.v_pass.get()), "tunnels": tunnels,
        }
        if self.on_save:
            self.on_save(profile)
        self.destroy()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("620x360")
        self.minsize(560, 300)

        self.profiles = self._load()
        self.conns = {}  # name -> TunnelConnection

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="＋ 新增隧道", command=self.add_profile).pack(side="left")

        cols = ("name", "addr", "tunnels", "status")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=12)
        self.tree.heading("name", text="名称")
        self.tree.heading("addr", text="SSH 服务器")
        self.tree.heading("tunnels", text="转发 (本地→远程)")
        self.tree.heading("status", text="状态")
        self.tree.column("name", width=110)
        self.tree.column("addr", width=180)
        self.tree.column("tunnels", width=220)
        self.tree.column("status", width=90)
        self.tree.pack(fill="both", expand=True, padx=8, pady=4)

        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="启动", command=self.start_sel).pack(side="left", padx=4)
        ttk.Button(bar, text="停止", command=self.stop_sel).pack(side="left", padx=4)
        ttk.Button(bar, text="编辑", command=self.edit_sel).pack(side="left", padx=4)
        ttk.Button(bar, text="删除", command=self.del_sel).pack(side="left", padx=4)
        self.tree.bind("<Double-1>", lambda e: self.toggle_sel())

        self._refresh()
        self.protocol("WM_DELETE_WINDOW", self._quit)

    # ---- 数据 ----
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
            status = "已连接" if (conn and conn.running) else ("连接中…" if conn else "未连接")
            tunnels = ", ".join(f"{t['local_port']}→{t['remote_host']}:{t['remote_port']}" for t in p["tunnels"])
            self.tree.insert("", "end", iid=p["name"],
                             values=(p["name"], f"{p['user']}@{p['host']}:{p['port']}", tunnels, status))

    def _set_status(self, name, text):
        def _do():
            if self.tree.exists(name):
                self.tree.set(name, "status", text[:40])
        self.after(0, _do)

    def _sel_name(self):
        sel = self.tree.selection()
        return sel[0] if sel else None

    def _profile(self, name):
        return next((p for p in self.profiles if p["name"] == name), None)

    # ---- 操作 ----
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
            messagebox.showinfo("提示", "请先停止该隧道再编辑")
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
        if not messagebox.askyesno("确认", f"删除隧道「{name}」？"):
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
        conn = TunnelConnection(p, lambda text, n=name: self._set_status(n, text))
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


if __name__ == "__main__":
    App().mainloop()
