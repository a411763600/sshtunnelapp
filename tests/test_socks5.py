import socket
import sys
import threading
import time
import types
import unittest
from unittest import mock

# A headless Linux test runner may not have tkinter installed. The tests do not
# instantiate any GUI classes; Windows and macOS CI check the real tkinter.
try:
    import tkinter
except ModuleNotFoundError:
    tkinter = types.ModuleType('tkinter')
    tkinter.Tk = type('Tk', (), {})
    tkinter.Toplevel = type('Toplevel', (), {})
    tkinter.ttk = types.ModuleType('tkinter.ttk')
    tkinter.messagebox = types.ModuleType('tkinter.messagebox')
    sys.modules['tkinter'] = tkinter

# Importing the app should not create user configuration during tests.
with mock.patch('os.makedirs'):
    import ssh_socks5_manager as app


def wait_for(predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


class FakeTransport:
    def set_keepalive(self, seconds):
        pass


class FakeClient:
    def __init__(self):
        self.transport = FakeTransport()
        self.closed = False

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        pass

    def get_transport(self):
        return self.transport

    def close(self):
        self.closed = True


class ConnectionTests(unittest.TestCase):
    def profile(self, port):
        return {'host': 'example.invalid', 'port': 22, 'user': 'test', 'local_port': port}

    def test_occupied_port_reports_failure_not_connected(self):
        occupied = socket.socket()
        self.addCleanup(occupied.close)
        occupied.bind(('127.0.0.1', 0))
        occupied.listen()
        client = FakeClient()
        status = []
        conn = app.Socks5Connection(self.profile(occupied.getsockname()[1]), status.append)
        self.addCleanup(conn.stop)
        with mock.patch.object(app.paramiko, 'SSHClient', return_value=client):
            conn._start()
        self.assertFalse(conn.running)
        self.assertTrue(any(s.startswith('失败:') for s in status), status)
        self.assertFalse(any(s.startswith('已连接') for s in status), status)
        self.assertTrue(client.closed)

    def test_stop_during_connection_does_not_start_proxy(self):
        entered = threading.Event()
        resume = threading.Event()
        client = FakeClient()
        def slow_connect(**kwargs):
            entered.set()
            resume.wait(3)
        client.connect = slow_connect
        status = []
        conn = app.Socks5Connection(self.profile(0), status.append)
        self.addCleanup(conn.stop)
        with mock.patch.object(app.paramiko, 'SSHClient', return_value=client):
            worker = threading.Thread(target=conn._start)
            worker.start()
            self.assertTrue(entered.wait(2))
            conn.stop()
            resume.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(conn.running)
        self.assertTrue(client.closed)
        self.assertFalse(any(s.startswith('已连接') for s in status), status)

    def test_stop_releases_port_immediately(self):
        server = app.Socks5Server(0, FakeTransport(), lambda msg: None)
        server.start()
        self.assertTrue(server.ready.wait(3))
        self.assertIsNone(server.error)
        port = server.sock.getsockname()[1]
        server.stop()
        replacement = socket.socket()
        self.addCleanup(replacement.close)
        replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        replacement.bind(('127.0.0.1', port))
        replacement.listen()

    def test_successful_start_and_repeated_stop(self):
        client = FakeClient()
        status = []
        conn = app.Socks5Connection(self.profile(0), status.append)
        self.addCleanup(conn.stop)
        with mock.patch.object(app.paramiko, 'SSHClient', return_value=client):
            conn._start()
        self.assertTrue(conn.running, status)
        self.assertTrue(any(s.startswith('已连接') for s in status), status)
        conn.stop()
        conn.stop()
        self.assertFalse(conn.running)
        self.assertTrue(client.closed)


class GuiStatusTests(unittest.TestCase):
    def test_failed_connection_can_be_retried_and_old_status_is_ignored(self):
        queued = []
        tree = mock.Mock()
        tree.exists.return_value = True
        ui = types.SimpleNamespace(
            conns={}, tree=tree, _sel_name=lambda: 'profile',
            _profile=lambda name: {}, _set_status=lambda name, text: None,
            after=lambda delay, callback: queued.append(callback),
        )
        created = []

        class FakeConnection:
            def __init__(self, profile, on_status):
                self.on_status = on_status
                created.append(self)

            def start(self):
                pass

        with mock.patch.object(app, 'Socks5Connection', FakeConnection):
            app.App.start_sel(ui)
            created[0].on_status('失败: error')
            queued.pop(0)()
            self.assertNotIn('profile', ui.conns)
            app.App.start_sel(ui)
            created[0].on_status('已连接 (过期)')
            queued.pop(0)()
            self.assertIs(ui.conns['profile'], created[1])
            self.assertEqual(tree.set.call_count, 1)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.peer, client = socket.socketpair()
        self.peer.settimeout(2)
        self.addCleanup(self.peer.close)
        self.client = client
        self.addCleanup(client.close)
        self.remote, channel = socket.socketpair()
        self.remote.settimeout(2)
        self.addCleanup(self.remote.close)
        self.addCleanup(channel.close)
        self.transport = mock.Mock()
        self.transport.open_channel.return_value = channel
        self.server = app.Socks5Server(0, self.transport, lambda msg: None)
        self.worker = threading.Thread(target=self.server._handle, args=(client,), daemon=True)
        self.worker.start()

    def send_fragments(self, data):
        for byte in data:
            self.peer.sendall(bytes([byte]))
            time.sleep(0.01)

    def test_fragmented_handshake_request_and_data(self):
        self.send_fragments(b'\x05\x01\x00')
        self.assertEqual(self.peer.recv(2), b'\x05\x00')
        self.send_fragments(b'\x05\x01\x00\x03\x0bexample.com\x01\xbb')
        self.assertEqual(self.peer.recv(10), b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        self.transport.open_channel.assert_called_once()
        self.assertEqual(self.transport.open_channel.call_args.args[1], ('example.com', 443))
        self.peer.sendall(b'hello')
        self.assertEqual(self.remote.recv(5), b'hello')
        self.remote.sendall(b'world')
        self.assertEqual(self.peer.recv(5), b'world')

    def test_rejects_clients_that_do_not_offer_no_auth(self):
        self.peer.sendall(b'\x05\x01\x02')
        self.assertEqual(self.peer.recv(2), b'\x05\xff')
        self.transport.open_channel.assert_not_called()

    def test_rejects_unsupported_command(self):
        self.peer.sendall(b'\x05\x01\x00')
        self.assertEqual(self.peer.recv(2), b'\x05\x00')
        self.peer.sendall(b'\x05\x02\x00\x01')
        self.assertEqual(self.peer.recv(10)[1], 7)
        self.transport.open_channel.assert_not_called()


class RealSSHIntegrationTests(unittest.TestCase):
    def test_proxy_through_real_local_ssh_transport(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(10)
        self.addCleanup(listener.close)
        host_key = app.paramiko.RSAKey.generate(2048)
        finished = threading.Event()
        destination = []
        errors = []

        class TestSSHServer(app.paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                if (username, password) == ('test', 'example'):
                    return app.paramiko.AUTH_SUCCESSFUL
                return app.paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return 'password'

            def check_channel_direct_tcpip_request(self, chanid, origin, target):
                destination.append(target)
                return app.paramiko.OPEN_SUCCEEDED

        def ssh_server():
            transport = None
            try:
                peer, _ = listener.accept()
                transport = app.paramiko.Transport(peer)
                transport.add_server_key(host_key)
                transport.start_server(server=TestSSHServer())
                channel = transport.accept(10)
                if channel is None:
                    raise RuntimeError('SSH channel was not opened')
                payload = channel.recv(64)
                channel.sendall(payload.upper())
                channel.close()
            except Exception as exc:
                errors.append(exc)
            finally:
                if transport:
                    transport.close()
                finished.set()

        thread = threading.Thread(target=ssh_server, daemon=True)
        thread.start()
        statuses = []
        profile = {'host': '127.0.0.1', 'port': listener.getsockname()[1],
                   'user': 'test', 'password': app.enc('example'), 'local_port': 0}
        conn = app.Socks5Connection(profile, statuses.append)
        self.addCleanup(conn.stop)
        conn._start()
        self.assertTrue(conn.running, statuses)
        sock = socket.create_connection(('127.0.0.1', conn.server.sock.getsockname()[1]), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b'\x05\x01\x00')
        self.assertEqual(sock.recv(2), b'\x05\x00')
        sock.sendall(b'\x05\x01\x00\x03\x0bexample.com\x01\xbb')
        self.assertEqual(sock.recv(10), b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        sock.sendall(b'ssh tunnel works')
        self.assertEqual(sock.recv(64), b'SSH TUNNEL WORKS')
        self.assertTrue(finished.wait(5))
        self.assertEqual(errors, [])
        self.assertEqual(destination, [('example.com', 443)])


if __name__ == '__main__':
    unittest.main()
