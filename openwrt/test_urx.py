#!/usr/bin/env python3
"""End-to-end test: real sing-box, fake URnetwork API, fake HTTPS CONNECT exits.

Needs sing-box (SINGBOX_BIN or PATH) and openssl. Never touches the internet.
"""
import json
import os
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="urx-test-")
os.environ.update(URX_CONF_DIR=TMP + "/etc", URX_RUN_DIR=TMP + "/run")
for name in list(os.environ):
    if name.lower().endswith("_proxy"):
        del os.environ[name]
sys.path.insert(0, HERE)
import urx  # noqa: E402

SINGBOX = os.environ.get("SINGBOX_BIN") or shutil.which("sing-box")

# provider -> (egress ip, fraud score, datacenter)
PROVIDERS = {"dc": ("1.1.1.1", 0, True), "dirty": ("2.2.2.2", 80, False),
             "good": ("3.3.3.3", 3, False), "spare": ("4.4.4.4", 5, False)}
dead, proxies, removed = set(), {}, []
live = {"provider": None}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/network/proxies":
            return self.reply({"clients": [{"client_id": k, "description": urx.TAG} for k in proxies]
                               + [{"client_id": "someone-elses", "description": "phone"}]})
        if self.path == "/ipify":
            return self.reply({"ip": PROVIDERS[live["provider"]][0]})
        if self.path == "/ippure":
            return self.reply({"fraudScore": PROVIDERS[live["provider"]][1], "isResidential": True})
        ip = self.path.rsplit("/", 1)[1]
        dc = next(v[2] for v in PROVIDERS.values() if v[0] == ip)
        self.reply({"status": "success", "countryCode": "US", "isp": "Test ISP", "hosting": dc, "proxy": False})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("locations"):
            return self.reply({"locations": [{"location_id": "us", "location_type": "country", "country_code": "us"}]})
        if self.path.endswith("find-providers2"):
            return self.reply({"providers": [{"client_id": p} for p in PROVIDERS]})
        if self.path.endswith("remove-client"):
            removed.append(body["client_id"])
            proxies.pop(body["client_id"], None)
            return self.reply({})
        if proxies:  # free plan
            return self.reply({"error": {"message": "limit of 1 active proxy"}})
        provider = body["proxy_config"]["initial_device_state"]["location"]["connect_location_id"]["client_id"]
        live["provider"] = provider
        proxies["px-" + provider] = provider
        self.reply({"client_id": "px-" + provider, "proxy_config_result": {
            "auth_token": "TOKEN", "proxy_host": "exit.test", "https_proxy_port": EXIT_PORT}})


def pipe(a, b):
    try:
        while True:
            for s in select.select([a, b], [], [], 10)[0] or [None]:
                if s is None:
                    return
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
                while s is a and a.pending():
                    b.sendall(a.recv(65536))
    except OSError:
        pass
    finally:
        a.close()
        b.close()


def exit_proxy(listener, ctx):
    while True:
        raw, _ = listener.accept()

        def handle(raw=raw):
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    head += chunk
                if live["provider"] in dead:
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    return conn.close()
                host, port = head.split()[1].decode().rsplit(":", 1)
                up = socket.create_connection((host, int(port)))
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                pipe(conn, up)
            except OSError:
                pass
        threading.Thread(target=handle, daemon=True).start()


def main():
    global EXIT_PORT
    if not SINGBOX:
        sys.exit("set SINGBOX_BIN")
    cert, key = TMP + "/cert.pem", TMP + "/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=token.exit.test", "-addext", "subjectAltName=DNS:token.exit.test",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))
    EXIT_PORT = listener.getsockname()[1]
    threading.Thread(target=exit_proxy, args=(listener, ctx), daemon=True).start()
    web = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{web.server_port}"

    urx.write_json(urx.CONFIG, {
        "api_key": "k", "ss_password": "secret", "singbox": SINGBOX, "create_gap": 0,
        "ss_port": free_port(), "test_port": free_port(), "api": base, "ipify": base + "/ipify",
        "ippure": base + "/ippure", "ipapi": base + "/ipapi/{ip}",
        "exit_ca": cert, "exit_server": "127.0.0.1"})
    cfg = urx.load_config()

    # A client that speaks to the daemon's Shadowsocks node, as Open-Box would.
    client_port = free_port()
    urx.write_json(TMP + "/client.json", {
        "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": client_port}],
        "outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": cfg["ss_port"],
                       "method": "aes-128-gcm", "password": "secret"}]})
    client = subprocess.Popen([SINGBOX, "run", "-c", TMP + "/client.json"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def openbox_works():
        try:
            urx.fetch(base + "/ipify", proxy=f"http://127.0.0.1:{client_port}", timeout=5)
            return True
        except Exception:
            return False

    daemon = urx.Daemon(cfg)
    try:
        time.sleep(0.5)
        daemon.core.apply(None, serve=False)
        assert not openbox_works(), "must block before any exit is chosen"

        assert daemon.acquire()
        assert daemon.state["upstream"]["provider_id"] == "good", "datacenter and dirty exits skipped"
        assert openbox_works(), "node must carry traffic"
        assert "someone-elses" not in removed

        daemon.core.apply(daemon.state["upstream"], serve=False)
        assert not openbox_works(), "a candidate under test must not carry user traffic"
        daemon.core.apply(daemon.state["upstream"], serve=True)

        restarted = urx.Daemon(cfg)
        daemon.core.stop()
        daemon = restarted
        daemon.core.apply(None, serve=False)
        PROVIDERS["good"] = ("3.3.3.3", 80, False)  # temporarily fails the gate
        assert not daemon.resume() and not openbox_works()
        PROVIDERS["good"] = ("3.3.3.3", 3, False)
        daemon.check()
        assert openbox_works(), "recovers a saved exit instead of staying blocked"
        daemon.core.apply(None, serve=False)
        assert daemon.resume(), "restart reuses the saved exit"

        dead.add("good")
        for _ in range(cfg["fail_threshold"]):
            daemon.check()
        assert daemon.state["upstream"]["provider_id"] == "spare", "dead exit replaced"
        assert openbox_works()

        dead.add("spare")
        for _ in range(cfg["fail_threshold"]):
            wait = daemon.check()
        assert wait == cfg["retry_min"] and "upstream" not in daemon.state
        assert not openbox_works(), "no clean exit: stay blocked"
        assert not proxies, "no proxy left behind"
        print("PASS")
    finally:
        daemon.core.stop()
        client.terminate()
        web.shutdown()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
