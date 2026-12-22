#!/usr/bin/env python3
"""urx: keep one clean URnetwork exit available behind a fixed local node.

Open-Box -> 127.0.0.1 Shadowsocks (sing-box) -> HTTPS CONNECT -> URnetwork exit

The daemon picks an exit, gates it, watches it and replaces it. Until an exit has
passed every gate, the Shadowsocks inbound rejects everything (fail closed):
there is never a fallback to a direct connection. Standard library only.

Usage: urx.py run | link | status | release | check-config
"""
import base64
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

CONF_DIR = os.environ.get("URX_CONF_DIR", "/etc/urx")
RUN_DIR = os.environ.get("URX_RUN_DIR", "/var/run/urx")
CONFIG = os.path.join(CONF_DIR, "config.json")
STATE = os.path.join(CONF_DIR, "state.json")
STATUS = os.path.join(RUN_DIR, "status.json")
CORE_CONFIG = os.path.join(RUN_DIR, "sing-box.json")
CORE_LOG = os.path.join(RUN_DIR, "sing-box.log")
TAG = "urx-openwrt"  # description of the proxies we create; only these are removed

DEFAULTS = {
    "country": "US",
    "max_fraud_score": 10,
    "require_residential": True,
    "listen": "127.0.0.1",
    "ss_port": 18388,
    "test_port": 18389,
    "singbox": "/usr/lib/urx/urx-core",
    "check_interval": 120,
    "fail_threshold": 3,
    "max_candidates": 30,
    "create_gap": 13,  # free plan: at most 5 new proxies a minute
    "retry_min": 900,
    "retry_max": 7200,
    "api": "https://api.bringyour.com",
    "ipify": "https://api.ipify.org?format=json",
    "ippure": "https://my.ippure.com/v1/info",
    "ipapi": "http://ip-api.com/json/{ip}?fields=status,countryCode,isp,proxy,hosting",
}


def log(msg):
    print(msg, flush=True)


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    """Atomic, mode 600: these files hold credentials."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def load_config():
    cfg = dict(DEFAULTS)
    cfg.update(read_json(CONFIG, {}))
    for key in ("api_key", "ss_password"):
        if not cfg.get(key):
            sys.exit(f"{CONFIG}: missing {key}")
    cfg["country"] = cfg["country"].upper()
    return cfg


def fetch(url, proxy=None, body=None, headers=None, timeout=30):
    """Return decoded JSON. proxy=None means direct, ignoring *_proxy variables."""
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"User-Agent": "urx/1", "Content-Type": "application/json",
                                          **(headers or {})})
    with urllib.request.build_opener(handler).open(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


class ApiError(Exception):
    pass


class Api:
    def __init__(self, cfg):
        self.base = cfg["api"]
        self.auth = {"Authorization": "Bearer " + cfg["api_key"]}

    def call(self, path, body=None):
        try:
            res = fetch(self.base + path, body=body, headers=self.auth)
        except urllib.error.HTTPError as e:
            raise ApiError(f"{path}: HTTP {e.code}") from None
        except (OSError, ValueError) as e:
            raise ApiError(f"{path}: {e}") from None
        err = res.get("error")  # the API reports most failures with HTTP 200
        if err:
            raise ApiError(f"{path}: {err.get('message', 'error')}")
        return res

    def candidates(self, country):
        """Provider ids in a country, city pools first (country pools skew datacenter)."""
        locations = self.call("/network/find-provider-locations", {"query": ""}).get("locations") or []
        mine = [l for l in locations if (l.get("country_code") or "").upper() == country]
        cities = sorted((l for l in mine if l.get("location_type") == "city"),
                        key=lambda l: -(l.get("provider_count") or 0))[:20]
        pools = cities + [l for l in mine if l.get("location_type") == "country"]
        if not pools:
            raise ApiError(f"no provider location for country {country}")
        seen = set()
        for loc in pools:
            res = self.call("/network/find-providers2",
                            {"specs": [{"location_id": loc["location_id"]}], "count": 10})
            for p in res.get("providers") or []:
                pid = p.get("client_id")
                if pid and pid not in seen and not p.get("reputation_failed_names"):
                    seen.add(pid)
                    yield pid

    def create(self, provider_id):
        res = self.call("/network/auth-client", {
            "description": TAG,
            "proxy_config": {"initial_device_state": {
                "location": {"connect_location_id": {"client_id": provider_id}}}}})
        pc = res.get("proxy_config_result") or {}
        if not (res.get("client_id") and pc.get("auth_token") and pc.get("proxy_host")):
            raise ApiError("auth-client: incomplete proxy result")
        # A TLS client may carry the token as a subdomain instead of a password.
        return {"proxy_id": res["client_id"], "provider_id": provider_id,
                "host": f"{pc['auth_token'].lower()}.{pc['proxy_host']}",
                "port": pc["https_proxy_port"]}

    def remove(self, proxy_id):
        self.call("/network/remove-client", {"client_id": proxy_id})

    def release(self, known_id=None):
        """Remove our proxies, including ones orphaned by a crash. Never others."""
        ids = {c.get("client_id") for c in self.call("/network/proxies").get("clients") or []
               if c.get("description") == TAG or c.get("client_id") == known_id}
        for pid in filter(None, ids):
            self.remove(pid)


def core_config(cfg, upstream, serve):
    """sing-box config. No direct outbound exists, so nothing can leak around the exit."""
    conf = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": [
            {"type": "shadowsocks", "tag": "ss", "listen": cfg["listen"], "listen_port": cfg["ss_port"],
             "network": "tcp", "method": "aes-128-gcm", "password": cfg["ss_password"]},
            {"type": "mixed", "tag": "test", "listen": "127.0.0.1", "listen_port": cfg["test_port"]},
        ],
        "route": {"default_domain_resolver": "local", "rules": []},
    }
    if upstream is None:
        conf["route"]["rules"] = [{"inbound": ["ss", "test"], "action": "reject"}]
        return conf
    tls = {"enabled": True, "server_name": upstream["host"]}
    if cfg.get("exit_ca"):  # tests only
        tls["certificate_path"] = cfg["exit_ca"]
    conf["outbounds"] = [{"type": "http", "tag": "exit", "server": cfg.get("exit_server") or upstream["host"],
                          "server_port": upstream["port"], "tls": tls}]
    conf["route"]["final"] = "exit"
    if not serve:  # candidate under test: only the daemon may use it
        conf["route"]["rules"] = [{"inbound": ["ss"], "action": "reject"}]
    return conf


class Core:
    def __init__(self, cfg):
        self.cfg = cfg
        self.proc = None
        self.current = None

    def apply(self, upstream, serve):
        self.stop()
        self.current = (upstream, serve)
        write_json(CORE_CONFIG, core_config(self.cfg, upstream, serve))
        # Kept in a file so a startup failure can be reported with its reason.
        with open(CORE_LOG, "wb") as out:
            self.proc = subprocess.Popen([self.cfg["singbox"], "run", "-c", CORE_CONFIG],
                                         stdout=out, stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.cfg["test_port"]), 0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        code = self.proc.poll()
        self.stop()
        with open(CORE_LOG, errors="replace") as f:
            detail = f.read()[-600:].strip()
        state = "no answer after 30s" if code is None else f"exit code {code}"
        raise RuntimeError(f"sing-box did not start ({state}): {detail or 'no output'}")

    def ensure_alive(self):
        if self.current and (self.proc is None or self.proc.poll() is not None):
            log("sing-box exited, restarting")
            self.apply(*self.current)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None


class Daemon:
    def __init__(self, cfg):
        self.cfg = cfg
        self.api = Api(cfg)
        self.core = Core(cfg)
        self.state = read_json(STATE, {})
        self.failures = 0
        self.retry = cfg["retry_min"]
        self.last_create = 0.0

    def via_exit(self, url):
        return fetch(url, proxy=f"http://127.0.0.1:{self.cfg['test_port']}", timeout=25)

    def exit_ip(self):
        try:
            return self.via_exit(self.cfg["ipify"])["ip"]
        except Exception:  # any failure here means "exit not usable"
            return None

    def gate(self, ip):
        """Return (ok, reason). Anything that cannot be measured counts as failed."""
        try:
            info = fetch(self.cfg["ipapi"].format(ip=ip), timeout=15)
            if info.get("status") != "success":
                return False, "ip-api: no answer"
            if info.get("countryCode") != self.cfg["country"]:
                return False, f"country {info.get('countryCode')}"
            if info.get("hosting") is not False or info.get("proxy") is not False:
                return False, "ip-api: datacenter or proxy"
            pure = self.via_exit(self.cfg["ippure"])
            score = pure.get("fraudScore")
            if score is None or score > self.cfg["max_fraud_score"]:
                return False, f"IPPure score {score}"
            if self.cfg["require_residential"] and pure.get("isResidential") is not True:
                return False, "IPPure: not residential"
        except Exception as e:
            return False, f"reputation check failed: {type(e).__name__}"
        return True, f"{info.get('isp')}, IPPure {score}"

    def publish(self, message, **extra):
        log(message)
        write_json(STATUS, {"message": message, "time": int(time.time()), **extra})

    def try_exit(self, upstream):
        """Gate an exit while Open-Box traffic is still rejected."""
        self.core.apply(upstream, serve=False)
        reads = []
        for _ in range(3):
            reads.append(self.exit_ip())
            if reads[-1] is None:
                return False, "unreachable"
        if len(set(reads)) != 1:
            return False, "unstable egress IP"
        ok, reason = self.gate(reads[0])
        if ok:
            upstream["ip"] = reads[0]
        return ok, reason

    def serve(self, upstream, reason):
        self.state.update(upstream=upstream)
        write_json(STATE, self.state)
        self.core.apply(upstream, serve=True)
        self.failures = 0
        self.retry = self.cfg["retry_min"]
        self.publish(f"serving {upstream['ip']} ({reason})", up=True, ip=upstream["ip"],
                     proxy_host=upstream["host"].split(".", 1)[1])

    def drop(self):
        self.core.apply(None, serve=False)
        known = (self.state.pop("upstream", None) or {}).get("proxy_id") or self.state.get("pending")
        self.api.release(known)
        self.state.pop("pending", None)
        write_json(STATE, self.state)

    def acquire(self):
        self.drop()  # free plan: one hosted proxy at a time
        good = self.state.get("good", [])
        tried = set()

        def pool():
            yield from good
            yield from self.api.candidates(self.cfg["country"])

        for provider in pool():
            if provider in tried:
                continue
            if len(tried) >= self.cfg["max_candidates"]:
                break
            tried.add(provider)
            time.sleep(max(0, self.cfg["create_gap"] - (time.time() - self.last_create)))
            self.last_create = time.time()
            try:
                upstream = self.api.create(provider)
            except ApiError as e:
                if "limit" in str(e).lower():  # plan/rate limit: more attempts would not help
                    raise
                log(f"candidate {len(tried)} could not be created: {e}")
                continue
            self.state["pending"] = upstream["proxy_id"]
            write_json(STATE, self.state)
            ok, reason = self.try_exit(upstream)
            if ok:
                self.state.pop("pending")
                self.state["good"] = ([provider] + [p for p in good if p != provider])[:5]
                self.serve(upstream, reason)
                return True
            log(f"candidate {len(tried)} rejected: {reason}")
            self.drop()
        self.publish(f"no clean exit after {len(tried)} candidates; traffic stays blocked", up=False)
        return False

    def resume(self):
        upstream = self.state.get("upstream")
        if upstream:
            ok, reason = self.try_exit(upstream)
            if ok:
                self.serve(upstream, reason)
                return True
            log(f"saved exit rejected: {reason}")
        return False

    def check(self):
        """One health round. Returns seconds to sleep."""
        self.core.ensure_alive()
        upstream = self.state.get("upstream")
        if upstream and not self.core.current[1]:  # saved exit, currently blocked
            ok, reason = self.try_exit(upstream)
            if ok:
                self.serve(upstream, reason)
                return self.cfg["check_interval"]
            log(f"saved exit rejected: {reason}")
        elif upstream:
            ip = self.exit_ip()
            if ip == upstream["ip"]:
                self.failures = 0
                return self.cfg["check_interval"]
            if ip is None:
                self.failures += 1
                log(f"health check failed {self.failures}/{self.cfg['fail_threshold']}")
                if self.failures < self.cfg["fail_threshold"]:
                    return min(30, self.cfg["check_interval"])
            else:
                log("egress IP changed, checking it again")
                ok, reason = self.try_exit(upstream)
                if ok:
                    self.serve(upstream, reason)
                    return self.cfg["check_interval"]
                log(f"new IP rejected: {reason}")
        # If the API is unreachable the WAN is down: keep the exit, do not churn.
        self.api.call("/network/find-provider-locations", {"query": ""})
        if self.acquire():
            return self.cfg["check_interval"]
        wait, self.retry = self.retry, min(self.retry * 2, self.cfg["retry_max"])
        return wait

    def run(self):
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            try:
                self.core.apply(None, serve=False)
            except (RuntimeError, OSError) as e:
                self.publish(f"error: {e}", up=False)
                sys.exit(1)
            started = False
            while True:
                try:
                    if not started:
                        started = True
                        if self.resume():
                            time.sleep(self.cfg["check_interval"])
                            continue
                    wait = self.check()
                except (ApiError, RuntimeError, OSError) as e:
                    self.publish(f"error: {e}; retrying", up=bool(self.core.current and self.core.current[1]))
                    wait = max(60, self.cfg["check_interval"])
                time.sleep(wait)
        finally:
            self.core.stop()


def ss_link(cfg):
    user = base64.urlsafe_b64encode(f"aes-128-gcm:{cfg['ss_password']}".encode()).decode().rstrip("=")
    return f"ss://{user}@{cfg['listen']}:{cfg['ss_port']}#URnetwork-{cfg['country']}"


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "status":
        print(json.dumps(read_json(STATUS, {"message": "not running"}), indent=2))
        return
    if cmd not in ("run", "link", "release", "check-config"):
        sys.exit(__doc__)
    try:
        "localhost".encode("idna")  # needed by every socket call
    except LookupError:
        message = "error: Python lacks the idna codec, install python3-codecs"
        write_json(STATUS, {"message": message, "up": False, "time": int(time.time())})
        sys.exit(message)
    cfg = load_config()
    if cmd == "link":
        print(ss_link(cfg))
    elif cmd == "release":
        state = read_json(STATE, {})
        Api(cfg).release((state.get("upstream") or {}).get("proxy_id") or state.get("pending"))
    elif cmd == "check-config":
        write_json(CORE_CONFIG, core_config(cfg, {"host": "token.example.com", "port": 443}, True))
        sys.exit(subprocess.run([cfg["singbox"], "check", "-c", CORE_CONFIG]).returncode)
    else:
        Daemon(cfg).run()


if __name__ == "__main__":
    main()
