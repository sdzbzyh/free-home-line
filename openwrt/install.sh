#!/bin/sh
# Install urx on an OpenWrt router that already runs Open-Box.
#   sh install.sh              install or upgrade
#   sh install.sh uninstall    remove, releasing the URnetwork proxy
set -eu

BASE="${URX_BASE_URL:-https://raw.githubusercontent.com/sdzbzyh/free-home-line/arena/8b2969a4-free-home-line/openwrt}"
LIB=/usr/lib/urx
CONF=/etc/urx
die() { echo "错误: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "请用 root 运行"
[ -f /etc/openwrt_release ] || die "只支持 OpenWrt"

if [ "${1:-}" = uninstall ]; then
	[ -x /etc/init.d/urx ] && { /etc/init.d/urx stop || true; /etc/init.d/urx disable || true; }
	python3 "$LIB/urx.py" release || echo "警告: 代理释放失败，请到 https://ur.io/app/proxies 手动删除"
	rm -rf /etc/init.d/urx "$LIB" "$CONF" /var/run/urx
	sed -i '\#^/etc/urx/$#d' /etc/sysupgrade.conf 2>/dev/null || true
	echo "已卸载。请在 Open-Box 里删掉对应节点。"
	exit 0
fi

SINGBOX=/opt/open-box/bin/sing-box
[ -x "$SINGBOX" ] || SINGBOX="$(command -v sing-box || true)"
[ -n "$SINGBOX" ] || die "找不到 sing-box（应在 /opt/open-box/bin/sing-box）"

need_python() { ! python3 -c 'import ssl, json, urllib.request; "a".encode("idna")' 2>/dev/null; }
pkg() {
	if command -v apk >/dev/null; then apk add "$@"; else opkg install "$@"; fi
}
if need_python; then
	echo "安装 Python ..."
	if command -v apk >/dev/null; then apk update; else opkg update; fi
	pkg ca-bundle python3-light python3-urllib python3-openssl python3-codecs || true
	need_python && pkg python3
	need_python && die "Python 安装失败，请检查软件源和剩余空间"
fi

mkdir -p "$LIB" "$CONF"
chmod 700 "$CONF"
SRC="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
get() { # get NAME DEST: use the file next to this script, else download it
	if [ -f "$SRC/$1" ]; then cp "$SRC/$1" "$2"
	elif command -v curl >/dev/null; then curl -fsSL "$BASE/$1" -o "$2"
	else wget -qO "$2" "$BASE/$1"
	fi
}
get urx.py "$LIB/urx.py"
get urx.init /etc/init.d/urx
chmod 755 /etc/init.d/urx
# A separate process name, so Open-Box restarting its own core leaves ours alone.
ln -sf "$SINGBOX" "$LIB/urx-core"

if [ ! -f "$CONF/config.json" ]; then
	python3 - <<'PY'
import getpass, json, os
key = getpass.getpass("URnetwork API key（输入不显示）: ").strip()
if not key:
    raise SystemExit("API key 不能为空")
with open("/dev/tty", "w") as out:
    out.write("出口国家代码 [US]: ")
with open("/dev/tty") as tty:
    country = tty.readline().strip().upper() or "US"
fd = os.open("/etc/urx/config.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"api_key": key, "country": country, "ss_password": os.urandom(18).hex()}, f, indent=2)
PY
fi

python3 "$LIB/urx.py" check-config || die "这个 sing-box 版本不接受配置，请把上面的报错发给维护者"
grep -qx '/etc/urx/' /etc/sysupgrade.conf 2>/dev/null || echo '/etc/urx/' >>/etc/sysupgrade.conf
/etc/init.d/urx enable
/etc/init.d/urx restart

echo
echo "安装完成。把下面这个节点添加到 Open-Box（只需一次）:"
python3 "$LIB/urx.py" link
echo
echo "查看状态: python3 $LIB/urx.py status"
echo "查看日志: logread -e urx -f   (或 logread -f)"
