#!/usr/bin/env python3
"""Nirvagram free MTProto proxy list aggregator.

Collects public MTProto proxy lists, normalises and de-duplicates them, drops
proxies whose TCP port does not answer, ranks FakeTLS ("ee") on 443 and
proxies reported reachable from inside Iran first, and writes proxies.json
for the Nirvagram app ("Auto free proxy"). Standard library only.
"""
import base64, binascii, json, re, socket, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    ("tgmtproxy", "https://tgmtproxy.github.io/mtproxy/proxies.json"),
    ("zakky8-json", "https://zakky8.github.io/mtproto-proxy-pro/proxies.json"),
    ("zakky8-resistant", "https://zakky8.github.io/mtproto-proxy-pro/censorship_resistant.txt"),
    ("zakky8-ir", "https://zakky8.github.io/mtproto-proxy-pro/by_country/IR.txt"),
    ("0xradikal-top100", "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt"),
    ("solispirit-verified", "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt"),
]
MAX_OUT = 250
HEX = re.compile(r"^[0-9a-fA-F]+$")
LINK = re.compile(r"(?:tg://proxy\?|t\.me/proxy\?|telegram\.me/proxy\?)([^\s\"'<>]+)")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Nirvagram-proxy-aggregator"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def norm_secret(s):
    s = (s or "").strip()
    if not s:
        return None
    if not HEX.match(s):
        try:
            pad = "=" * (-len(s) % 4)
            s = binascii.hexlify(base64.urlsafe_b64decode(s + pad)).decode()
        except Exception:
            return None
    s = s.lower()
    if s.startswith("ee"):
        return s if len(s) > 34 else None          # FakeTLS needs a domain after the 16-byte key
    if s.startswith("dd"):
        return s if len(s) == 34 else None
    return s if len(s) == 32 else None


def add(out, src, server, port, secret, extra=None):
    try:
        port = int(port)
    except Exception:
        return
    server = (server or "").strip().strip("[]").lower()
    secret = norm_secret(secret)
    if not server or not secret or not (0 < port < 65536) or len(server) > 253:
        return
    k = (server, port, secret)
    e = out.setdefault(k, {"server": server, "port": port, "secret": secret, "sources": set(), "ir": False, "up": False})
    e["sources"].add(src)
    if extra:
        if "IR" in (extra.get("reachable_from") or []):
            e["ir"] = True
        if extra.get("status") in ("up", "online", "ok"):
            e["up"] = True
    if src == "zakky8-ir":
        e["ir"] = True


def parse_links(text, src, out):
    for m in LINK.finditer(text):
        q = urllib.parse.parse_qs(m.group(1).replace("&amp;", "&"))
        add(out, src, (q.get("server") or [""])[0], (q.get("port") or ["0"])[0], (q.get("secret") or [""])[0])
    for line in text.splitlines():
        p = line.strip().split(":")
        if len(p) == 3 and p[1].isdigit():
            add(out, src, p[0], p[1], p[2])


def parse_json(text, src, out):
    d = json.loads(text)
    items = d.get("proxies", d) if isinstance(d, dict) else d
    for o in items or []:
        if isinstance(o, dict):
            add(out, src, o.get("server") or o.get("host"), o.get("port"), o.get("secret"), o)


def tcp_ok(e):
    t = time.time()
    try:
        with socket.create_connection((e["server"], e["port"]), timeout=4):
            e["rtt"] = int((time.time() - t) * 1000)
            return True
    except Exception:
        return False


def main(path="proxies.json"):
    out, report = {}, {}
    for name, url in SOURCES:
        try:
            text = fetch(url)
            before = len(out)
            (parse_json if url.endswith(".json") else parse_links)(text, name, out)
            report[name] = "ok, +%d" % (len(out) - before)
        except Exception as ex:
            report[name] = "failed: %s" % ex
    cands = list(out.values())
    with ThreadPoolExecutor(64) as ex:
        alive = [e for e, ok in zip(cands, ex.map(tcp_ok, cands)) if ok]

    def score(e):
        s = 0
        if e["secret"].startswith("ee"): s += 100
        if e["port"] == 443: s += 40
        if e["ir"]: s += 80
        if e["up"]: s += 10
        s += 15 * (len(e["sources"]) - 1)
        s -= min(e.get("rtt", 999), 999) / 50.0
        return -s
    alive.sort(key=score)
    res = [{"server": e["server"], "port": e["port"], "secret": e["secret"]} for e in alive[:MAX_OUT]]
    doc = {
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "count": len(res),
        "note": "Free public MTProto proxies collected from public lists for Nirvagram. Not run or vetted by Nirvana; use at your own risk.",
        "sources": [u for _, u in SOURCES],
        "proxies": res,
    }
    with open(path, "w") as f:
        json.dump(doc, f, indent=1)
    print(json.dumps(report, indent=1))
    print("candidates %d, tcp alive %d, written %d (FakeTLS %d)" % (len(cands), len(alive), len(res), sum(1 for p in res if p["secret"].startswith("ee"))))
    if not res:
        sys.exit("no proxies; keeping the previous file")


if __name__ == "__main__":
    main(*sys.argv[1:])
