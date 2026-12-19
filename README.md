# Nirvagram free proxy list

`proxies.json` is rebuilt every hour by `.github/workflows/update.yml` (`aggregate.py`).
It collects **public** MTProto proxy lists, removes duplicates and dead ports, and ranks
FakeTLS (`ee…` secrets) on port 443 and proxies reported reachable from Iran first.

The Nirvagram app ("Auto free proxy" in the proxy settings) downloads this file,
pings the proxies on the device and connects through the fastest one when the direct
connection does not work. Users' own proxies always take priority.

The proxies are run by third parties, not by Nirvana. MTProto traffic stays encrypted
end-to-end to Telegram's servers, but a proxy operator can see your IP address.

Sources: tgmtproxy.github.io/mtproxy, zakky8/mtproto-proxy-pro, 0xRadikal/Free-Telegram-Proxy, SoliSpirit/mtproto.
Licence of the scripts: GPL-3.0-or-later.
