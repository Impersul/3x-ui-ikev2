# 3x-ui-ikev2

A personal fork of the 3X-UI panel that adds two real VPN inbounds the
upstream panel does not have:

- **strongSwan IKEv2 inbound** — native VPN on iOS (per-client
  `.mobileconfig` profile, no app needed) and Android (strongSwan app or
  native IKEv2/IPSec MSCHAPv2). EAP-MSCHAPv2 username/password clients,
  auto-generated CA + server certificate, client pool/DNS, crypto
  proposals, DPD/MOBIKE/NAT-T, full or split tunnel.
- **OpenVPN inbound** — TCP **443** by default (UDP selectable),
  username/password clients, auto-generated CA + server certificate +
  tls-crypt key, and a per-client **`.ovpn`** download with everything
  embedded for the OpenVPN Connect app.

Both inbounds behave like normal panel inbounds: clients are managed in
the panel (username = client ID, password = client password), with
per-client traffic counting, quota/expiry enforcement (live sessions are
killed), max-sessions control, and service status + Start/Stop/Restart/
Reload controls in the inbound's Protocol tab. They run as system
services next to the panel (strongSwan / OpenVPN daemons), not inside
Xray. One enabled IKEv2 inbound and one enabled OpenVPN inbound per
server.

Everything else from the upstream panel (VLESS, VMess, Trojan,
Shadowsocks, WireGuard, AmneziaWG, TUIC, Hysteria2, MTProto, routing,
subscriptions, multi-node, …) works as usual.

## Install

Panel only:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

Panel + strongSwan (IKEv2):

```bash
XUI_INSTALL_STRONGSWAN=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

Panel + OpenVPN:

```bash
XUI_INSTALL_OPENVPN=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

Panel + both:

```bash
XUI_INSTALL_STRONGSWAN=true XUI_INSTALL_OPENVPN=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

The installer sets up IP forwarding and opens the ports in UFW when UFW
is already active. You still need to open the ports in your cloud
firewall / security group yourself — note the protocol, TCP vs UDP
matters:

| Inbound | Open in cloud firewall |
| --- | --- |
| IKEv2 | **UDP** 500 and **UDP** 4500 |
| OpenVPN | **TCP** 443 (or your chosen port/protocol) |

You can also install/repair the host services later from the `x-ui`
menu: item **30** for IKEv2 (strongSwan), item **31** for OpenVPN.

## Use

**IKEv2:** Panel → Inbounds → Add → protocol `ikev2`, port 4500, set
the server address to your domain, add a client, then download the
client's `.mobileconfig` from the client info dialog and install it on
the iPhone (Settings → VPN). On Android, use the strongSwan VPN Client
app with IKEv2 EAP username/password and the panel CA certificate.

**OpenVPN:** Panel → Inbounds → Add → protocol `openvpn`, port 443
TCP, set the server address to your domain, add a client, then download
the client's `.ovpn` from the client info dialog and import it into the
OpenVPN Connect app. The file contains that client's credentials —
treat it like a password.

## Notes

- OpenVPN on TCP 443 connects directly to your server. It cannot go
  behind a CDN such as CloudFront (CDNs only carry HTTP/HTTPS/WebSocket
  on viewer ports 80/443). A VLESS+WS inbound behind a CDN on a
  different origin port (e.g. 2080) does not conflict with OpenVPN
  using the server's TCP 443.
- Native iOS IKEv2 always speaks plain IKEv2 on UDP 500/4500; it cannot
  be wrapped inside VLESS/Xray if the protocol itself is blocked. Keep a
  VLESS+WS (CDN) config as fallback for that case.
- Docker: IKEv2/OpenVPN host support is opt-in via
  `XUI_ENABLE_IKEV2` / `XUI_ENABLE_OPENVPN` environment variables;
  defaults are unchanged.

## Credits & license

Fork of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui), which is
itself based on the original X-UI project. The IKEv2 and OpenVPN
inbounds, their installer support, and this README are this fork's own
additions.

Licensed under GPL-3.0 — see [LICENSE](LICENSE).
