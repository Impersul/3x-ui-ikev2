# 3x-ui-ikev2

A personal fork of the 3X-UI panel that adds three inbounds and a
panel-to-panel tunnel page the upstream panel does not have:

- **strongSwan IKEv2 inbound** — native VPN on iOS (per-client
  `.mobileconfig` profile, no app needed) and Android (strongSwan app or
  native IKEv2/IPSec MSCHAPv2). EAP-MSCHAPv2 username/password clients,
  auto-generated CA + server certificate, client pool/DNS, crypto
  proposals, DPD/MOBIKE/NAT-T, full or split tunnel.
- **OpenVPN inbound** — TCP **443** by default (UDP selectable),
  username/password clients, auto-generated CA + server certificate +
  tls-crypt key, and a per-client **`.ovpn`** download with everything
  embedded for the OpenVPN Connect app.
- **DNS Tunnel inbound** — traffic tunnelled inside DNS queries to a
  subdomain you delegate to the server, for networks where only DNS
  gets out. One inbound with three engines — **Soar**, **CottenDNS**,
  and **MasterDNS** — and each client picks its engine and gets a
  link + QR code for its app. Very slow by nature: a last resort, not
  a daily VPN.
- **EZTunnel tunnels** — connect an Iran entry panel to a foreign
  exit panel and forward user ports through the tunnel, so client
  configs point at the Iran domain and the foreign server stays
  hidden. All EZTunnel transports (TCP, IPv6, WSS/WS, XHTTPS/XHTTP,
  HTTPS/HTTP, KCP, FEC-UDP, FEC-RAW, GAME, RAW-TUN, Parallax,
  Mirage), failover with 2–8 carriers behind one user port,
  pairing-code setup between panels, a simple health page, and a
  one-button transport test.

IKEv2 and OpenVPN behave like normal panel inbounds: clients are
managed in the panel (username = client ID, password = client
password), with per-client traffic counting, quota/expiry enforcement
(live sessions are killed), max-sessions control, and service status +
Start/Stop/Restart/Reload controls in the inbound's Protocol tab. They
run as system services next to the panel (strongSwan / OpenVPN
daemons), not inside Xray. One enabled IKEv2 inbound and one enabled
OpenVPN inbound per server.

DNS Tunnel is different: it runs **inside the panel process** (no
daemon package to install). Each client selects one engine (Soar,
CottenDNS, or MasterDNS) but keeps one **shared quota** and expiry
across engines, and can be rotated when a link leaks. Traffic
counting is **payload-only** — the tunnelled bytes count toward
quota, the DNS query/response overhead around them does not.
Destination ports are restricted to an allow-list, **80/443 by
default**.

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

Panel + DNS Tunnel host check — no package is installed, this only
checks that UDP+TCP 53 are free, opens them in UFW when UFW is
active, and prints the DNS records to create:

```bash
XUI_INSTALL_DNSTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

Panel + all three:

```bash
XUI_INSTALL_STRONGSWAN=true XUI_INSTALL_OPENVPN=true XUI_INSTALL_DNSTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

Panel + EZTunnel (downloads the pinned upstream eztunnel binary,
SHA256-verified, to `/usr/local/bin/eztunnel`):

```bash
XUI_INSTALL_EZTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/iimpersull-582946/3x-ui-ikev2/main/install.sh)
```

The installer sets up IP forwarding (IKEv2/OpenVPN) and opens the
ports in UFW when UFW is already active. You still need to open the
ports in your cloud firewall / security group yourself — note the
protocol, TCP vs UDP matters:

| Inbound | Open in cloud firewall |
| --- | --- |
| IKEv2 | **UDP** 500 and **UDP** 4500 |
| OpenVPN | **TCP** 443 (or your chosen port/protocol) |
| DNS Tunnel | **UDP** 53 and **TCP** 53 (both) |

You can also install/repair/check the host side later from the `x-ui`
menu: item **30** for IKEv2 (strongSwan), item **31** for OpenVPN,
item **32** for DNS Tunnel, item **33** for EZTunnel.

In Docker, DNS Tunnel needs no extra device or capability: publish
`53:53/udp` and `53:53/tcp` (commented examples in
`docker-compose.yml`) and delegate the subdomain as below.
`XUI_ENABLE_DNSTUNNEL` exists next to `XUI_ENABLE_IKEV2` /
`XUI_ENABLE_OPENVPN`, but since DNS Tunnel runs in the panel process
it is only an entrypoint reminder — creating the inbound is what
starts it.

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

**DNS Tunnel:** first delegate a subdomain to the server.
Create these records at your DNS host (replace `example.com` with your
domain and `SERVER_IP` with the server's public IPv4), and open
**UDP 53 and TCP 53** in the cloud firewall / security group — port 53
must also be free on the server itself (menu **32** checks this and
warns about e.g. a systemd-resolved stub listener; it never stops
other DNS services):

```dns
ns-dns.example.com.  A   SERVER_IP
dns.example.com.     NS  ns-dns.example.com.
```

Then Panel → Inbounds → Add → protocol `dnstunnel`, port 53, base
zone `dns.example.com`, add a client, and pick the client's engine:
**Soar**, **CottenDNS**, or **MasterDNS**. Import the client's link
(or scan its QR code) in an app that speaks that engine:

- **WhiteDNS** — Soar, CottenDNS, and MasterDNS
- **Hiddify** — Soar and MasterDNS
- **SlipNet** — Soar

The link contains that client's credentials — treat it like a
password, and rotate the client in the panel if it leaks. The
client's quota/expiry are shared across engines, counting payload
bytes only. Only destination ports on the allow-list are reachable
through the tunnel (80/443 by default). Expect it to be slow: DNS
tunnelling is a last resort for networks that block everything else,
not a replacement for IKEv2/OpenVPN.

For Soar, the inbound has **Soar country** (Iran/Global, default
Iran) and **Soar preset** (Stability/Balanced/Performance, default
Stability) settings. Country scopes Soar's resolver discovery;
Stability uses smaller query names and answers for strict operators
that drop large DNS packets, Performance is faster where the network
allows it. Put resolvers that actually answer on your clients'
networks in the inbound's Resolvers field — public defaults are
blocked on some networks. After changing country, preset, or
resolvers, delete the old Soar profile in the app and re-import the
client's link. Soar itself is UDP-only (TCP 53 serves CottenDNS /
MasterDNS and control answers); unknown names inside the delegated
zone get NODATA answers so resolvers do not mark the server lame.

**EZTunnel:** install the binary on both servers (menu **33** or
`XUI_INSTALL_EZTUNNEL=true`), then Panel → **Tunnels** → Create
tunnel on the Iran entry panel: pick carriers (first is main, the
rest are failover backups), set the forwarded user port → foreign
inbound port, and save. Copy the **pairing code** it shows and paste
it into the foreign panel's Tunnels page → Import pairing code →
save. The code contains the tunnel secret key — send it only
through a private channel. Open each carrier port in the firewall /
cloud security group on the listening server (reverse direction:
the Iran server listens; direct: the foreign server listens).
FEC-UDP additionally needs its knock port open (UDP carrier
port + 10000, or − 1000 if that would overflow), or that carrier
stays Down while the others work.

The Tunnels page shows every carrier's health (healthy / degraded /
down / starting), which carrier is active, ping, and failover
switches. With failover on, new connections move to the next
healthy carrier automatically and return to the main carrier after
it stays healthy; **Make main** in the edit form changes the order,
and carriers can be switched off without deleting them. **Test
transports** runs the upstream checker between the two servers
(Quick ≈ 2 minutes): start it on one panel, paste the check code
into the other panel, then create a tunnel from a working result.

Advanced carriers show their requirements in the form: FEC-RAW,
RAW-TUN and Mirage need root and raw packets allowed by both
providers, and Mirage additionally needs provider permission for
every spoofed source address. Raw carriers and Game mode cannot be
failover backups (upstream limit).

Client links with the Iran address: on the foreign panel, add a
**Host** for the VLESS inbound with address = Iran domain and port =
the forwarded user port. Copied links and subscriptions then use
the Iran entry instead of the foreign server address.

EZTunnel is a separate program by its own authors
(https://github.com/B3hnamR/EZTunnel), pinned at v0.15.0 and run
unmodified; see `NOTICE` and `licenses/eztunnel-LICENSE.txt`
(AGPL-3.0).

---

Fork of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) · GPL-3.0, see [LICENSE](LICENSE).
