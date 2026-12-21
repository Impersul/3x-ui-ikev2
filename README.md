# 3x-ui-ikev2

A personal fork of the 3X-UI panel that adds four inbounds, a
panel-to-panel tunnel page, a GooseRelay backup carrier, WatTunnel, Rakhsh, NipoVPN and XDRIVE tunnels the upstream panel does not have:

- **strongSwan IKEv2 inbound** — native VPN on iOS (per-client
  `.mobileconfig` profile, no app needed), Android (per-client
  `.sswan` profile for the strongSwan app, or native IKEv2/IPSec
  MSCHAPv2 with the downloadable CA certificate), MikroTik
  RouterOS (per-client `.rsc` script + CA certificate), and Windows
  (per-client `.ps1` setup script for the built-in IKEv2 client).
  EAP-MSCHAPv2 username/password clients,
  auto-generated CA + server certificate, client pool/DNS, crypto
  proposals, DPD/MOBIKE/NAT-T, full or split tunnel.
- **OpenVPN inbound** — TCP **443** by default (UDP selectable),
  username/password clients, auto-generated CA + server certificate +
  tls-crypt key, and a per-client **`.ovpn`** download with everything
  embedded for the OpenVPN Connect app.
- **OpenConnect inbound** — Cisco AnyConnect compatible (ocserv),
  TCP+UDP **8447** by default so it coexists with OpenVPN on 443
  (clients dial `domain:8447`; 443 works too when free),
  username/password clients, DTLS, full or split tunnel, and a
  per-client **`.txt`** instructions download for Cisco Secure
  Client (iOS/Android/Windows/macOS) or OpenConnect. No config file
  needed in the app: server address + username + password.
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
- **GooseRelay backup carrier** — a separate emergency path (not
  EZTunnel failover): the Iran entry panel runs a localhost SOCKS5
  plus an optional fixed TCP forward, traffic goes through your own
  Google Apps Script deployment to the foreign exit panel, and exits
  there. TCP only, quota-limited by Google — a backup, not a main
  tunnel.
- **WatTunnel tunnels** — separate sidecar profiles on the Tunnels
  page, all upstream carriers selectable (ICMP, UDP-DNS, TCP/TLS/
  WS/WSS/H2/gRPC, GRE/IPIP, shaped carriers, bonding and reverse),
  pairing-code setup, health/RAM status and speed test. Upstream
  web panel/auto pairing are not used.
- **Rakhsh tunnels** — separate sidecar profiles with all 23
  carriers incl. Shabdiz, lanes/resume, Noise identities and
  pairing-code setup. Upstream web panel is not installed/exposed.
- **NipoVPN tunnels** — decoy-HTTP sidecar profiles on the Tunnels
  page: foreign exit (server, per-user tokens, optional monthly
  limits) and Iran entry (agent, localhost mixed/SOCKS5/HTTP proxy
  + fixed TCP forward 2099 → 2095), pairing-code setup, PC
  `config.yaml` + Android `nipovpn://` link/QR export. Defaults:
  AES-256-GCM on, TLS on, polling mode (direct tunnel selectable).
  The agent dials the foreign IPv4 directly — no CDN, so it does
  not survive a whitelist shutdown; CDN fronting is untested.
- **XDRIVE tunnels** — Google Drive relay profiles on the Tunnels
  page: client and server never connect directly, both poll the
  same Drive folder, so the foreign IP is never dialled or exposed.
  Foreign exit + Iran entry (forward 2100 → 2095), pairing-code
  setup, PC/Android config export, in-form Google setup wizard.
  Needs Xray **26.11.8+** (mux + VLESS encryption auto), a
  dedicated Google account and your own Cloud project. Polling
  latency: browsing/video fine, gaming/calls bad; Google
  quota/request caps apply.
- **VLESS Reverse 3x-ui** — Xray built-in reverse tunnel on the
  Tunnels page: Iran entry provisions `revers` + `user` VLESS TLS
  inbounds and routing, foreign exit provisions the reverse
  outbound. Ports 8443/443 are defaults only (free ports suggested,
  both editable), TCP/WS/XHTTP, Arvan CDN client fronting. Entry
  TLS cert by DNS-01: Arvan API (auto-renew), manual TXT, transfer
  code exported from the foreign panel, pasted PEM, or existing
  cert/key paths.

IKEv2, OpenVPN and OpenConnect behave like normal panel inbounds: clients are
managed in the panel (username = client ID, password = client
password), with per-client traffic counting, quota/expiry enforcement
(live sessions are killed), max-sessions control, and service status +
Start/Stop/Restart/Reload controls in the inbound's Protocol tab. They
run as system services next to the panel (strongSwan / OpenVPN /
ocserv daemons), not inside Xray. One enabled IKEv2 inbound, one
enabled OpenVPN inbound and one enabled OpenConnect inbound per
server.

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

Full install (panel + all extras: IKEv2, OpenVPN, OpenConnect,
DNS Tunnel, EZTunnel, GooseRelay, WatTunnel, Rakhsh, NipoVPN):

```bash
XUI_INSTALL_STRONGSWAN=true XUI_INSTALL_OPENVPN=true XUI_INSTALL_OPENCONNECT=true XUI_INSTALL_DNSTUNNEL=true XUI_INSTALL_EZTUNNEL=true XUI_INSTALL_GOOSE=true XUI_INSTALL_WATTUNNEL=true XUI_INSTALL_RAKHSH=true XUI_INSTALL_NIPO=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel only:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + strongSwan (IKEv2):

```bash
XUI_INSTALL_STRONGSWAN=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + OpenVPN:

```bash
XUI_INSTALL_OPENVPN=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + OpenConnect (ocserv):

```bash
XUI_INSTALL_OPENCONNECT=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + DNS Tunnel host check — no package is installed, this only
checks that UDP+TCP 53 are free, opens them in UFW when UFW is
active, and prints the DNS records to create:

```bash
XUI_INSTALL_DNSTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + EZTunnel (downloads the pinned upstream eztunnel binary,
SHA256-verified, to `/usr/local/bin/eztunnel`):

```bash
XUI_INSTALL_EZTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + GooseRelay (downloads the pinned upstream goose-client and
goose-server binaries, SHA256-verified, to `/usr/local/bin/`):

```bash
XUI_INSTALL_GOOSE=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + WatTunnel (downloads pinned upstream wattun binary,
SHA256-verified, to `/usr/local/bin/wattun`; amd64/arm64):

```bash
XUI_INSTALL_WATTUNNEL=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + Rakhsh (downloads pinned upstream rakhsh binary,
SHA256-verified, to `/usr/local/bin/rakhsh`):

```bash
XUI_INSTALL_RAKHSH=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

Panel + NipoVPN (extracts pinned upstream nipovpn binary from its
.deb, SHA256-verified, to `/usr/local/bin/nipovpn`; amd64/arm64;
installs `libyaml-cpp0.8`/`0.7` dependency on Debian/Ubuntu):

```bash
XUI_INSTALL_NIPO=true bash <(curl -Ls https://raw.githubusercontent.com/Impersul/3x-ui-ikev2/main/install.sh)
```

The installer sets up IP forwarding (IKEv2/OpenVPN/OpenConnect) and opens the
ports in UFW when UFW is already active. You still need to open the
ports in your cloud firewall / security group yourself — note the
protocol, TCP vs UDP matters:

| Inbound | Open in cloud firewall |
| --- | --- |
| IKEv2 | **UDP** 500 and **UDP** 4500 |
| OpenVPN | **TCP** 443 (or your chosen port/protocol) |
| OpenConnect | **TCP** 8447 and **UDP** 8447 (both; or your chosen port) |
| DNS Tunnel | **UDP** 53 and **TCP** 53 (both) |
| GooseRelay exit | **TCP** 8446 (or your chosen exit port) |
| WatTunnel exit | carrier port **18443** TCP or UDP per carrier; ICMP/raw carriers need IP-protocol rules |
| Rakhsh exit | carrier port **17000** TCP or UDP per carrier; raw/Shabdiz carriers need IP-protocol rules |
| NipoVPN exit | **TCP** 8448 (or your chosen server port) |

You can also install/repair/check the host side later from the `x-ui`
menu: item **30** for IKEv2 (strongSwan), item **31** for OpenVPN,
item **32** for DNS Tunnel, item **33** for EZTunnel, item **34**
for GooseRelay, item **35** for OpenConnect, item **36** for
WatTunnel, item **37** for Rakhsh, item **38** for NipoVPN.

In Docker, DNS Tunnel needs no extra device or capability: publish
`53:53/udp` and `53:53/tcp` (commented examples in
`docker-compose.yml`) and delegate the subdomain as below.
`XUI_ENABLE_DNSTUNNEL` exists next to `XUI_ENABLE_IKEV2` /
`XUI_ENABLE_OPENVPN`, but since DNS Tunnel runs in the panel process
it is only an entrypoint reminder — creating the inbound is what
starts it.

## Use

**IKEv2:** Panel → Inbounds → Add → protocol `ikev2`, port 4500, set
the server address to your domain, add a client, then use the
per-client downloads in the client info dialog. The `.mobileconfig`,
`.sswan`, `.rsc` and `.ps1` files contain that client's password in
cleartext — treat them like a password and delete them after import.

- **iOS / macOS:** download `.mobileconfig`, install it, then
  Settings → VPN. No app needed.
- **Android:** download `.sswan`, open the strongSwan VPN Client app →
  menu → Import VPN profile, pick the file, connect. Re-downloading
  and re-importing replaces the same profile. For the native Android
  VPN instead, download the CA certificate (`.crt`), install it, and
  add an IKEv2/IPSec MSCHAPv2 VPN with the server domain and the
  client's username/password.
- **MikroTik RouterOS (6.45+, 7.x recommended):** download both
  `ikev2-ca.crt` and the client's `.rsc`. Upload both to the router,
  import the CA first
  (`/certificate/import file-name=ikev2-ca.crt passphrase=""`, check
  the trusted `T` flag), then `/import` the `.rsc`, then edit the
  seeded LAN address-list (`192.168.88.0/24` placeholder) to your
  real LAN subnet. Verify with `/ip/ipsec/active-peers/print` and
  `/ip/ipsec/installed-sa/print`. Re-importing the script replaces
  its own objects and keeps your LAN list edits. If the tunnel is up
  but LAN traffic bypasses it, exclude it from fasttrack
  (`ipsec-policy=out,none` accept rule before fasttrack).
- **Windows:** download the `.ps1`, then in PowerShell as
  Administrator run
  `powershell -ExecutionPolicy Bypass -File .\<file>.ps1`. It installs
  the CA into Local Machine Trusted Root, creates the built-in IKEv2
  connection (EAP-MSCHAPv2, Require encryption), forces the
  AES256/SHA256/DH Group14 proposal Windows does not offer by default
  (the "policy match error"), and connects once. Delete the script
  after running; it contains the password. The connection is created
  for the Windows user running the script, so elevate your own
  account. Re-running repairs the same connection.

**OpenVPN:** Panel → Inbounds → Add → protocol `openvpn`, port 443
TCP, set the server address to your domain, add a client, then download
the client's `.ovpn` from the client info dialog and import it into the
OpenVPN Connect app. The file contains that client's credentials —
treat it like a password.

**OpenConnect:** Panel → Inbounds → Add → protocol `openconnect`,
port 8447, set the server address to your domain, add a client, then
give the client the server address `domain:8447`, username and
password (client info dialog → Download instructions (.txt)). In
Cisco Secure Client (AnyConnect): Add VPN Connection → Server
Address `domain:8447` → connect → enter username/password. The
auto certificate is panel-generated, so AnyConnect shows a
certificate warning the first time; for no warning, set Certificate
mode to Custom and point it at a trusted domain certificate (e.g.
Let's Encrypt fullchain/privkey) on the server. Open **TCP 8447 and
UDP 8447** in the cloud firewall / security group (DTLS needs UDP;
TCP alone still connects). Port 443 also works if OpenVPN is not
using it — then clients dial just the domain.

ocserv is a system package installed by menu **35** /
`XUI_INSTALL_OPENCONNECT=true` (GPL-2.0, by its own authors); the
panel only generates its config under `/etc/ocserv` and runs it as
the `x-ui-ocserv` service. The distro `ocserv.service` sample unit
is disabled so it cannot fight the panel unit for ports.

**DNS Tunnel:** first delegate a subdomain to the server.
Create these records at your DNS host (replace `example.com` with your
domain and `SERVER_IP` with the server's public IPv4), and open
**UDP 53 and TCP 53** in the cloud firewall / security group. On a
fresh Ubuntu server nothing else is needed: with the inbound
**Address** left empty (or `0.0.0.0`) on port 53, the panel
auto-binds the server's primary private IPv4 instead of the
wildcard — or, on a public-only server with no private IPv4, its
primary public IPv4 — so it coexists with the systemd-resolved
stub on `127.0.0.53:53` instead of failing with "address already
in use". No manual IP entry is needed. The status line shows the
effective address with an "auto private IPv4" or "auto primary
IPv4" marker. Setting **Address** explicitly still overrides
auto-bind (menu **32** only checks and
warns; it never stops other DNS services):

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

**GooseRelay (backup carrier):** install the binaries on both
servers (menu **34** or `XUI_INSTALL_GOOSE=true`). Then, in order:

1. **Foreign panel** → Tunnels → GooseRelay → Create profile →
   role **Foreign (exit)**, public IP/host of the foreign server,
   exit port **8446** (open **TCP 8446** in the foreign firewall /
   cloud security group), forward target e.g. `127.0.0.1:2087` →
   Save. The panel shows the generated **Apps Script code**.
2. **Google**: open script.google.com → New project → delete the
   default code → paste the panel code → Deploy → New deployment →
   Web app → Execute as **Me**, Who has access **Anyone** → Deploy →
   copy the **Deployment ID**. (Editing the code later needs a new
   deployment and a new ID.) The script never sees plaintext and
   does not hold the tunnel key.
3. **Foreign panel**: copy the profile **pairing code** (contains
   the tunnel secret — private channel only).
4. **Iran panel** → Tunnels → GooseRelay → Import pairing code →
   paste → add the Deployment ID with its Google account label
   (e.g. `acct-a`) → check SOCKS5 port (127.0.0.1 only) and the
   forward listen port (default **2089** → foreign target) → Save.
5. **Test** button on the Iran profile runs a real end-to-end check
   through Apps Script. A client config then uses the Iran
   domain/IP with port **2089**, SNI/Host unchanged — or point an
   app at SOCKS5 `127.0.0.1:10808` on the Iran server itself.

**PC client instead of the Iran entry:** any Goose profile has a
**PC client config** button. It exports a ready upstream
`client_config.json` (PC SOCKS5 `127.0.0.1:1080` by default,
editable in the dialog). From an entry profile it uses the saved
deployment IDs/settings; from the foreign exit profile you paste
the Deployment ID(s) into the export dialog (used once, not saved).
The file contains the tunnel key and deployment IDs — keep it
private like a password. On Windows: download
[goose-client v1.7.1 (windows-amd64)](https://github.com/kianmhz/GooseRelayVPN/releases/download/v1.7.1/GooseRelayVPN-client-v1.7.1-windows-amd64.zip),
extract it, put the downloaded `client_config.json` next to
`goose-client.exe`, then in that folder run:

```cmd
.\goose-client.exe -config client_config.json
```

Set your browser/app SOCKS5 proxy to `127.0.0.1` port **1080**
(or your chosen port) with Proxy DNS / `socks5h` enabled, and keep
the goose-client window open. Flow: PC SOCKS5 → Google Apps Script
deployment → foreign goose-server → internet; no Iran server
needed for this mode.

Limits: **TCP only** (no UDP, gaming or calls), about **20,000
Apps Script calls/day per Google account** shared by that account's
deployments (label deployments by account; 2–3 accounts help, more
deployments on one account do not), batching latency, and Google
may suspend the account/deployment under its terms. It is a backup
path next to EZTunnel, not part of EZTunnel failover.

GooseRelayVPN is a separate program by its own authors
(https://github.com/Kianmhz/GooseRelayVPN), pinned at v1.7.1 and
run unmodified; see `NOTICE` and `licenses/goose-LICENSE.txt`
(MIT).

**WatTunnel:** install binary on both servers (menu **36** or
`XUI_INSTALL_WATTUNNEL=true`). Foreign panel → Tunnels → WatTunnel →
Create → role **Exit (foreign)**, peer host = foreign public IP,
carrier port **18443**, transports e.g. `tcp` (or `tls`/`wss`/`udp`/
`icmp`/`udp-dns`, multiple = bonding), forward **2097 → 2095** →
Save → copy **pairing code**. Iran panel → Tunnels → WatTunnel →
Import pairing code → paste → Save. Client config uses Iran
address port **2097**, SNI/Host unchanged; it can run beside
EZTunnel Iran 2095 → foreign 2095 because only listen ports must be
unique, target 2095 is shared. Open carrier port/protocol in
foreign firewall/security group exactly as chosen: TCP carriers
TCP, UDP/KCP-like UDP, ICMP needs ICMP rule, GRE/IPIP/shaped need
custom IP protocol (47/4/41/50/97/115 etc.), not just a port.
Raw/shaped carriers need public IPv4 both ends and usually fail
behind NAT. Shaped carriers and `ptcp`/`spray` are single-carrier
only. Generated config sets `pairing: false`; upstream Wat web
panel, manager and auto/Scepter pairing are never enabled. Test
button on Iran entry runs upstream speedtest through metrics.

WatTunnel is a separate program by its own authors
(https://github.com/JohnWatsoon/WatTunnel), pinned v4.6.4 and run
unmodified; see `NOTICE` and `licenses/wattunnel-LICENSE.txt` (MIT).

**Rakhsh:** install binary on both servers (menu **37** or
`XUI_INSTALL_RAKHSH=true`). Foreign panel → Tunnels → Rakhsh →
Create → role **Exit (foreign)**, peer host = foreign public IP,
carrier port **17000**, carrier e.g. `wss` (all 23 selectable:
tcp/tls/ws/wss/quic/quicv2/kcp, raw faketcp/l2tcp/icmp/spoof, and
12 Shabdiz carriers), lanes **4**, resume on, forward
**2098 → 2095** → Save → copy **pairing code**. Iran panel →
Tunnels → Rakhsh → Import pairing code → paste → Save. Client
config uses Iran address port **2098**, SNI/Host unchanged, beside
EZTunnel/WatTunnel. Open carrier TCP/UDP port on listening side;
raw/Shabdiz carriers need custom IP-protocol security-group rules
(GRE 47, ESP 50, IPIP 4, 6to4 41, EtherIP 97, L2TP 115, MPLS 137,
braid SCTP/DCCP/UDP-Lite) and public IPv4 both ends. Shabdiz
replaces session: exactly one **UDP** forward, no lanes/resume.
Upstream `rakhsh-control` web panel is not installed; panel talks
only to local Unix control socket for status/speedtest. Pairing
code contains token + Noise identity keys — private channel only.

Rakhsh (incl. Shabdiz) is a separate program by its own authors
(https://github.com/CluvexStudio/rakhsh), pinned v0.2.0 and run
unmodified; see `NOTICE` and `licenses/rakhsh-LICENSE.txt`
(AGPL-3.0).

**NipoVPN:** install binary on both servers (menu **38** or
`XUI_INSTALL_NIPO=true`; Debian/Ubuntu amd64/arm64, `libyaml-cpp`
dependency installed by the setup). Foreign panel → Tunnels →
NipoVPN → Create → role **Foreign (exit / server)**, peer host =
foreign public IPv4/hostname, server port **8448** (open **TCP
8448** in firewall/security group), users e.g. `user1` with
optional monthly limit `2GB`, AES on, TLS on, polling mode
(direct tunnel off) → Save → **Pairing code** (pick user) → copy.
Iran panel → Tunnels → NipoVPN → Import pairing code → paste →
Save. Agent proxy is `127.0.0.1:10809` (mixed HTTP/SOCKS5, UDP
included); forward **2099 → 127.0.0.1:2095** is on by default, so
a client config copied from the foreign VLESS inbound works with
address = Iran IP/domain, port **2099**, SNI/Host/path unchanged,
beside EZTunnel/WatTunnel/Rakhsh. **Test** on the Iran profile
proves agent → foreign → forward target. Settings AES/TLS/tunnel
mode/traffic/fake URLs must match on both sides (pairing carries
them). The agent dials the foreign IP directly (hostname is
resolved to IPv4; `agent.serverIp` is IPv4 only): no CDN, so a
whitelist shutdown still blocks it and CDN fronting is untested.
Polling disguises best; direct tunnel is faster but only the
first request is disguised — keep TLS on with it.

PC/Android without the Iran panel: on the exit (or entry) profile
click **PC / Android agent** → pick user → Generate. PC: download
the NipoVPN client from the upstream releases, put `config.yaml`
next to it, run `nipovpn agent config.yaml`, set app/browser proxy
to `127.0.0.1:8080`. Android: install the NipoVPN app and import
the `nipovpn://` link or scan the QR code. The config/link contain
the secret user token — delete the file after import, never post
it. Pairing code contains a user token too — private channel only.
Upstream web dashboard is not installed/exposed.

NipoVPN is a separate program by its own authors
(https://github.com/MortezaBashsiz/nipovpn), pinned v3.2.0 and run
unmodified; see `NOTICE` and `licenses/nipovpn-LICENSE.txt`
(GPL-3.0).

**XDRIVE (Google Drive relay):** no extra binary to install, but
Xray must be **26.11.8 or newer** on both servers (the section
warns when it is not; mux + VLESS encryption are set up
automatically). Client and server never connect directly: both
sides poll the same Google Drive folder, so the foreign IP is
never dialled. Polling latency makes it fine for browsing/video
and bad for gaming/calls, and Google quota/request caps can
throttle or stop it.

Use a **dedicated Google account** and your **own Cloud project**
only — never a personal account: the required full Drive scope
(`https://www.googleapis.com/auth/drive`) can read, write and
delete every file in that account. Foreign panel → Tunnels →
XDRIVE → Create → role **Foreign (exit)** and follow the Google
wizard in the form: create/select your Cloud project, enable the
Drive API, Google Auth Platform audience **External** and
**Publish** the app to Production (in Testing the refresh token
dies after 7 days), Data Access scope
`https://www.googleapis.com/auth/drive`, Clients → Web
application OAuth client with redirect URI
`https://developers.google.com/oauthplayground`, then OAuth
Playground with your own credentials (offline) to get the refresh
token, and a new empty Drive folder (copy the folder ID from its
URL). Paste client ID / client secret / refresh token / folder
ID into the form → **Test Google credentials** → Save → **Pairing
code** → copy. No firewall port is opened for XDRIVE (the exit
port is fake and never listened on). Iran panel → Tunnels →
XDRIVE → Import pairing code → paste → Save; forward
**2100 → 127.0.0.1:2095** is on by default, so a client config
copied from the foreign VLESS inbound works with address = Iran
IP/domain, port **2100**, SNI/Host/path unchanged. **Test** on
the Iran profile proves the Drive round-trip.

PC/Android without the Iran panel: on the exit (or entry)
profile click **PC / Android config** → pick PC or Android →
Generate → download and follow the generated instructions (local
SOCKS5 default `127.0.0.1:10808`). Android needs an app whose
Xray core is 26.11.8+ with mux + VLESS encryption; older cores
will not connect. The pairing code and exported config contain
the Google credentials and tunnel secrets — panel-to-panel /
private channel only, delete the file after import, never post
them.

**VLESS Reverse 3x-ui:** no extra install (Xray built-in). Iran
panel → Tunnels → VLESS Reverse 3x-ui → Create → role **Entry
(Iran)**, entry host = Iran public IP/domain, transport TCP (or
WS/XHTTP for CDN), reverse port **8443** and user port **443**
(defaults only — if used, panel suggests free ports and both are
editable), client address = Arvan edge domain, SNI/Host = your
domain → Save → copy **pairing code**. Foreign panel → Tunnels →
VLESS Reverse 3x-ui → Import → paste → Save. Open Iran TCP
reverse+user ports (or Arvan origin ports). Client link button on
Iran entry gives user config. Pairing code/client link contain
UUIDs — private channel only.

Entry TLS cert (SSL section in the entry form), pick one:
**Existing paths** — cert/key files already on the Iran server.
**DNS-01 Arvan API** — domain + email + Arvan API token (+ optional
wildcard/zone) → Issue; panel creates the TXT record, fills
cert/key paths, and auto-renews before expiry (token kept on the
Iran server for renewal only). **Manual TXT** — Issue shows the TXT
name/value; add it at your DNS provider, wait for propagation,
click Verify; renew by hand the same way (Renew button). **Import
transfer code** — on the foreign panel (any panel, no entry profile
needed) click **Export cert bundle**, enter domain + cert/key paths
+ a password, copy the code; on the Iran entry form choose Import,
paste code + password → Import fills the paths. **Paste PEM** —
paste fullchain cert + private key directly. Transfer code contains
the private key: private channel only, delete after import. Expiry
date/days left/issuer show in the form and on the entry card.

Backup note: panel DB export/import restores WatTunnel/Rakhsh
profile rows/secrets; also back up `/etc/wattunnel` and
`/etc/rakhsh` with `/etc/x-ui` for generated configs/keys.
XDRIVE secrets are encrypted with `xdrive.key` next to the panel
DB — that key file must travel with the DB backup, or the stored
Google credentials cannot be decrypted on the new server.

---

Fork of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) · GPL-3.0, see [LICENSE](LICENSE).
