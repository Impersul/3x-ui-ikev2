#!/bin/sh

# Start fail2ban with the 3x-ipl jail
if [ "$XUI_ENABLE_FAIL2BAN" = "true" ]; then
    LOG_FOLDER="${XUI_LOG_FOLDER:-/var/log/x-ui}"
    mkdir -p "$LOG_FOLDER"
    touch "$LOG_FOLDER/3xipl.log" "$LOG_FOLDER/3xipl-banned.log"

    mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d /etc/fail2ban/action.d

    cat > /etc/fail2ban/jail.d/3x-ipl.conf << EOF
[3x-ipl]
enabled=true
backend=auto
filter=3x-ipl
action=3x-ipl
logpath=$LOG_FOLDER/3xipl.log
maxretry=1
findtime=32
bantime=30m
EOF

    cat > /etc/fail2ban/filter.d/3x-ipl.conf << 'EOF'
[Definition]
datepattern = ^%%Y/%%m/%%d %%H:%%M:%%S
failregex   = \[LIMIT_IP\]\s*Email\s*=\s*<F-USER>.+</F-USER>\s*\|\|\s*Disconnecting OLD IP\s*=\s*<ADDR>\s*\|\|\s*Timestamp\s*=\s*\d+
ignoreregex =
EOF

    # Ports to exempt from the ban so an over-limit proxy client can never lock
    # the administrator out of SSH or the panel. The ban still covers every other
    # TCP port (including all Xray inbounds), so IP-limit keeps working for inbounds
    # added later without regenerating these files.
    SSH_PORTS=$(grep -oE '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config 2>/dev/null | grep -oE '[0-9]+' | paste -sd, -)
    [ -z "$SSH_PORTS" ] && SSH_PORTS="22"
    PANEL_PORT=$(/app/x-ui setting -show 2>/dev/null | grep -Eo 'port: .+' | awk '{print $2}')
    EXEMPT_PORTS="$SSH_PORTS"
    [ -n "$PANEL_PORT" ] && EXEMPT_PORTS="$EXEMPT_PORTS,$PANEL_PORT"

    cat > /etc/fail2ban/action.d/3x-ipl.conf << EOF
[INCLUDES]
before = iptables-allports.conf

[Definition]
actionstart = <iptables> -N f2b-<name>
              <iptables> -A f2b-<name> -j <returntype>
              <iptables> -I <chain> -j f2b-<name>

actionstop = <iptables> -D <chain> -j f2b-<name>
             <actionflush>
             <iptables> -X f2b-<name>

actioncheck = <iptables> -n -L <chain> | grep -q 'f2b-<name>[ \t]'

actionban = <iptables> -I f2b-<name> 1 -s <ip> -p tcp -m multiport ! --dports <exemptports> -j <blocktype>
            <iptables> -I f2b-<name> 1 -s <ip> -p udp -m multiport ! --dports <exemptports> -j <blocktype>
            echo "\$(date +"%%Y/%%m/%%d %%H:%%M:%%S")   BAN   [Email] = <F-USER> [IP] = <ip> banned for <bantime> seconds." >> $LOG_FOLDER/3xipl-banned.log

actionunban = <iptables> -D f2b-<name> -s <ip> -p tcp -m multiport ! --dports <exemptports> -j <blocktype>
              <iptables> -D f2b-<name> -s <ip> -p udp -m multiport ! --dports <exemptports> -j <blocktype>
              echo "\$(date +"%%Y/%%m/%%d %%H:%%M:%%S")   UNBAN   [Email] = <F-USER> [IP] = <ip> unbanned." >> $LOG_FOLDER/3xipl-banned.log

[Init]
name = default
chain = INPUT
exemptports = $EXEMPT_PORTS
EOF

    fail2ban-client -x start
fi

# Certificate auto-renewal: acme.sh (installed by the panel's SSL menu) relies
# on a root crontab entry, but the crontab is lost when the container is
# recreated and crond was never started. Re-register the job and run crond so
# renewals actually fire; mount /root/.acme.sh as a volume to keep acme state.
if [ -f /root/.acme.sh/acme.sh ]; then
    /root/.acme.sh/acme.sh --install-cronjob >/dev/null 2>&1
    crond
fi

# Start strongSwan (IKEv2) when enabled; the panel writes the swanctl
# fragment/certs and reloads the daemon. Needs NET_ADMIN + UDP 500/4500
# published (see docker-compose.yml) and ip_forward sysctl.
if [ "$XUI_ENABLE_IKEV2" = "true" ]; then
    mkdir -p /etc/swanctl/conf.d /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private
    if command -v ipsec >/dev/null 2>&1; then
        ipsec start
    elif command -v charon >/dev/null 2>&1; then
        charon &
    else
        echo "XUI_ENABLE_IKEV2=true but strongSwan is not installed in this image" >&2
    fi
fi

# Start OpenVPN when enabled and the panel has already written its config
# (first run: create the openvpn inbound in the panel, which writes
# /etc/openvpn/server/x-ui-openvpn.conf). Needs NET_ADMIN, the /dev/net/tun
# device, the inbound port published (default 443/tcp; UDP if configured),
# and ip_forward sysctl (see docker-compose.yml).
if [ "$XUI_ENABLE_OPENVPN" = "true" ]; then
    mkdir -p /etc/openvpn/server
    chmod 0750 /etc/openvpn/server 2>/dev/null || true
    if ! command -v openvpn >/dev/null 2>&1; then
        echo "XUI_ENABLE_OPENVPN=true but OpenVPN is not installed in this image" >&2
    elif [ -f /etc/openvpn/server/x-ui-openvpn.conf ]; then
        # Run from the config dir like openvpn-server@.service does, so
        # relative cert/key paths in the panel-written config resolve.
        (cd /etc/openvpn/server && openvpn --config /etc/openvpn/server/x-ui-openvpn.conf) &
    else
        echo "XUI_ENABLE_OPENVPN=true but /etc/openvpn/server/x-ui-openvpn.conf does not exist yet; create an openvpn inbound in the panel first" >&2
    fi
fi

# Start OpenConnect (ocserv) when enabled and the panel has already
# written its config (first run: create the openconnect inbound in the
# panel, which writes /etc/ocserv/x-ui-ocserv.conf). Needs NET_ADMIN,
# the /dev/net/tun device, the inbound port published (default
# 8447/tcp+udp), and ip_forward sysctl (see docker-compose.yml).
if [ "$XUI_ENABLE_OPENCONNECT" = "true" ]; then
    mkdir -p /etc/ocserv
    chmod 0750 /etc/ocserv 2>/dev/null || true
    if ! command -v ocserv >/dev/null 2>&1; then
        echo "XUI_ENABLE_OPENCONNECT=true but ocserv is not installed in this image" >&2
    elif [ -f /etc/ocserv/x-ui-ocserv.conf ]; then
        ocserv -c /etc/ocserv/x-ui-ocserv.conf -f &
    else
        echo "XUI_ENABLE_OPENCONNECT=true but /etc/ocserv/x-ui-ocserv.conf does not exist yet; create an openconnect inbound in the panel first" >&2
    fi
fi

# DNS Tunnel needs no daemon started here: it runs inside the panel
# process, and the panel does not read XUI_ENABLE_DNSTUNNEL (like IKEv2/OpenVPN,
# the flag only drives this entrypoint). It is therefore informational -- a
# reminder to publish 53/udp+53/tcp and delegate a subdomain (NS/A records);
# creating a dnstunnel inbound in the panel is what actually starts it, whatever
# this flag says. No TUN device, NET_ADMIN, or ip_forward is needed for it.
if [ "$XUI_ENABLE_DNSTUNNEL" = "true" ]; then
    echo "XUI_ENABLE_DNSTUNNEL=true: DNS Tunnel runs in the panel process; create a dnstunnel inbound in the panel and make sure 53/udp and 53/tcp are published and the subdomain is delegated (NS/A records)" >&2
fi

# GooseRelay profiles are systemd services on a normal host; in Docker
# there is no systemd, so profiles cannot start. The flag only prints
# this reminder (entry SOCKS5 would stay inside the container anyway).
if [ "$XUI_ENABLE_GOOSE" = "true" ]; then
    echo "XUI_ENABLE_GOOSE=true: GooseRelay profiles need systemd (x-ui menu 34 on a normal host); they do not run in Docker" >&2
fi

# WatTunnel/Rakhsh profiles are systemd services too; same reminder.
if [ "$XUI_ENABLE_WATTUNNEL" = "true" ]; then
    echo "XUI_ENABLE_WATTUNNEL=true: WatTunnel profiles need systemd (x-ui menu 36 on a normal host); they do not run in Docker" >&2
fi
if [ "$XUI_ENABLE_RAKHSH" = "true" ]; then
    echo "XUI_ENABLE_RAKHSH=true: Rakhsh profiles need systemd (x-ui menu 37 on a normal host); they do not run in Docker" >&2
fi
if [ "$XUI_ENABLE_NIPO" = "true" ]; then
    echo "XUI_ENABLE_NIPO=true: NipoVPN profiles need systemd (x-ui menu 38 on a normal host); they do not run in Docker" >&2
fi

# Run x-ui
exec /app/x-ui
