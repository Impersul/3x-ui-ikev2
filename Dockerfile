# ========================================================
# Stage: Frontend (Vite)
# ========================================================
FROM --platform=$BUILDPLATFORM node:26-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
COPY internal/web/translation /src/internal/web/translation
RUN npm run build

# ========================================================
# Stage: Builder
# ========================================================
FROM golang:1.27-alpine AS builder
WORKDIR /app
ARG TARGETARCH
ARG TARGETVARIANT

RUN apk --no-cache --update add \
  build-base \
  gcc \
  curl \
  unzip

COPY . .
COPY --from=frontend /src/internal/web/dist ./internal/web/dist

ENV CGO_ENABLED=1
ENV CGO_CFLAGS="-D_LARGEFILE64_SOURCE"
RUN go build -ldflags "-w -s" -o build/x-ui .
RUN ./DockerInit.sh "$TARGETARCH" "$TARGETVARIANT"

# ========================================================
# Stage: Final Image of 3x-ui
# ========================================================
FROM alpine
ENV TZ=Asia/Tehran
WORKDIR /app

RUN apk add --no-cache --update \
  ca-certificates \
  tzdata \
  fail2ban \
  bash \
  curl \
  openssl \
  strongswan \
  openvpn \
  ocserv \
  python3 \
  iptables

COPY --from=builder /app/build/ /app/
COPY --from=builder /app/DockerEntrypoint.sh /app/
COPY --from=builder /app/x-ui.sh /usr/bin/x-ui
COPY --from=builder /app/internal/web/translation /app/internal/web/translation


# Configure fail2ban
RUN rm -f /etc/fail2ban/jail.d/alpine-ssh.conf \
  && cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local \
  && sed -i "s/^\[ssh\]$/&\nenabled = false/" /etc/fail2ban/jail.local \
  && sed -i "s/^\[sshd\]$/&\nenabled = false/" /etc/fail2ban/jail.local \
  && sed -i "s/#allowipv6 = auto/allowipv6 = auto/g" /etc/fail2ban/fail2ban.conf

RUN chmod +x \
  /app/DockerEntrypoint.sh \
  /app/x-ui \
  /usr/bin/x-ui

ENV XUI_IN_DOCKER="true"
ENV XUI_MAIN_FOLDER="/app"
ENV XUI_ENABLE_FAIL2BAN="true"
ENV XUI_ENABLE_IKEV2="false"
ENV XUI_ENABLE_OPENVPN="false"
ENV XUI_ENABLE_DNSTUNNEL="false"
ENV XUI_ENABLE_GOOSE="false"
ENV XUI_ENABLE_OPENCONNECT="false"
ENV XUI_ENABLE_WATTUNNEL="false"
ENV XUI_ENABLE_RAKHSH="false"
ENV XUI_ENABLE_NIPO="false"
ENV XUI_DB_TYPE=""
ENV XUI_DB_DSN=""
EXPOSE 2053
EXPOSE 500/udp 4500/udp
# OpenVPN default port; publish your configured UDP port instead if the
# inbound uses UDP or a custom port.
EXPOSE 443/tcp
# DNS Tunnel runs inside the panel process; publish both 53/udp and
# 53/tcp and delegate a subdomain to this host (NS/A records, see README).
EXPOSE 53/udp 53/tcp
# GooseRelay exit default port; publish it so Google Apps Script can reach
# the exit profile. Entry SOCKS5 stays on 127.0.0.1 inside the container.
EXPOSE 8446/tcp
# OpenConnect (ocserv) default port; publish your configured port instead
# if the inbound uses a custom port. DTLS needs the UDP side too.
EXPOSE 8447/tcp 8447/udp
# WatTunnel/Rakhsh profiles are systemd services and do not run in
# Docker; use x-ui menus 36/37 on a normal host. Default carrier
# ports 18443 / 17000 would need publishing per profile.
EXPOSE 18443/tcp 18443/udp 17000/tcp 17000/udp
VOLUME [ "/etc/x-ui" ]
CMD [ "./x-ui" ]
ENTRYPOINT [ "/app/DockerEntrypoint.sh" ]
