FROM alpine:3.21

ARG MIHOMO_VERSION=v1.19.36
ARG CADDY_VERSION=2.11.9

# US residential broadband relay node (converted from sg-home-node), single container:
# Mihomo (VLESS+WS inbound on 127.0.0.1:10086 -> VPN Gate US residential OpenVPN fallback pool)
# + Caddy (public HTTP/WS entry on $PORT at /us and /health).
RUN apk add --no-cache ca-certificates curl gzip tar \
 && mkdir -p /app \
 && curl -fsSL -o /tmp/mihomo.gz "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-amd64-${MIHOMO_VERSION}.gz" \
 && gunzip -c /tmp/mihomo.gz > /app/mihomo \
 && curl -fsSL -o /tmp/caddy.tgz "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_amd64.tar.gz" \
 && tar -xzf /tmp/caddy.tgz -C /app caddy \
 && rm -f /tmp/mihomo.gz /tmp/caddy.tgz \
 && chmod 755 /app/mihomo /app/caddy \
 && /app/mihomo -v && /app/caddy version

WORKDIR /app
COPY config.yaml.tmpl Caddyfile start.sh /app/
RUN chmod 755 /app/start.sh && sed -i 's/$//' /app/start.sh /app/Caddyfile

ENV PORT=8080
EXPOSE 8080
CMD ["/app/start.sh"]
