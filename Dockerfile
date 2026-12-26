FROM alpine:3.21

# Singapore Singtel broadband relay node, single container:
#   gateway.py on 0.0.0.0:$PORT (/health, /sg websocket VLESS+WS inbound,
#   userspace SSTP/PPP + userspace TCP, no TUN/root)
#   -> VPN Gate volunteer SSTP relay 118.200.133.91:1990 -> Internet
# TLS is terminated by the hosting platform in front of $PORT.
RUN apk add --no-cache ca-certificates python3 && python3 --version

WORKDIR /app
COPY gateway.py probe_vpngate_sstp.py start.sh /app/
RUN chmod 755 /app/start.sh && sed -i 's/\r$//' /app/start.sh \
 && python3 -m py_compile /app/gateway.py /app/probe_vpngate_sstp.py

ENV PORT=8080 \
    SSTP_HOST=118.200.133.91 \
    SSTP_PORT=1990 \
    WS_PATH=/sg \
    PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["/app/start.sh"]
