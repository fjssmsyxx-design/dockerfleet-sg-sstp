#!/usr/bin/env python3
"""
Userspace SSTP relay gateway (no TUN, no /dev/ppp, no root).

  Shadowrocket --VLESS+WS (TLS terminated by the platform)--> this process on 0.0.0.0:$PORT
        GET /health -> 200 ok, WS_PATH (/sg) -> VLESS+WS inbound, anything else -> 404
                                                   |
                                                   +--> userspace TCP/IP stack over one SSTP/PPP session
                                                        --> VPN Gate volunteer SSTP relay --> Internet

The SSTP TLS socket is owned by a single I/O thread (non-blocking, selector driven).
Other threads only enqueue outgoing SSTP packets; control/echo replies go into a
priority queue that is written before bulk data, so keepalives are never starved
and TLS records are never read and written concurrently from two threads.

The SSTP/PPP handshake is reused from probe_vpngate_sstp.py (the same userspace
client that verified the relay earlier). On top of the PPP session this file
implements a small TCP endpoint (handshake, in-order reassembly, ACK,
retransmission, FIN/RST) and multiplexes many TCP flows over the single tunnel.
The SSTP session is re-established automatically whenever it drops.
"""
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import selectors
import random
import socket
from collections import deque
import ssl
import struct
import sys
import threading
import time
import urllib.request
import uuid as uuidlib

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("probe", os.path.join(HERE, "probe_vpngate_sstp.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

SSTP_HOST = os.environ.get("SSTP_HOST", "118.200.133.91")
SSTP_PORT = int(os.environ.get("SSTP_PORT", "1990"))
SSTP_USER = os.environ.get("SSTP_USER", "vpn")
SSTP_PASS = os.environ.get("SSTP_PASS", "vpn")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("PORT") or os.environ.get("VLESS_PORT") or "8080")
WS_PATH = os.environ.get("WS_PATH", "/sg")
EXPECTED_EXIT = os.environ.get("EXPECTED_EXIT", SSTP_HOST)
UUID = os.environ.get("UUID", "").strip().lower()
MAX_FLOWS = int(os.environ.get("MAX_FLOWS", "64"))
IDLE_TIMEOUT = float(os.environ.get("FLOW_IDLE_TIMEOUT", "180"))
# Active keepalive: send a PPP LCP Echo-Request after this many seconds without a
# keepalive (or whenever nothing at all was received for that long), and declare the
# session dead if nothing is received for KEEPALIVE_REPLY_WAIT seconds after it.
KEEPALIVE_INTERVAL = float(os.environ.get("SSTP_KEEPALIVE_INTERVAL", "15"))
KEEPALIVE_REPLY_WAIT = float(os.environ.get("SSTP_KEEPALIVE_REPLY_WAIT", "10"))
SILENT_LIMIT = float(os.environ.get("SSTP_SILENT_LIMIT", "60"))
CONNECT_TIMEOUT_LIMIT = int(os.environ.get("CONNECT_TIMEOUT_LIMIT", "3"))
CONNECT_TIMEOUT_WINDOW = float(os.environ.get("CONNECT_TIMEOUT_WINDOW", "30"))

MSS = 1360
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEBUG = os.environ.get("DEBUG_GW", "") == "1"
STATS = {"rx_pkts": 0, "tx_pkts": 0, "rx_bytes": 0, "tx_bytes": 0, "echo_req": 0, "echo_reply_fail": 0,
         "retrans": 0, "ooo": 0, "bad_tcp_csum": 0, "rx_data_pkts": 0,
         "ka_sent": 0, "ka_reply": 0, "stall_reconnects": 0, "connect_timeouts": 0, "last_ctrl": None, "max_echo_gap": 0.0, "last_echo": 0.0}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def seq_lt(a, b):
    return ((a - b) & 0xFFFFFFFF) >= 0x80000000


def seq_le(a, b):
    return a == b or seq_lt(a, b)


def seq_add(a, b):
    return (a + b) & 0xFFFFFFFF


# ---------------------------------------------------------------- DNS (DoH)
_dns_cache = {}


def _doh(name):
    url = "https://1.1.1.1/dns-query?name=%s&type=A" % name
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    data = json.load(urllib.request.urlopen(req, timeout=10))
    for a in data.get("Answer", []):
        if a.get("type") == 1:
            return a["data"], int(a.get("TTL", 60))
    raise OSError("no A record for " + name)


async def resolve(name):
    try:
        socket.inet_aton(name)
        return name
    except OSError:
        pass
    hit = _dns_cache.get(name)
    if hit and hit[1] > time.time():
        return hit[0]
    ip, ttl = await asyncio.get_running_loop().run_in_executor(None, _doh, name)
    _dns_cache[name] = (ip, time.time() + max(30, min(ttl, 600)))
    return ip


# ---------------------------------------------------------------- tunnel
def call_connected(nonce, cert_der):
    """SSTP_MSG_CALL_CONNECTED with SHA256 crypto binding (PAP generates no keys, HLAK = 0)."""
    import hashlib, hmac
    ch = hashlib.sha256(cert_der).digest()
    msg = bytes((0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00, 0x68, 0x00, 0x00, 0x00, 0x02)) + nonce + ch
    zeroed = msg + bytes(32)
    cmk = hmac.new(bytes(32), b"SSTP inner method derived CMK" + bytes((32, 0)) + b"\x01", hashlib.sha256).digest()
    mac = hmac.new(cmk, zeroed, hashlib.sha256).digest()
    return msg + mac


class Tunnel:
    def __init__(self):
        self.client = None
        self.my_ip = None
        self.up = False
        self.gen = 0
        self.flows = {}          # (sport, dst_bytes, dport) -> TcpFlow
        self.used_ports = set()
        self.qlock = threading.Lock()
        self.prio_q = deque()
        self.out_q = deque()
        self.queued_bytes = 0
        self.wake_r = None
        self.wake_w = None
        self.io_stop = threading.Event()
        self.loop = None
        self.last_rx = 0.0
        self.connected_since = 0.0
        self.reconnects = 0
        self.rx_data_pkts = 0
        self.last_ka_rx = 0.0
        self.force_reason = None     # set to ask the I/O thread to drop this session
        self.ka_sent_at = 0.0        # time our last LCP echo request went out (0 = none pending)
        self.ka_last_sent = 0.0
        self.ka_rx_pkts = 0
        self.cto_silent = 0          # consecutive connect timeouts with no SSTP data received
        self.cto_times = deque()     # completion times of recent connect timeouts

    def alloc_port(self):
        for _ in range(5000):
            p = random.randint(20000, 60999)
            if p not in self.used_ports:
                self.used_ports.add(p)
                return p
        raise OSError("no free source port")

    def free_port(self, p):
        self.used_ports.discard(p)

    def send_raw(self, data, priority=False):
        """Queue an SSTP packet for the I/O thread. Never touches the TLS socket directly."""
        if self.client is None or not self.up or self.io_stop.is_set():
            raise OSError("tunnel down")
        with self.qlock:
            (self.prio_q if priority else self.out_q).append(bytes(data))
            self.queued_bytes += len(data)
        self._wake_io()

    def _wake_io(self):
        fd = self.wake_w
        if fd is not None:
            try:
                os.write(fd, b"x")
            except (BlockingIOError, OSError):
                pass

    def force_reconnect(self, reason):
        """Drop the current SSTP session now; the manager thread reconnects right away.

        Safe to call from any thread: it only sets a flag, shuts the socket down to
        unblock the I/O thread and wakes it.
        """
        if not self.up or self.force_reason is not None:
            return
        self.force_reason = reason
        STATS["stall_reconnects"] += 1
        log(reason)
        c = self.client
        sock = getattr(c, "sock", None) if c is not None else None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        self._wake_io()

    def note_connect_ok(self, gen):
        if gen == self.gen:
            self.cto_silent = 0
            self.cto_times.clear()

    def note_connect_timeout(self, gen, rx_data_at_start):
        """Circuit breaker: repeated outbound SYN timeouts while the tunnel delivers
        nothing mean the SSTP session is silently dead even if it still looks up."""
        if gen != self.gen or not self.up:
            return
        STATS["connect_timeouts"] += 1
        now = time.time()
        if (self.rx_data_pkts != rx_data_at_start):
            # the tunnel delivered data while we waited: it is alive, the destination is not
            self.cto_silent = 0
        else:
            self.cto_silent += 1
        while self.cto_times and now - self.cto_times[0][0] > CONNECT_TIMEOUT_WINDOW:
            self.cto_times.popleft()
        self.cto_times.append((now, self.rx_data_pkts == rx_data_at_start))
        # Only timeouts during which the tunnel delivered no IPv4 packet at all count:
        # if data (or ICMP errors) still arrive, the tunnel is alive and the destination
        # is simply unreachable, so reconnecting would only disrupt healthy sessions.
        silent_recent = sum(1 for _, was_silent in self.cto_times if was_silent)
        if self.cto_silent >= CONNECT_TIMEOUT_LIMIT or silent_recent >= CONNECT_TIMEOUT_LIMIT:
            log("connect-timeout circuit breaker: %d silent / %d within %.0fs" % (
                self.cto_silent, silent_recent, CONNECT_TIMEOUT_WINDOW))
            self.cto_silent = 0
            self.cto_times.clear()
            self.force_reconnect("sstp silent stall detected, forcing reconnect")

    # ---- background thread: connect / read / reconnect ----
    def start(self, loop):
        self.loop = loop
        threading.Thread(target=self._manager, daemon=True).start()

    def _manager(self):
        backoff = 2
        while True:
            c = None
            try:
                c = probe.SstpProbe(SSTP_HOST, SSTP_PORT, SSTP_USER, SSTP_PASS, timeout=20)
                t0 = time.time()
                c.connect()
                nonce_box = {}
                orig_read = c.read_packet
                def _read_capture(_c=c, _orig=orig_read, _box=nonce_box):
                    ctrl, body = _orig()
                    if ctrl and len(body) >= 44 and struct.unpack(">H", body[0:2])[0] == 0x0002:
                        # CALL_CONNECT_ACK: attribute crypto binding request, nonce at offset 12
                        _box["nonce"] = body[12:44]
                    return ctrl, body
                c.read_packet = _read_capture
                vip = c.establish()
                c.read_packet = orig_read
                if "nonce" in nonce_box:
                    c.sock.sendall(call_connected(nonce_box["nonce"], c.sock.getpeercert(True)))
                c.sock.settimeout(5)
                self.client = c
                self.my_ip = vip
                self.gen += 1
                self.up = True
                self.last_rx = time.time()
                self.last_ka_rx = self.last_rx
                self.ka_sent_at = 0.0
                self.ka_last_sent = 0.0
                self.force_reason = None
                self.cto_silent = 0
                self.cto_times.clear()
                self.connected_since = time.time()
                log("sstp up: relay %s:%d virtual_ip %s setup %.1fs gen %d" % (SSTP_HOST, SSTP_PORT, vip, time.time() - t0, self.gen))
                backoff = 2
                self._read_loop(c)
            except Exception as e:
                why = self.force_reason or ("%s: %s" % (type(e).__name__, e))
                log("sstp session ended: %s (session age %.1fs, stats %s)" % (why, time.time() - self.connected_since if self.connected_since else -1, json.dumps(STATS)))
            forced = self.force_reason is not None
            self.up = False
            self.reconnects += 1
            try:
                if c is not None:
                    c.close()
            except Exception:
                pass
            self.client = None
            if self.loop is not None:
                self.loop.call_soon_threadsafe(self._drop_all)
            if forced:
                # a detected stall: come back quickly instead of backing off
                time.sleep(0.5)
                backoff = 2
            else:
                time.sleep(backoff + random.random())
                backoff = min(backoff * 2, 30)

    def _drop_all(self):
        for f in list(self.flows.values()):
            f.abort("tunnel down")

    def _read_loop(self, c):
        """Single-threaded, non-blocking SSTP I/O loop.

        Only this thread reads from or writes to the TLS socket. Outgoing packets are
        queued by send_raw(); priority packets (SSTP/LCP/IPCP echo and control replies)
        are written before bulk data. A TLS operation that returns WANT_READ/WANT_WRITE
        is retried when the socket is ready in that direction, and a partial write is
        resumed from where it stopped, so the SSTP byte stream is never corrupted.
        """
        silent_limit = SILENT_LIMIT
        sock = c.sock
        sock.setblocking(False)
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self.wake_w, False)
        self.io_stop.clear()
        with self.qlock:
            self.prio_q.clear()
            self.out_q.clear()
            self.queued_bytes = 0
        sel = selectors.DefaultSelector()
        inbuf = bytearray(c.buf or b"")
        c.buf = b""
        tx = b""          # packet currently being written
        tx_off = 0
        want_write = False  # a read asked to wait for writability (TLS)
        want_read_for_write = False  # a write asked to wait for readability (TLS)
        try:
            while True:
                # ---- parse complete SSTP packets already buffered ----
                progressed = True
                while progressed:
                    progressed = False
                    if len(inbuf) >= 4:
                        length = struct.unpack(">H", bytes(inbuf[2:4]))[0] & 0x0FFF
                        if length < 4:
                            raise probe.SstpError("bad SSTP packet length")
                        if len(inbuf) >= length:
                            ctrl = (inbuf[1] & 1) == 1
                            body = bytes(inbuf[4:length])
                            del inbuf[:length]
                            progressed = True
                            self._on_packet(c, ctrl, body)

                # ---- pick next packet to send: finish current, then priority, then bulk ----
                if not tx:
                    with self.qlock:
                        if self.prio_q:
                            tx = self.prio_q.popleft()
                        elif self.out_q:
                            tx = self.out_q.popleft()
                        if tx:
                            self.queued_bytes -= len(tx)
                    tx_off = 0

                # ---- write ----
                write_blocked = False
                if tx and not want_read_for_write:
                    try:
                        n = sock.send(tx[tx_off:])
                        if n == 0:
                            write_blocked = True
                        tx_off += n
                        if tx_off >= len(tx):
                            STATS["tx_pkts"] += 1
                            STATS["tx_bytes"] += len(tx)
                            tx = b""
                            tx_off = 0
                        want_write = False
                    except (ssl.SSLWantWriteError, BlockingIOError):
                        write_blocked = True
                    except ssl.SSLWantReadError:
                        want_read_for_write = True
                    except ssl.SSLError as e:
                        if "temporarily unavailable" in str(e).lower():
                            write_blocked = True
                        else:
                            raise

                # ---- read ----
                if not want_write:
                    try:
                        chunk = sock.recv(65536)
                        if not chunk:
                            raise probe.SstpError("eof")
                        inbuf += chunk
                        self.last_rx = time.time()
                        want_read_for_write = False
                        continue
                    except (ssl.SSLWantReadError, BlockingIOError):
                        pass
                    except ssl.SSLWantWriteError:
                        want_write = True
                    except socket.timeout:
                        pass
                    except ssl.SSLError as e:
                        if "timed out" in str(e).lower() or "temporarily unavailable" in str(e).lower():
                            pass
                        else:
                            raise

                if self.force_reason is not None:
                    raise probe.SstpError(self.force_reason)

                now = time.time()
                # ---- active keepalive watchdog ----
                # The SoftEther relay sends SSTP Echo-Requests every ~4 s, but it does not
                # answer SSTP Echo-Requests sent by the client; it does answer PPP LCP
                # Echo-Requests. Send one every KEEPALIVE_INTERVAL seconds (and sooner when
                # the link is silent) so a half-open session is probed actively.
                if self.ka_sent_at and STATS["rx_pkts"] != self.ka_rx_pkts:
                    self.ka_sent_at = 0.0  # something came back after our echo
                if self.ka_sent_at and now - self.ka_sent_at > KEEPALIVE_REPLY_WAIT:
                    raise probe.SstpError("sstp keepalive unanswered for %.0fs (rx silence %.0fs), forcing reconnect" % (
                        now - self.ka_sent_at, now - self.last_rx))
                if not self.ka_sent_at and (now - self.ka_last_sent >= KEEPALIVE_INTERVAL
                                            or now - self.last_rx >= KEEPALIVE_INTERVAL):
                    self._send_lcp_echo()
                    self.ka_last_sent = now
                    self.ka_sent_at = now
                    self.ka_rx_pkts = STATS["rx_pkts"]

                if now - self.last_rx > silent_limit:
                    raise probe.SstpError("no data from relay for %ds" % silent_limit)

                # more queued output that is not blocked: keep going without sleeping
                if not write_blocked and not want_read_for_write:
                    with self.qlock:
                        more = bool(self.prio_q or self.out_q)
                    if tx or more:
                        continue

                # ---- wait ----
                sel.register(sock, selectors.EVENT_READ | (selectors.EVENT_WRITE if (tx or want_write) else 0))
                sel.register(self.wake_r, selectors.EVENT_READ)
                try:
                    events = sel.select(1.0)
                finally:
                    sel.unregister(sock)
                    sel.unregister(self.wake_r)
                for key, mask in events:
                    if key.fd == self.wake_r:
                        try:
                            while os.read(self.wake_r, 4096):
                                pass
                        except (BlockingIOError, OSError):
                            pass
                    else:
                        if mask & selectors.EVENT_WRITE:
                            want_write = False
                        if mask & selectors.EVENT_READ:
                            want_read_for_write = False
        finally:
            self.io_stop.set()
            sel.close()
            for fd in (self.wake_r, self.wake_w):
                try:
                    os.close(fd)
                except Exception:
                    pass
            self.wake_r = self.wake_w = None
            with self.qlock:
                self.prio_q.clear()
                self.out_q.clear()
                self.queued_bytes = 0

    def _send_lcp_echo(self):
        ident = random.randint(0, 255)
        magic = socket.inet_aton(self.my_ip) if self.my_ip else b"\x00\x00\x00\x00"
        pkt = probe.sstp_data(struct.pack(">HBBH", probe.PPP_LCP, 9, ident, 8) + magic)
        try:
            self.send_raw(pkt, priority=True)
            STATS["ka_sent"] += 1
        except Exception:
            pass

    def _on_packet(self, c, ctrl, body):
        STATS["rx_pkts"] += 1
        self.last_rx = time.time()
        STATS["rx_bytes"] += len(body)
        if ctrl:
            mtype = struct.unpack(">H", body[0:2])[0] if len(body) >= 2 else 0
            if mtype == 0x0008:  # SSTP echo request -> echo response
                STATS["echo_req"] += 1
                now_e = time.time()
                if STATS["last_echo"]:
                    STATS["max_echo_gap"] = max(STATS["max_echo_gap"], round(now_e - STATS["last_echo"], 1))
                STATS["last_echo"] = now_e
                try:
                    self.send_raw(probe.sstp_control(0x0009), priority=True)
                except Exception:
                    STATS["echo_reply_fail"] += 1
            elif mtype in (0x0005, 0x0006):
                STATS["last_ctrl"] = body.hex()
                raise probe.SstpError("relay sent SSTP abort/disconnect")
            else:
                STATS["last_ctrl"] = body[:16].hex()
            return
        ppp = c.parse_ppp(body)
        if not ppp:
            return
        proto = ppp["protocol"]
        if proto == probe.PPP_IPV4:
            STATS["rx_data_pkts"] += 1
            self.rx_data_pkts += 1
            self.loop.call_soon_threadsafe(self._dispatch_ip, ppp["ip"])
        elif proto == probe.PPP_LCP:
            code = ppp.get("code")
            if code == 9:  # echo request -> echo reply
                raw = bytearray(ppp["raw"])
                raw[2] = 10
                try:
                    self.send_raw(probe.sstp_data(bytes(raw)), priority=True)
                except Exception:
                    pass
            elif code == 1:  # re-sent configure request
                raw = bytearray(ppp["raw"])
                raw[2] = 2
                try:
                    self.send_raw(probe.sstp_data(bytes(raw)), priority=True)
                except Exception:
                    pass
            elif code == 5:  # terminate request
                raise probe.SstpError("relay sent LCP terminate")
            elif code == 10:  # echo reply to our keepalive
                STATS["ka_reply"] += 1
                self.last_ka_rx = time.time()
                self.ka_sent_at = 0.0
                if DEBUG or STATS["ka_reply"] <= 3 or STATS["ka_reply"] % 20 == 0:
                    log("sstp keepalive: lcp echo reply #%d (sent %d)" % (STATS["ka_reply"], STATS["ka_sent"]))
        elif proto == probe.PPP_IPCP and ppp.get("code") == 1:
            raw = bytearray(ppp["raw"])
            raw[2] = 2
            try:
                self.send_raw(probe.sstp_data(bytes(raw)), priority=True)
            except Exception:
                pass

    def _dispatch_ip(self, ip):
        if len(ip) < 20:
            return
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        if total < ihl or total > len(ip):
            total = len(ip)
        proto = ip[9]
        src = ip[12:16]
        if proto == 6:
            if total < ihl + 20:
                return
            dport, sport = struct.unpack(">HH", ip[ihl:ihl + 4])
            f = self.flows.get((sport, src, dport))
            if f is not None:
                f.on_tcp(ip, ihl, total)
        elif proto == 1:
            # ICMP errors (unreachable etc.) carry the original header
            if total >= ihl + 8 + 20:
                inner = ip[ihl + 8:total]
                if inner[9] == 6 and len(inner) >= 24:
                    iihl = (inner[0] & 0x0F) * 4
                    sport, dport = struct.unpack(">HH", inner[iihl:iihl + 4])
                    f = self.flows.get((sport, inner[16:20], dport))
                    if f is not None and ip[ihl] in (3, 11):
                        f.abort("icmp error type %d" % ip[ihl])


TUN = Tunnel()


def _retrieve_future_exception(fut):
    if not fut.cancelled():
        fut.exception()


# ---------------------------------------------------------------- TCP flow
class TcpFlow:
    def __init__(self, dst_ip, dport):
        self.dst_ip = dst_ip
        self.dst = socket.inet_aton(dst_ip)
        self.dport = dport
        self.sport = TUN.alloc_port()
        self.key = (self.sport, self.dst, dport)
        self.src = socket.inet_aton(TUN.my_ip)
        self.iss = random.getrandbits(32)
        self.snd_una = self.iss
        self.snd_nxt = self.iss
        self.snd_wnd = 65535
        self.rcv_nxt = None
        self.state = "CLOSED"
        self.ooo = {}
        self.unacked = []  # list of [seq, frame_bytes, last_sent, tries, end_seq]
        self.pending = bytearray()  # app data not yet segmented
        self.rx = bytearray()
        self.rx_eof = False
        self.rx_err = None
        self.app_closed = False
        self.fin_sent = False
        self.fin_seq = None
        self.peer_fin = False
        self.connected = asyncio.get_running_loop().create_future()
        # If connect() times out, the shielded future is still pending and abort() sets an
        # exception on it that nobody awaits -> "Future exception was never retrieved".
        self.connected.add_done_callback(_retrieve_future_exception)
        self.rx_event = asyncio.Event()
        self.tx_event = asyncio.Event()
        self.rto = 1.5
        self.timer_task = None
        self.gen = TUN.gen
        self.last_active = time.time()
        self.closed_at = None

    # ---- packet building ----
    def _frame(self, seq, ack, flags, payload=b""):
        tcp = struct.pack(">HHIIBBHHH", self.sport, self.dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
        ip_len = 20 + len(tcp)
        ip = struct.pack(">BBHHHBBH", 0x45, 0, ip_len, random.randint(0, 65535), 0x4000, 64, 6, 0) + self.src + self.dst
        ip = ip[:10] + struct.pack(">H", probe.checksum(ip)) + ip[12:]
        pseudo = self.src + self.dst + bytes([0, 6]) + struct.pack(">H", len(tcp))
        tcp = tcp[:16] + struct.pack(">H", probe.checksum(pseudo + tcp)) + tcp[18:]
        return probe.sstp_data(struct.pack(">H", probe.PPP_IPV4) + ip + tcp)

    def _send_frame(self, frame):
        try:
            TUN.send_raw(frame)
            return True
        except Exception as e:
            self.abort("send failed: %s" % e)
            return False

    def _send_ack(self):
        if self.rcv_nxt is not None and self.state not in ("CLOSED",):
            self._send_frame(self._frame(self.snd_nxt, self.rcv_nxt, ACK))

    # ---- lifecycle ----
    async def connect(self, timeout=20):
        if not TUN.up:
            raise OSError("tunnel down")
        self.src = socket.inet_aton(TUN.my_ip)
        self.gen = TUN.gen
        TUN.flows[self.key] = self
        self.state = "SYN_SENT"
        self.snd_nxt = seq_add(self.iss, 1)
        syn = self._frame(self.iss, 0, SYN)
        self.unacked.append([self.iss, syn, time.time(), 0, self.snd_nxt])
        self._send_frame(syn)
        self.timer_task = asyncio.get_running_loop().create_task(self._timer())
        rx_data_at_start = TUN.rx_data_pkts
        gen = self.gen
        try:
            await asyncio.wait_for(asyncio.shield(self.connected), timeout)
        except asyncio.TimeoutError:
            self.abort("connect timeout")
            TUN.note_connect_timeout(gen, rx_data_at_start)
            raise OSError("connect timeout %s:%d" % (self.dst_ip, self.dport))
        except asyncio.CancelledError:
            self.abort("connect cancelled")
            raise
        if self.connected.done() and not self.connected.cancelled() and self.connected.exception():
            raise OSError(str(self.connected.exception()))
        TUN.note_connect_ok(gen)

    def abort(self, reason):
        if self.state == "CLOSED":
            return
        if DEBUG:
            log("flow %d -> %s:%d abort: %s" % (self.sport, self.dst_ip, self.dport, reason))
        if self.state not in ("SYN_SENT",) and TUN.up and self.gen == TUN.gen and self.rcv_nxt is not None:
            try:
                TUN.send_raw(self._frame(self.snd_nxt, self.rcv_nxt, RST | ACK))
            except Exception:
                pass
        self._finish(OSError(reason))

    def _finish(self, err=None):
        self.state = "CLOSED"
        TUN.flows.pop(self.key, None)
        TUN.free_port(self.sport)
        if err is not None and self.rx_err is None:
            self.rx_err = err
        if not self.connected.done():
            self.connected.set_exception(err or OSError("closed"))
        self.rx_eof = True
        self.rx_event.set()
        self.tx_event.set()
        if self.timer_task:
            self.timer_task.cancel()

    # ---- incoming ----
    def on_tcp(self, ip, ihl, total):
        seq, ack = struct.unpack(">II", ip[ihl + 4:ihl + 12])
        off = (ip[ihl + 12] >> 4) * 4
        flags = ip[ihl + 13]
        wnd = struct.unpack(">H", ip[ihl + 14:ihl + 16])[0]
        payload = bytes(ip[ihl + off:total])
        self.last_active = time.time()

        if flags & RST:
            self._finish(OSError("connection reset by peer"))
            return

        if self.state == "SYN_SENT":
            if flags & SYN and flags & ACK:
                if ack != self.snd_nxt:
                    return
                self.rcv_nxt = seq_add(seq, 1)
                self.snd_una = ack
                self.snd_wnd = wnd
                self.unacked = [u for u in self.unacked if not seq_le(u[4], ack)]
                self.state = "ESTABLISHED"
                self._send_ack()
                if not self.connected.done():
                    self.connected.set_result(True)
                if payload:
                    self._recv_data(seq_add(seq, 1), payload)
                if flags & FIN:
                    self._recv_fin(seq_add(seq_add(seq, 1), len(payload)))
            elif flags & SYN:
                pass
            return

        if self.state == "CLOSED":
            return

        if flags & ACK:
            if seq_lt(self.snd_una, ack) and seq_le(ack, self.snd_nxt):
                self.snd_una = ack
                self.unacked = [u for u in self.unacked if not seq_le(u[4], ack)]
                self.tx_event.set()
                if self.fin_sent and self.fin_seq is not None and seq_le(seq_add(self.fin_seq, 1), ack):
                    pass
            self.snd_wnd = wnd

        if payload:
            self._recv_data(seq, payload)
        if flags & FIN:
            self._recv_fin(seq_add(seq, len(payload)))

        if self.peer_fin and self.fin_sent and not self.unacked and self.state != "CLOSED":
            # both sides closed and our FIN acked
            self._finish(None)

    def _recv_data(self, seq, payload):
        if self.rcv_nxt is None:
            return
        end = seq_add(seq, len(payload))
        if seq_le(end, self.rcv_nxt):
            self._send_ack()  # duplicate
            return
        if seq_lt(seq, self.rcv_nxt):
            payload = payload[(self.rcv_nxt - seq) & 0xFFFFFFFF:]
            seq = self.rcv_nxt
        if seq == self.rcv_nxt:
            self.rx += payload
            self.rcv_nxt = seq_add(self.rcv_nxt, len(payload))
            while self.rcv_nxt in self.ooo:
                nxt = self.ooo.pop(self.rcv_nxt)
                self.rx += nxt
                self.rcv_nxt = seq_add(self.rcv_nxt, len(nxt))
            self.rx_event.set()
        else:
            if len(self.ooo) < 512:
                old = self.ooo.get(seq)
                if old is None or len(old) < len(payload):
                    self.ooo[seq] = payload
        self._send_ack()

    def _recv_fin(self, fin_seq):
        if self.rcv_nxt is None:
            return
        if fin_seq == self.rcv_nxt or (self.rcv_nxt in self.ooo and False):
            self.rcv_nxt = seq_add(self.rcv_nxt, 1)
            self.peer_fin = True
            self.rx_eof = True
            self.rx_event.set()
        elif seq_lt(self.rcv_nxt, fin_seq):
            # FIN arrived before missing data; remember and re-check later via timer-free approach:
            self.pending_fin = fin_seq
        self._send_ack()
        if getattr(self, "pending_fin", None) is not None and self.pending_fin == self.rcv_nxt:
            self.pending_fin = None
            self.rcv_nxt = seq_add(self.rcv_nxt, 1)
            self.peer_fin = True
            self.rx_eof = True
            self.rx_event.set()
            self._send_ack()

    # ---- outgoing ----
    def _flush(self):
        if self.state != "ESTABLISHED" and not (self.state == "FIN_WAIT"):
            return
        while self.pending:
            inflight = (self.snd_nxt - self.snd_una) & 0xFFFFFFFF
            avail = self.snd_wnd - inflight if self.snd_wnd > inflight else 0
            if avail <= 0:
                break
            n = min(MSS, len(self.pending), avail)
            chunk = bytes(self.pending[:n])
            del self.pending[:n]
            frame = self._frame(self.snd_nxt, self.rcv_nxt, PSH | ACK)
            # rebuild with payload (checksum includes payload)
            frame = self._frame(self.snd_nxt, self.rcv_nxt, PSH | ACK, chunk)
            self.unacked.append([self.snd_nxt, frame, time.time(), 0, seq_add(self.snd_nxt, n)])
            self.snd_nxt = seq_add(self.snd_nxt, n)
            if not self._send_frame(frame):
                return
        if self.app_closed and not self.pending and not self.fin_sent and self.state == "ESTABLISHED":
            self.fin_sent = True
            self.fin_seq = self.snd_nxt
            frame = self._frame(self.snd_nxt, self.rcv_nxt, FIN | ACK)
            self.unacked.append([self.snd_nxt, frame, time.time(), 0, seq_add(self.snd_nxt, 1)])
            self.snd_nxt = seq_add(self.snd_nxt, 1)
            self.state = "FIN_WAIT"
            self._send_frame(frame)

    async def write(self, data):
        view = memoryview(data)
        while len(view):
            if self.state not in ("ESTABLISHED",):
                raise OSError("flow closed while writing")
            if len(self.pending) > 256 * 1024:
                self.tx_event.clear()
                try:
                    await asyncio.wait_for(self.tx_event.wait(), 30)
                except asyncio.TimeoutError:
                    pass
                continue
            n = min(len(view), 64 * 1024)
            self.pending += view[:n]
            view = view[n:]
            self._flush()
        self.last_active = time.time()

    def close_write(self):
        self.app_closed = True
        self._flush()

    async def read(self):
        while not self.rx and not self.rx_eof:
            self.rx_event.clear()
            await self.rx_event.wait()
        if self.rx:
            out = bytes(self.rx)
            self.rx.clear()
            return out
        return b""

    async def _timer(self):
        try:
            while self.state != "CLOSED":
                await asyncio.sleep(0.4)
                now = time.time()
                # pending FIN check (FIN that arrived early)
                if getattr(self, "pending_fin", None) is not None and self.pending_fin == self.rcv_nxt:
                    self._recv_fin(self.pending_fin)
                if self.unacked:
                    oldest = self.unacked[0]
                    if now - oldest[2] > self.rto * (1 + oldest[3]):
                        for u in self.unacked:
                            if now - u[2] > self.rto:
                                u[3] += 1
                                u[2] = now
                                if u[3] > 8:
                                    self.abort("retransmission limit")
                                    return
                                if not self._send_frame(u[1]):
                                    return
                if self.state == "SYN_SENT":
                    continue
                # zero-window probe
                if self.pending and self.snd_wnd == 0 and not self.unacked:
                    self._send_frame(self._frame(self.snd_nxt, self.rcv_nxt, ACK, bytes(self.pending[:1])))
                if self.pending:
                    self._flush()
                if now - self.last_active > IDLE_TIMEOUT and not self.unacked:
                    self.abort("idle timeout")
                    return
                if self.peer_fin and self.fin_sent and not self.unacked:
                    self._finish(None)
                    return
                if self.rx_err is None and self.app_closed and self.peer_fin and not self.unacked and self.fin_sent:
                    self._finish(None)
                    return
        except asyncio.CancelledError:
            pass


# ---------------------------------------------------------------- VLESS over WebSocket
def _http_response(status, body, ctype="text/plain; charset=utf-8"):
    b = body.encode()
    return ("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
            % (status, ctype, len(b))).encode() + b


async def ws_handshake(reader, writer):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    if len(head) > 16384:
        writer.write(_http_response("431 Request Header Fields Too Large", ""))
        await writer.drain()
        return None
    lines = head.decode("latin-1").split("\r\n")
    req = lines[0].split(" ")
    method = req[0].upper() if req else ""
    path = req[1] if len(req) > 1 else "/"
    headers = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    pure = path.split("?", 1)[0]
    if pure == "/health" or pure == "/health/":
        # platform health check (plain HTTP, TLS is terminated in front of $PORT)
        writer.write(_http_response("200 OK", "ok"))
        await writer.drain()
        return None
    on_ws_path = pure.rstrip("/") == WS_PATH.rstrip("/") or pure.startswith(WS_PATH.rstrip("/") + "/")
    if not on_ws_path:
        writer.write(_http_response("404 Not Found", "not found"))
        await writer.drain()
        return None
    if method != "GET":
        writer.write(_http_response("405 Method Not Allowed", ""))
        await writer.drain()
        return None
    key = headers.get("sec-websocket-key")
    if not key or "websocket" not in headers.get("upgrade", "").lower():
        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return None
    acc = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
    await writer.drain()
    early = b""
    proto = headers.get("sec-websocket-protocol")
    if proto:
        try:
            s = proto.split(",")[0].strip()
            early = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        except Exception:
            early = b""
    return early


class WsStream:
    def __init__(self, reader, writer, early=b""):
        self.r = reader
        self.w = writer
        self.buf = bytearray(early)
        self.eof = False

    async def _frame(self):
        h = await self.r.readexactly(2)
        fin = h[0] & 0x80
        op = h[0] & 0x0F
        masked = h[1] & 0x80
        ln = h[1] & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", await self.r.readexactly(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", await self.r.readexactly(8))[0]
        if ln > 16 * 1024 * 1024:
            raise OSError("ws frame too large")
        mask = await self.r.readexactly(4) if masked else None
        data = await self.r.readexactly(ln) if ln else b""
        if mask:
            data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        return fin, op, data

    async def read(self, n=65536):
        while not self.buf and not self.eof:
            try:
                fin, op, data = await self._frame()
            except (asyncio.IncompleteReadError, ConnectionError):
                self.eof = True
                break
            if op in (1, 2, 0):
                self.buf += data
            elif op == 8:
                self.eof = True
            elif op == 9:
                await self.send(data, op=10)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def readexactly(self, n):
        while len(self.buf) < n and not self.eof:
            chunk_before = len(self.buf)
            try:
                fin, op, data = await self._frame()
            except (asyncio.IncompleteReadError, ConnectionError):
                self.eof = True
                break
            if op in (1, 2, 0):
                self.buf += data
            elif op == 8:
                self.eof = True
            elif op == 9:
                await self.send(data, op=10)
        if len(self.buf) < n:
            raise asyncio.IncompleteReadError(bytes(self.buf), n)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def send(self, data, op=2):
        ln = len(data)
        if ln < 126:
            hdr = bytes([0x80 | op, ln])
        elif ln < 65536:
            hdr = bytes([0x80 | op, 126]) + struct.pack(">H", ln)
        else:
            hdr = bytes([0x80 | op, 127]) + struct.pack(">Q", ln)
        self.w.write(hdr + data)
        await self.w.drain()


async def pipe_ws_to_flow(ws, flow):
    try:
        while True:
            data = await ws.read()
            if not data:
                break
            await flow.write(data)
    except Exception:
        pass
    finally:
        flow.close_write()


async def pipe_flow_to_ws(flow, ws, writer, state):
    try:
        first = True
        while True:
            data = await flow.read()
            if first:
                first = False
                await ws.send(b"\x00\x00" + data)
                state["responded"] = True
                if not data and flow.rx_eof:
                    break
                continue
            if not data:
                break
            for i in range(0, len(data), 32 * 1024):
                await ws.send(data[i:i + 32 * 1024])
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(reader, writer):
    ws = None
    flow = None
    try:
        early = await ws_handshake(reader, writer)
        if early is None:
            return
        ws = WsStream(reader, writer, early)
        hdr = await asyncio.wait_for(ws.readexactly(1 + 16 + 1), 15)
        ver = hdr[0]
        uid = str(uuidlib.UUID(bytes=hdr[1:17]))
        m = hdr[17]
        if m:
            await ws.readexactly(m)
        rest = await ws.readexactly(1 + 2 + 1)
        cmd = rest[0]
        port = struct.unpack(">H", rest[1:3])[0]
        atyp = rest[3]
        if atyp == 1:
            host = socket.inet_ntoa(await ws.readexactly(4))
        elif atyp == 2:
            ln = (await ws.readexactly(1))[0]
            host = (await ws.readexactly(ln)).decode("idna")
        elif atyp == 3:
            await ws.readexactly(16)
            host = None
        else:
            return
        if uid != UUID:
            log("vless auth rejected")
            return
        if cmd != 1 or host is None:
            # UDP / mux / IPv6 not supported through the IPv4-only PPP tunnel
            await ws.send(b"\x00\x00")
            return
        if not TUN.up:
            log("reject %s:%d: tunnel down" % (host, port))
            return
        if len(TUN.flows) >= MAX_FLOWS:
            log("reject %s:%d: too many flows" % (host, port))
            return
        try:
            ip = await resolve(host)
        except Exception as e:
            log("dns failed %s: %s" % (host, e))
            return
        flow = TcpFlow(ip, port)
        try:
            await flow.connect()
        except Exception as e:
            log("connect %s(%s):%d failed: %s" % (host, ip, port, e))
            return
        state = {}
        t1 = asyncio.create_task(pipe_ws_to_flow(ws, flow))
        await pipe_flow_to_ws(flow, ws, writer, state)
        t1.cancel()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
        pass
    except Exception as e:
        log("handler error: %s: %s" % (type(e).__name__, e))
    finally:
        # The client side (WebSocket) is gone, so this proxied TCP connection is finished.
        # Tear the tunnel-side flow down now (RST + remove from the flow table) instead of
        # leaving it half-open until the remote stops sending or the idle timeout expires.
        if flow is not None and flow.state != "CLOSED":
            try:
                flow.abort("client side closed")
            except Exception:
                pass
        try:
            writer.close()
        except Exception:
            pass


async def status_server():
    # tiny local status endpoint for debugging (localhost only)
    async def st(reader, writer):
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except Exception:
            pass
        body = json.dumps({"sstp_up": TUN.up, "virtual_ip": TUN.my_ip, "flows": len(TUN.flows),
                           "reconnects": TUN.reconnects,
                           "rx_age": round(time.time() - TUN.last_rx, 1) if TUN.last_rx else None,
                           "ka_sent": STATS["ka_sent"], "ka_reply": STATS["ka_reply"],
                           "stall_reconnects": STATS["stall_reconnects"], "relay": "%s:%d" % (SSTP_HOST, SSTP_PORT)}).encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        try:
            await writer.drain()
        except Exception:
            pass
        writer.close()
    try:
        await asyncio.start_server(st, "127.0.0.1", int(os.environ.get("STATUS_PORT", "10087")))
    except Exception as e:
        log("status server failed:", e)


async def main():
    if not UUID:
        log("error: UUID env var is required")
        sys.exit(1)
    try:
        uuidlib.UUID(UUID)
    except Exception:
        log("error: UUID env var is not a valid UUID")
        sys.exit(1)
    loop = asyncio.get_running_loop()
    TUN.start(loop)
    server = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT)
    await status_server()
    log("listening on %s:%d: /health, vless+ws path %s" % (LISTEN_HOST, LISTEN_PORT, WS_PATH))
    # As PID 1 in the container the default SIGTERM action is ignored, so exit explicitly.
    import signal
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    async with server:
        serve = asyncio.create_task(server.serve_forever())
        await stop.wait()
        serve.cancel()
    log("shutting down")


if __name__ == "__main__":
    asyncio.run(main())
