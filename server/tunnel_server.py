#!/usr/bin/env python3
import argparse
import base64
import collections
import fcntl
import hashlib
import json
import os
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

TYPE_NONE = 0x00
TYPE_AUTH_REQ = 0x01
TYPE_AUTH_OK = 0x02
TYPE_AUTH_ERR = 0x03
TYPE_IP_PACKET = 0x04
TYPE_PING = 0x05
TYPE_PONG = 0x06
TYPE_CLOSE = 0x07

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
MAX_FRAME_SIZE = 65535
WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DNS_DOWN_CHUNK = 180


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_http_headers(sock, initial=b"", max_bytes=16384):
    buf = bytearray(initial)
    while len(buf) < max_bytes:
        if buf.endswith(b"\r\n\r\n"):
            return bytes(buf).decode("iso-8859-1")
        b = sock.recv(1)
        if not b:
            raise EOFError("incomplete HTTP headers")
        buf.extend(b)
    raise ValueError("HTTP headers too large")


def b32_decode_nopad(text):
    clean = text.lower().replace("=", "")
    if not clean:
        return b""
    pad = (-len(clean)) % 8
    return base64.b32decode((clean + ("=" * pad)).upper())


def encode_frame(ftype, payload=b""):
    if len(payload) > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    return struct.pack("!BH", ftype, len(payload)) + payload


def decode_frame(raw):
    if len(raw) < 3:
        raise ValueError("truncated frame")
    ftype, length = struct.unpack("!BH", raw[:3])
    if 3 + length > len(raw):
        raise ValueError("incomplete frame payload")
    return ftype, raw[3 : 3 + length]


def read_stream_frame(sock, first_byte=b""):
    if first_byte:
        hdr = first_byte + recv_exact(sock, 2)
    else:
        hdr = recv_exact(sock, 3)
    ftype, length = struct.unpack("!BH", hdr)
    if length > MAX_FRAME_SIZE:
        raise ValueError("invalid frame length")
    payload = recv_exact(sock, length) if length else b""
    return ftype, payload


def send_stream_frame(sock, lock, ftype, payload=b""):
    data = encode_frame(ftype, payload)
    with lock:
        sock.sendall(data)


def send_ws_binary(sock, lock, payload):
    length = len(payload)
    hdr = bytearray([0x82])
    if length <= 125:
        hdr.append(length)
    elif length <= 65535:
        hdr.append(126)
        hdr.extend(struct.pack("!H", length))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", length))
    with lock:
        sock.sendall(bytes(hdr) + payload)


def recv_ws_binary(sock, lock):
    assembly = bytearray()
    assembling = False
    while True:
        b0, b1 = recv_exact(sock, 2)
        fin = (b0 & 0x80) != 0
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", recv_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", recv_exact(sock, 8))[0]
        if length > MAX_FRAME_SIZE + 128:
            raise ValueError("ws frame too large")
        mask = recv_exact(sock, 4) if masked else None
        body = bytearray(recv_exact(sock, length)) if length else bytearray()
        if mask:
            for i in range(length):
                body[i] ^= mask[i & 3]
        if opcode == 0x08:
            raise EOFError("ws close")
        if opcode == 0x09:
            with lock:
                hdr = bytes([0x8A, len(body)]) if len(body) <= 125 else bytes([0x8A, 126]) + struct.pack("!H", len(body))
                sock.sendall(hdr + bytes(body))
            continue
        if opcode == 0x0A:
            continue
        if opcode in (0x01, 0x02):
            if fin and not assembling:
                return bytes(body)
            assembly = bytearray(body)
            assembling = True
            if fin:
                return bytes(assembly)
        elif opcode == 0x00 and assembling:
            assembly.extend(body)
            if fin:
                return bytes(assembly)


class TunRouter:
    def __init__(self, dev_name="tun0", server_ip="10.8.0.1", mtu=1400, dns="8.8.8.8"):
        self.dev_name = dev_name
        self.server_ip = server_ip
        self.mtu = mtu
        self.dns = dns
        self.prefix = ".".join(server_ip.split(".")[:3])
        self.fd = None
        self.write_lock = threading.Lock()
        self.lock = threading.Lock()
        self.ip_pool = [f"{self.prefix}.{i}" for i in range(2, 255)]
        self.ip_to_sender = {}
        self.running = False

    def open(self):
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", self.dev_name.encode("ascii"), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, ifr)
        subprocess.run(["ip", "addr", "flush", "dev", self.dev_name], check=False)
        subprocess.run(["ip", "addr", "add", f"{self.server_ip}/24", "dev", self.dev_name], check=True)
        subprocess.run(["ip", "link", "set", "dev", self.dev_name, "mtu", str(self.mtu), "up"], check=True)
        self.running = True
        threading.Thread(target=self._read_loop, daemon=True).start()
        print(f"[TUN] Up: {self.dev_name} ({self.server_ip}/24, MTU={self.mtu})", flush=True)

    def allocate_ip(self, send_fn):
        with self.lock:
            for ip in self.ip_pool:
                if ip not in self.ip_to_sender:
                    self.ip_to_sender[ip] = send_fn
                    return ip
        return None

    def release_ip(self, ip):
        with self.lock:
            self.ip_to_sender.pop(ip, None)

    def write_packet(self, expected_src_ip, pkt):
        if self.fd is None or len(pkt) < 20:
            return
        if (pkt[0] >> 4) != 4:
            return
        src_ip = socket.inet_ntoa(pkt[12:16])
        if src_ip != expected_src_ip:
            return
        with self.write_lock:
            try:
                os.write(self.fd, pkt)
            except OSError:
                pass

    def _read_loop(self):
        while self.running and self.fd is not None:
            try:
                r, _, _ = select.select([self.fd], [], [], 1.0)
                if not r:
                    continue
                pkt = os.read(self.fd, 65535)
                if len(pkt) < 20 or (pkt[0] >> 4) != 4:
                    continue
                dst_ip = socket.inet_ntoa(pkt[16:20])
                with self.lock:
                    sender = self.ip_to_sender.get(dst_ip)
                if sender:
                    try:
                        sender(pkt)
                    except Exception:
                        pass
            except OSError:
                break

    def close(self):
        self.running = False
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


class TunnelServer:
    def __init__(self, args):
        self.args = args
        self.router = TunRouter(args.tun, args.tun_ip, args.mtu, args.dns)
        self.users = {}
        if args.user:
            self.users[args.user] = args.password or ""
        self.running = True

        self.udp_lock = threading.Lock()
        self.udp_sessions = {}
        self.udp_next_sid = 100

        self.dns_lock = threading.Lock()
        self.dns_sessions = {}
        self.dns_auth_chunks = {}
        self.dns_next_sid = 200
        self.dns_msg_seq = 1

    def check_auth(self, obj):
        if not self.users:
            return True
        u = str(obj.get("user", ""))
        p = str(obj.get("pass", ""))
        return u in self.users and self.users[u] == p

    def handle_stream_client(self, conn, addr, label):
        lock = threading.Lock()
        assigned_ip = None
        is_ws = False
        try:
            conn.settimeout(20.0)
            first = conn.recv(1)
            if not first:
                return

            pending_first = b""
            if first[0] in (ord("G"), ord("P"), ord("C"), ord("H")):
                hdr_text = read_http_headers(conn, first)
                lines = hdr_text.split("\r\n")
                first_line = lines[0] if lines else ""
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()

                if hdrs.get("upgrade", "").lower() == "websocket":
                    key = hdrs.get("sec-websocket-key", "")
                    accept = base64.b64encode(
                        hashlib.sha1((key + WS_MAGIC).encode("ascii")).digest()
                    ).decode("ascii")
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    with lock:
                        conn.sendall(resp.encode("ascii"))
                    is_ws = True
                else:
                    if first_line.upper().startswith("CONNECT "):
                        resp = "HTTP/1.1 200 Connection Established\r\n\r\n"
                    else:
                        resp = (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: freedom-tunnel\r\n"
                            "Connection: Upgrade\r\n\r\n"
                        )
                    with lock:
                        conn.sendall(resp.encode("ascii"))
            else:
                pending_first = first

            def read_f():
                if is_ws:
                    return decode_frame(recv_ws_binary(conn, lock))
                nonlocal pending_first
                fb = pending_first
                pending_first = b""
                return read_stream_frame(conn, fb)

            def send_f(ftype, payload=b""):
                if is_ws:
                    send_ws_binary(conn, lock, encode_frame(ftype, payload))
                else:
                    send_stream_frame(conn, lock, ftype, payload)

            ftype, payload = read_f()
            if ftype != TYPE_AUTH_REQ:
                send_f(TYPE_AUTH_ERR, b"AUTH_REQ expected")
                return
            auth_obj = json.loads(payload.decode("utf-8"))
            if not self.check_auth(auth_obj):
                send_f(TYPE_AUTH_ERR, "بيانات الدخول غير صحيحة".encode("utf-8"))
                return

            assigned_ip = self.router.allocate_ip(lambda pkt: send_f(TYPE_IP_PACKET, pkt))
            if not assigned_ip:
                send_f(TYPE_AUTH_ERR, b"No free tunnel IPs")
                return

            mtu = max(576, min(self.args.mtu, int(auth_obj.get("mtu", self.args.mtu))))
            ok = json.dumps({
                "ip": assigned_ip,
                "netmask": "255.255.255.0",
                "mtu": mtu,
                "dns": self.args.dns
            }).encode("utf-8")
            send_f(TYPE_AUTH_OK, ok)
            conn.settimeout(None)
            print(f"[{label}] Connected {addr} -> {assigned_ip} (ws={is_ws})", flush=True)

            while self.running:
                ft, pl = read_f()
                if ft == TYPE_IP_PACKET:
                    self.router.write_packet(assigned_ip, pl)
                elif ft == TYPE_PING:
                    send_f(TYPE_PONG, pl)
                elif ft == TYPE_CLOSE:
                    break
        except Exception as exc:
            print(f"[{label}] Closed {addr}: {exc}", flush=True)
        finally:
            if assigned_ip:
                self.router.release_ip(assigned_ip)
            try:
                conn.close()
            except Exception:
                pass

    def serve_tcp(self, port, use_tls=False):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(128)
        ssl_ctx = None
        if use_tls:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(self.args.cert, self.args.key)
        label = "TLS" if use_tls else "TCP"
        print(f"[{label}] Listening on 0.0.0.0:{port}", flush=True)

        while self.running:
            try:
                conn, addr = srv.accept()
                if ssl_ctx:
                    def wrap_and_handle(c=conn, a=addr):
                        try:
                            sc = ssl_ctx.wrap_socket(c, server_side=True)
                            self.handle_stream_client(sc, a, label)
                        except Exception as e:
                            print(f"[{label}] TLS handshake error {a}: {e}", flush=True)
                            try:
                                c.close()
                            except Exception:
                                pass
                    threading.Thread(target=wrap_and_handle, daemon=True).start()
                else:
                    threading.Thread(
                        target=self.handle_stream_client, args=(conn, addr, label), daemon=True
                    ).start()
            except OSError:
                break

    def serve_udp(self, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(1.0)
        print(f"[UDP] Listening on 0.0.0.0:{port}", flush=True)

        while self.running:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                now = time.time()
                with self.udp_lock:
                    expired = [sid for sid, s in self.udp_sessions.items() if now - s["last"] > 90]
                    for sid in expired:
                        ip = self.udp_sessions.pop(sid)["ip"]
                        self.router.release_ip(ip)
                continue
            except OSError:
                break

            if len(data) < 5:
                continue
            sid, ftype = struct.unpack("!IB", data[:5])
            payload = data[5:]

            if ftype == TYPE_AUTH_REQ:
                try:
                    auth_obj = json.loads(payload.decode("utf-8"))
                    if not self.check_auth(auth_obj):
                        sock.sendto(struct.pack("!IB", 0, TYPE_AUTH_ERR) + b"Invalid credentials", addr)
                        continue
                    with self.udp_lock:
                        self.udp_next_sid += 1
                        new_sid = self.udp_next_sid
                    ip = self.router.allocate_ip(
                        lambda pkt, s=new_sid: self._udp_send_ip(sock, s, pkt)
                    )
                    if not ip:
                        sock.sendto(struct.pack("!IB", 0, TYPE_AUTH_ERR) + b"No free IP", addr)
                        continue
                    with self.udp_lock:
                        self.udp_sessions[new_sid] = {"ip": ip, "addr": addr, "last": time.time()}
                    ok = json.dumps({
                        "ip": ip, "netmask": "255.255.255.0",
                        "mtu": min(1280, self.args.mtu), "dns": self.args.dns
                    }).encode("utf-8")
                    sock.sendto(struct.pack("!IB", new_sid, TYPE_AUTH_OK) + ok, addr)
                    print(f"[UDP] Connected {addr} sid={new_sid} -> {ip}", flush=True)
                except Exception as exc:
                    print(f"[UDP] Auth error {addr}: {exc}", flush=True)
                continue

            with self.udp_lock:
                sess = self.udp_sessions.get(sid)
                if not sess:
                    continue
                sess["addr"] = addr
                sess["last"] = time.time()
                ip = sess["ip"]

            if ftype == TYPE_IP_PACKET:
                self.router.write_packet(ip, payload)
            elif ftype == TYPE_PING:
                sock.sendto(struct.pack("!IB", sid, TYPE_PONG) + payload, addr)
            elif ftype == TYPE_CLOSE:
                with self.udp_lock:
                    self.udp_sessions.pop(sid, None)
                self.router.release_ip(ip)

    def _udp_send_ip(self, sock, sid, pkt):
        with self.udp_lock:
            sess = self.udp_sessions.get(sid)
            addr = sess["addr"] if sess else None
        if addr:
            sock.sendto(struct.pack("!IB", sid, TYPE_IP_PACKET) + pkt, addr)

    def _next_dns_msg(self):
        self.dns_msg_seq = (self.dns_msg_seq + 1) & 0xFFFF
        return self.dns_msg_seq or 1

    def _enqueue_dns_down(self, sess, frame_type, payload):
        msg_id = self._next_dns_msg()
        if not payload:
            sess["down_q"].append((msg_id, 0, 1, frame_type, b""))
            return
        chunks = [payload[i : i + DNS_DOWN_CHUNK] for i in range(0, len(payload), DNS_DOWN_CHUNK)]
        total = len(chunks)
        for idx, ch in enumerate(chunks):
            sess["down_q"].append((msg_id, idx, total, frame_type, ch))

    def _parse_dns_question(self, data):
        if len(data) < 12:
            return None
        tx_id = data[:2]
        qd = struct.unpack("!H", data[4:6])[0]
        if qd < 1:
            return None
        pos = 12
        labels = []
        while pos < len(data):
            ln = data[pos]
            pos += 1
            if ln == 0:
                break
            if pos + ln > len(data):
                return None
            labels.append(data[pos : pos + ln].decode("ascii", errors="ignore"))
            pos += ln
        if pos + 4 > len(data):
            return None
        q_end = pos + 4
        q_section = data[12:q_end]
        return tx_id, q_section, labels

    def _build_dns_txt_reply(self, tx_id, q_section, txt_bytes):
        header = tx_id + struct.pack("!HHHHH", 0x8180, 1, 1 if txt_bytes is not None else 0, 0, 0)
        if txt_bytes is None:
            return header + q_section
        rdata = bytearray()
        for i in range(0, len(txt_bytes), 200):
            part = txt_bytes[i : i + 200]
            rdata.append(len(part))
            rdata.extend(part)
        if not rdata:
            rdata.append(0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 0, len(rdata)) + bytes(rdata)
        return header + q_section + answer

    def serve_dns(self, port):
        domain = self.args.dns_domain.strip(".").lower()
        dom_labels = domain.split(".")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(1.0)
        print(f"[DNS] Listening on 0.0.0.0:{port} for *.{domain}", flush=True)

        while self.running:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                now = time.time()
                with self.dns_lock:
                    expired = [sid for sid, s in self.dns_sessions.items() if now - s["last"] > 120]
                    for sid in expired:
                        self.router.release_ip(self.dns_sessions.pop(sid)["ip"])
                    exp_auth = [k for k, v in self.dns_auth_chunks.items() if now - v["t"] > 20]
                    for k in exp_auth:
                        self.dns_auth_chunks.pop(k, None)
                continue
            except OSError:
                break

            parsed = self._parse_dns_question(data)
            if not parsed:
                continue
            tx_id, q_section, labels = parsed
            low = [lbl.lower() for lbl in labels]
            if len(low) <= len(dom_labels) or low[-len(dom_labels) :] != dom_labels:
                sock.sendto(self._build_dns_txt_reply(tx_id, q_section, b""), addr)
                continue

            sub = low[: -len(dom_labels)]
            hdr = sub[0]
            if len(hdr) != 13:
                sock.sendto(self._build_dns_txt_reply(tx_id, q_section, b""), addr)
                continue

            try:
                sid = int(hdr[0:4], 16)
                tchar = hdr[4]
                msg_id = int(hdr[5:9], 16)
                idx = int(hdr[9:11], 16)
                tot = int(hdr[11:13], 16)
                chunk = b32_decode_nopad("".join(sub[1:]))
            except Exception:
                sock.sendto(self._build_dns_txt_reply(tx_id, q_section, b""), addr)
                continue

            resp_b64 = b""
            if tchar == "a":
                complete_auth = None
                with self.dns_lock:
                    entry = self.dns_auth_chunks.setdefault(msg_id, {"tot": tot, "parts": {}, "t": time.time()})
                    entry["parts"][idx] = chunk
                    if len(entry["parts"]) >= entry["tot"]:
                        complete_auth = b"".join(entry["parts"][i] for i in range(entry["tot"]))
                        self.dns_auth_chunks.pop(msg_id, None)
                if complete_auth is not None:
                    try:
                        auth_obj = json.loads(complete_auth.decode("utf-8"))
                        if not self.check_auth(auth_obj):
                            raw_err = b"Invalid credentials"
                            pkt = struct.pack("!BHBBBH", 0, 1, 0, 1, TYPE_AUTH_ERR, len(raw_err)) + raw_err
                            resp_b64 = base64.b64encode(pkt)
                        else:
                            with self.dns_lock:
                                self.dns_next_sid = (self.dns_next_sid + 1) & 0xFFFF or 201
                                new_sid = self.dns_next_sid
                                sess = {
                                    "ip": None,
                                    "last": time.time(),
                                    "up": {},
                                    "down_q": collections.deque(maxlen=400),
                                }
                                ip = self.router.allocate_ip(
                                    lambda p, s=sess: self._enqueue_dns_down(s, TYPE_IP_PACKET, p)
                                )
                                if not ip:
                                    raw_err = b"No free IP"
                                    pkt = struct.pack("!BHBBBH", 0, 1, 0, 1, TYPE_AUTH_ERR, len(raw_err)) + raw_err
                                    resp_b64 = base64.b64encode(pkt)
                                else:
                                    sess["ip"] = ip
                                    self.dns_sessions[new_sid] = sess
                                    ok = json.dumps({
                                        "ip": ip, "netmask": "255.255.255.0",
                                        "mtu": min(1200, self.args.mtu),
                                        "dns": self.args.dns,
                                        "sid": new_sid
                                    }).encode("utf-8")
                                    pkt = struct.pack("!BHBBBH", 0, 1, 0, 1, TYPE_AUTH_OK, len(ok)) + ok
                                    resp_b64 = base64.b64encode(pkt)
                                    print(f"[DNS] Connected {addr} sid={new_sid:04x} -> {ip}", flush=True)
                    except Exception as exc:
                        print(f"[DNS] Auth parse error: {exc}", flush=True)
            else:
                with self.dns_lock:
                    sess = self.dns_sessions.get(sid)
                    if sess:
                        sess["last"] = time.time()
                        if tchar == "d":
                            up_entry = sess["up"].setdefault(msg_id, {"tot": tot, "parts": {}, "t": time.time()})
                            up_entry["parts"][idx] = chunk
                            if len(up_entry["parts"]) >= up_entry["tot"]:
                                full = b"".join(up_entry["parts"][i] for i in range(up_entry["tot"]))
                                sess["up"].pop(msg_id, None)
                                self.router.write_packet(sess["ip"], full)
                        elif tchar == "k":
                            self._enqueue_dns_down(sess, TYPE_PONG, chunk)
                        elif tchar == "c":
                            self.router.release_ip(sess["ip"])
                            self.dns_sessions.pop(sid, None)
                            sess = None

                        if sess and sess["down_q"]:
                            d_mid, d_idx, d_tot, d_ft, d_pl = sess["down_q"].popleft()
                            flags = 1 if sess["down_q"] else 0
                            pkt = struct.pack("!BHBBBH", flags, d_mid, d_idx, d_tot, d_ft, len(d_pl)) + d_pl
                            resp_b64 = base64.b64encode(pkt)
                        elif sess:
                            pkt = struct.pack("!BHBBBH", 0, 0, 0, 1, TYPE_NONE, 0)
                            resp_b64 = base64.b64encode(pkt)

            sock.sendto(self._build_dns_txt_reply(tx_id, q_section, resp_b64), addr)

    def run(self):
        self.router.open()
        threads = []
        if self.args.tcp_port:
            threads.append(threading.Thread(target=self.serve_tcp, args=(self.args.tcp_port, False), daemon=True))
        if self.args.tls_port and self.args.cert and self.args.key:
            threads.append(threading.Thread(target=self.serve_tcp, args=(self.args.tls_port, True), daemon=True))
        if self.args.udp_port:
            threads.append(threading.Thread(target=self.serve_udp, args=(self.args.udp_port,), daemon=True))
        if self.args.dns_port and self.args.dns_domain:
            threads.append(threading.Thread(target=self.serve_dns, args=(self.args.dns_port,), daemon=True))
        for t in threads:
            t.start()
        try:
            while self.running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.running = False
            self.router.close()


def main():
    parser = argparse.ArgumentParser(description="FreedomTunnel Companion Server")
    parser.add_argument("--tun", default="tun0")
    parser.add_argument("--tun-ip", default="10.8.0.1")
    parser.add_argument("--mtu", type=int, default=1400)
    parser.add_argument("--dns", default="8.8.8.8")
    parser.add_argument("--tcp-port", type=int, default=80)
    parser.add_argument("--tls-port", type=int, default=443)
    parser.add_argument("--cert", default="")
    parser.add_argument("--key", default="")
    parser.add_argument("--udp-port", type=int, default=1194)
    parser.add_argument("--dns-port", type=int, default=0)
    parser.add_argument("--dns-domain", default="")
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    args = parser.parse_args()

    def stop_handler(_sig, _frame):
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop_handler)
    server = TunnelServer(args)
    server.run()


if __name__ == "__main__":
    main()
