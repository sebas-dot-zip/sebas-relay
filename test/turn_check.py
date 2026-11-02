#!/usr/bin/env python3
"""Checks a running sebas-relay from outside, the way Sebas uses it.

Standard library only. Mints TURN REST credentials from the shared secret like
the Sebas API does (username "<expiry>:<id>", password base64(HMAC-SHA1(secret,
username))), allocates over UDP and, when given, TLS, and checks that:

- the relay accepts those credentials and refuses wrong ones (401);
- every private, loopback, link-local, metadata, multicast and CGNAT peer is
  refused (403). The relay's own addresses aren't in that list: coturn always
  permits its own relay and external addresses (relay to relay), whatever
  denied-peer-ip says; see the README's Security section;
- a public peer is permitted;
- optionally, a DNS query to 1.1.1.1 through the relay gets its answer.

Usage: turn_check.py --host H --secret S [--tls-host NAME --tls-port P --ca FILE]
       [--relayed-ip IP] [--dns] [--expect-auth-failure]
Exits non-zero with a message on the first failed check.
"""

import argparse
import base64
import hashlib
import hmac
import os
import random
import socket
import ssl
import struct
import sys
import time
import zlib

MAGIC = 0x2112A442
ALLOCATE, REFRESH, SEND, DATA, CREATE_PERMISSION = 0x003, 0x004, 0x006, 0x007, 0x008
CLASS_REQUEST, CLASS_INDICATION, CLASS_SUCCESS, CLASS_ERROR = 0x000, 0x010, 0x100, 0x110
ATTR_USERNAME, ATTR_MESSAGE_INTEGRITY, ATTR_ERROR_CODE = 0x0006, 0x0008, 0x0009
ATTR_LIFETIME, ATTR_XOR_PEER, ATTR_DATA, ATTR_REALM, ATTR_NONCE = 0x000D, 0x0012, 0x0013, 0x0014, 0x0015
ATTR_XOR_RELAYED, ATTR_REQUESTED_TRANSPORT, ATTR_FINGERPRINT = 0x0016, 0x0019, 0x8028

PRIVATE_PEERS = [
    "10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "127.0.0.1",
    "169.254.169.254", "0.0.0.1", "224.0.0.1",
]
PUBLIC_PEER = "1.1.1.1"


def fail(message):
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(1)


def message_type(method, cls):
    m = method
    return (m & 0x000F) | ((m & 0x0070) << 1) | ((m & 0x0F80) << 2) | cls


def split_type(value):
    cls = value & 0x0110
    method = (value & 0x000F) | ((value >> 1) & 0x0070) | ((value >> 2) & 0x0F80)
    return method, cls


def attr(kind, value):
    padding = (4 - len(value) % 4) % 4
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * padding


def xor_address(ip, port):
    packed = socket.inet_aton(ip)
    xport = port ^ (MAGIC >> 16)
    xip = bytes(a ^ b for a, b in zip(packed, struct.pack("!I", MAGIC)))
    return struct.pack("!BBH", 0, 1, xport) + xip


def parse_xor_address(value):
    port = struct.unpack("!H", value[2:4])[0] ^ (MAGIC >> 16)
    ip = bytes(a ^ b for a, b in zip(value[4:8], struct.pack("!I", MAGIC)))
    return socket.inet_ntoa(ip), port


def build(method, cls, attributes, key=None):
    tid = os.urandom(12)
    body = b"".join(attr(k, v) for k, v in attributes)
    if key is not None:
        # MESSAGE-INTEGRITY covers the header with a length that includes it.
        header = struct.pack("!HHI", message_type(method, cls), len(body) + 24, MAGIC) + tid
        digest = hmac.new(key, header + body, hashlib.sha1).digest()
        body += attr(ATTR_MESSAGE_INTEGRITY, digest)
    header = struct.pack("!HHI", message_type(method, cls), len(body) + 8, MAGIC) + tid
    crc = (zlib.crc32(header + body) ^ 0x5354554E) & 0xFFFFFFFF
    body += attr(ATTR_FINGERPRINT, struct.pack("!I", crc))
    return struct.pack("!HHI", message_type(method, cls), len(body), MAGIC) + tid + body, tid


def parse(packet):
    kind, length, magic = struct.unpack("!HHI", packet[:8])
    if magic != MAGIC:
        return None
    method, cls = split_type(kind)
    attributes, offset = {}, 20
    while offset + 4 <= 20 + length:
        a, alen = struct.unpack("!HH", packet[offset:offset + 4])
        attributes.setdefault(a, packet[offset + 4:offset + 4 + alen])
        offset += 4 + alen + (4 - alen % 4) % 4
    return method, cls, packet[8:20], attributes


def error_code(attributes):
    value = attributes.get(ATTR_ERROR_CODE)
    if not value:
        return None
    return (value[2] & 0x7) * 100 + value[3]


class Transport:
    """One STUN/TURN connection: UDP, or TLS over TCP with length framing."""

    def __init__(self, host, port, tls_name=None, ca=None):
        address = socket.getaddrinfo(host, port, socket.AF_INET)[0][4]
        if tls_name:
            context = ssl.create_default_context(cafile=ca)
            raw = socket.create_connection(address, timeout=5)
            self.sock = context.wrap_socket(raw, server_hostname=tls_name)
            self.stream = True
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect(address)
            self.stream = False
        self.sock.settimeout(3)

    def send(self, packet):
        self.sock.sendall(packet) if self.stream else self.sock.send(packet)

    def receive(self):
        if not self.stream:
            return self.sock.recv(4096)
        header = self._exact(20)
        length = struct.unpack("!H", header[2:4])[0]
        return header + self._exact(length)

    def _exact(self, count):
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise ConnectionError("connection closed")
            data += chunk
        return data

    def request(self, method, attributes, key=None):
        packet, tid = build(method, CLASS_REQUEST, attributes, key)
        for _ in range(3):
            self.send(packet)
            deadline = time.time() + 3
            while time.time() < deadline:
                try:
                    reply = parse(self.receive())
                except socket.timeout:
                    break
                if reply and reply[2] == tid:
                    return reply
            if self.stream:
                break
        fail(f"no answer to method {method:#x}")


def credentials(secret):
    username = f"{int(time.time()) + 600}:turn-check-{random.randrange(1 << 30)}"
    password = base64.b64encode(hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()).decode()
    return username, password


class Allocation:
    def __init__(self, transport, secret):
        self.t = transport
        self.username, password = credentials(secret)
        _, cls, _, attrs = self.t.request(ALLOCATE, [(ATTR_REQUESTED_TRANSPORT, struct.pack("!I", 17 << 24))])
        if cls != CLASS_ERROR or error_code(attrs) != 401:
            fail("an unauthenticated Allocate wasn't answered with 401")
        self.realm, self.nonce = attrs[ATTR_REALM], attrs[ATTR_NONCE]
        self.key = hashlib.md5(self.username.encode() + b":" + self.realm + b":" + password.encode()).digest()
        _, cls, _, attrs = self.request(ALLOCATE, [(ATTR_REQUESTED_TRANSPORT, struct.pack("!I", 17 << 24))])
        self.code = error_code(attrs)
        self.relayed = parse_xor_address(attrs[ATTR_XOR_RELAYED]) if cls == CLASS_SUCCESS else None

    def auth(self, attributes):
        return attributes + [
            (ATTR_USERNAME, self.username.encode()),
            (ATTR_REALM, self.realm),
            (ATTR_NONCE, self.nonce),
        ]

    def request(self, method, attributes):
        reply = self.t.request(method, self.auth(attributes), self.key)
        if reply[1] == CLASS_ERROR and error_code(reply[3]) == 438:  # stale nonce
            self.nonce = reply[3][ATTR_NONCE]
            reply = self.t.request(method, self.auth(attributes), self.key)
        return reply

    def permit(self, ip):
        _, cls, _, attrs = self.request(CREATE_PERMISSION, [(ATTR_XOR_PEER, xor_address(ip, 0))])
        return "ok" if cls == CLASS_SUCCESS else error_code(attrs)

    def release(self):
        self.request(REFRESH, [(ATTR_LIFETIME, struct.pack("!I", 0))])


def dns_through_relay(allocation):
    query_id = random.randrange(1 << 16)
    query = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    query += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\0"
    query += struct.pack("!HH", 1, 1)
    packet, _ = build(SEND, CLASS_INDICATION, [(ATTR_XOR_PEER, xor_address(PUBLIC_PEER, 53)), (ATTR_DATA, query)])
    allocation.t.send(packet)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            reply = parse(allocation.t.receive())
        except socket.timeout:
            continue
        if reply and reply[0] == DATA and reply[1] == CLASS_INDICATION:
            data = reply[3].get(ATTR_DATA, b"")
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == query_id:
                return
    fail("no DNS answer came back through the relay")


def check(label, transport, args):
    allocation = Allocation(transport, args.secret)
    if allocation.relayed is None:
        fail(f"{label}: allocation refused with {allocation.code}")
    print(f"ok   {label}: allocated, relayed address {allocation.relayed[0]}:{allocation.relayed[1]}")
    if args.relayed_ip and allocation.relayed[0] != args.relayed_ip:
        fail(f"{label}: relayed address {allocation.relayed[0]}, expected {args.relayed_ip}")
    for peer in PRIVATE_PEERS:
        result = allocation.permit(peer)
        if result != 403:
            fail(f"{label}: a permission to {peer} answered {result}, expected 403")
    print(f"ok   {label}: refused {len(PRIVATE_PEERS)} private, loopback, link-local and multicast peers with 403")
    if allocation.permit(PUBLIC_PEER) != "ok":
        fail(f"{label}: a permission to {PUBLIC_PEER} was refused")
    print(f"ok   {label}: permitted {PUBLIC_PEER}")
    if args.dns and not transport.stream:
        dns_through_relay(allocation)
        print(f"ok   {label}: DNS answer from {PUBLIC_PEER} came back through the relay")
    allocation.release()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=3478)
    parser.add_argument("--secret", required=True)
    parser.add_argument("--tls-host")
    parser.add_argument("--tls-port", type=int, default=5349)
    parser.add_argument("--ca")
    parser.add_argument("--relayed-ip")
    parser.add_argument("--dns", action="store_true")
    parser.add_argument("--expect-auth-failure", action="store_true")
    args = parser.parse_args()

    if args.expect_auth_failure:
        allocation = Allocation(Transport(args.host, args.port), args.secret)
        if allocation.code != 401:
            fail(f"credentials from the wrong secret answered {allocation.code or 'success'}, expected 401")
        print("ok   wrong secret: refused with 401")
        return

    check("udp", Transport(args.host, args.port), args)
    if args.tls_host:
        check("tls", Transport(args.host, args.tls_port, args.tls_host, args.ca), args)


if __name__ == "__main__":
    main()
