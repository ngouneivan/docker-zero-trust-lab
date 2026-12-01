#!/usr/bin/env python3
"""
Collecteur de Flow Logs pour le TP 4.

Lit les paquets envoyés par iptables vers la cible NFLOG (sockets netlink,
sans dépendance externe) et écrit une ligne par paquet, au format :

  2026-11-30T13:05:01Z  router  REJECT  tcp  203.0.113.66:41234 -> 10.0.3.10:5432  NACL-data-in-*

Le préfixe NFLOG défini dans iptables est de la forme "<ACTION> <REGLE>".
C'est l'équivalent simplifié des VPC Flow Logs (AWS) / VNet Flow Logs (Azure).
"""
import argparse
import datetime
import errno
import os
import socket
import struct
import sys

NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET = 0
NFULNL_MSG_CONFIG = 1
NLM_F_REQUEST = 0x1
NLM_F_ACK = 0x4
NLMSG_ERROR = 0x2
NLMSG_DONE = 0x3

NFULA_CFG_CMD = 1
NFULA_CFG_MODE = 2
NFULA_CFG_TIMEOUT = 4
NFULA_CFG_QTHRESH = 5
NFULNL_CFG_CMD_BIND = 1
NFULNL_CFG_CMD_PF_BIND = 3
NFULNL_CFG_CMD_PF_UNBIND = 4
NFULNL_COPY_PACKET = 2

NFULA_PAYLOAD = 9
NFULA_PREFIX = 10

PROTOS = {1: "icmp", 6: "tcp", 17: "udp"}


def nlattr(atype, payload):
    length = 4 + len(payload)
    pad = (4 - length % 4) % 4
    return struct.pack("=HH", length, atype) + payload + b"\0" * pad


def config_msg(seq, group, attrs, family=socket.AF_UNSPEC):
    body = struct.pack("=BBH", family, 0, socket.htons(group)) + b"".join(attrs)
    hdr = struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG,
                      NLM_F_REQUEST | NLM_F_ACK, seq, 0)
    return hdr + body


def check_ack(sock):
    data = sock.recv(65536)
    length, mtype, flags, seq, pid = struct.unpack_from("=IHHII", data, 0)
    if mtype == NLMSG_ERROR:
        err = struct.unpack_from("=i", data, 16)[0]
        if err != 0:
            raise OSError(-err, os.strerror(-err))


def parse_attrs(data, offset, end):
    attrs = {}
    while offset + 4 <= end:
        alen, atype = struct.unpack_from("=HH", data, offset)
        if alen < 4:
            break
        attrs[atype & 0x3FFF] = data[offset + 4: offset + alen]
        offset += (alen + 3) & ~3
    return attrs


def describe_ip(pkt):
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return "?", "?", "?"
    ihl = (pkt[0] & 0x0F) * 4
    proto = pkt[9]
    src = socket.inet_ntoa(pkt[12:16])
    dst = socket.inet_ntoa(pkt[16:20])
    pname = PROTOS.get(proto, str(proto))
    if proto in (6, 17) and len(pkt) >= ihl + 4:
        sport, dport = struct.unpack_from("!HH", pkt, ihl)
        return pname, f"{src}:{sport}", f"{dst}:{dport}"
    return pname, src, dst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="nom de la source (router, sg-web...)")
    ap.add_argument("--group", type=int, action="append", required=True, help="groupe NFLOG")
    ap.add_argument("--out", required=True, help="fichier de sortie")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.bind((0, 0))

    seq = 1
    # Liaison historique à la famille IPv4 (ignorée par les noyaux récents)
    for cmd in (NFULNL_CFG_CMD_PF_UNBIND, NFULNL_CFG_CMD_PF_BIND):
        sock.send(config_msg(seq, 0, [nlattr(NFULA_CFG_CMD, struct.pack("=B", cmd))], socket.AF_INET))
        seq += 1
        try:
            check_ack(sock)
        except OSError:
            pass
    for group in args.group:
        for attrs in (
            [nlattr(NFULA_CFG_CMD, struct.pack("=B", NFULNL_CFG_CMD_BIND))],
            [nlattr(NFULA_CFG_MODE, struct.pack("!IBB", 128, NFULNL_COPY_PACKET, 0))],
            [nlattr(NFULA_CFG_TIMEOUT, struct.pack("!I", 5))],
            [nlattr(NFULA_CFG_QTHRESH, struct.pack("!I", 1))],
        ):
            sock.send(config_msg(seq, group, attrs))
            seq += 1
            check_ack(sock)

    out = open(args.out, "a", buffering=1, encoding="utf-8")
    print(f"[flowlog] {args.name} : écoute des groupes NFLOG {args.group} -> {args.out}",
          file=sys.stderr, flush=True)

    while True:
        try:
            data = sock.recv(1 << 16)
        except OSError as e:
            if e.errno == errno.ENOBUFS:
                continue
            raise
        offset = 0
        while offset + 16 <= len(data):
            length, mtype, flags, mseq, pid = struct.unpack_from("=IHHII", data, offset)
            if length < 16:
                break
            if mtype == ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET):
                attrs = parse_attrs(data, offset + 20, offset + length)
                prefix = attrs.get(NFULA_PREFIX, b"").split(b"\0")[0].decode(errors="replace")
                action, _, rule = prefix.partition(" ")
                proto, src, dst = describe_ip(attrs.get(NFULA_PAYLOAD, b""))
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                line = f"{ts}  {args.name:<10} {action or '?':<7} {proto:<4} {src} -> {dst}  {rule or '-'}"
                out.write(line + "\n")
                print(line, flush=True)
            offset += (length + 3) & ~3


if __name__ == "__main__":
    main()
