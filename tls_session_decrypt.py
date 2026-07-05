#!/usr/bin/env python3
"""
tls_session_decrypt.py  -  TLS 1.2 session decryptor (keylog-driven)

Decrypts TLS 1.2 (AES-GCM) application data from a pcap/pcapng that carries an
embedded TLS key log (pcapng Decryption Secrets Block) or an external
SSLKEYLOGFILE. Written to recover the plaintext ZOHOMURK C2 exchange from a
Recorded Future Triage capture and confirm the OAuth response
({"error":"inactive_client"}) without a MITM proxy.

Defensive CTI use only. Reads captures; never contacts any host.
TLP:CLEAR  -  github.com/yankywilson

Deps:  pip install scapy cryptography
Usage: python3 tls_session_decrypt.py <capture.pcapng> [--keylog keys.txt] \
                                       [--server-ip 204.141.42.100] [--port 443]

Notes:
  - Supports AES-128/256-GCM suites (0xC02F/0xC030/0xC02B/0xC02C/0x009C/0x009D),
    which cover the observed Zoho (ZGS) endpoints. TLS 1.3 and CBC not handled.
  - The master secret is taken directly from CLIENT_RANDOM keylog lines, so no
    key-exchange math is required.
"""
import sys, struct, hmac, hashlib, argparse
from collections import defaultdict
from scapy.all import PcapNgReader, PcapReader, IP, TCP, Raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUITES = {  # id -> (prf_hash, enc_key_len)
    0xC02F: ("sha256", 16), 0x009C: ("sha256", 16), 0xC02B: ("sha256", 16),
    0xC030: ("sha384", 32), 0x009D: ("sha384", 32), 0xC02C: ("sha384", 32),
}


def load_keylog_from_text(path):
    keys = {}
    with open(path) as fh:
        for line in fh:
            p = line.split()
            if len(p) == 3 and p[0] == "CLIENT_RANDOM":
                keys[p[1].lower()] = bytes.fromhex(p[2])
    return keys


def load_keylog_from_pcapng(path):
    """Parse pcapng Decryption Secrets Blocks (type 0x0000000A)."""
    data = open(path, "rb").read()
    keys, off = {}, 0
    while off + 8 <= len(data):
        btype = struct.unpack("<I", data[off:off + 4])[0]
        blen = struct.unpack("<I", data[off + 4:off + 8])[0]
        if blen < 12 or off + blen > len(data):
            break
        if btype == 0x0000000A:
            body = data[off + 8:off + blen - 4]
            secret = body[8:8 + struct.unpack("<I", body[4:8])[0]]
            for line in secret.decode("ascii", "replace").splitlines():
                p = line.split()
                if len(p) == 3 and p[0] == "CLIENT_RANDOM":
                    keys[p[1].lower()] = bytes.fromhex(p[2])
        off += blen
    return keys


def p_hash(secret, seed, size, h):
    out, a = b"", seed
    while len(out) < size:
        a = hmac.new(secret, a, h).digest()
        out += hmac.new(secret, a + seed, h).digest()
    return out[:size]


def reader(path):
    try:
        return PcapNgReader(path)
    except Exception:
        return PcapReader(path)


def records(stream):
    i, out = 0, []
    while i + 5 <= len(stream):
        ct, ver = stream[i], stream[i + 1:i + 3]
        ln = int.from_bytes(stream[i + 3:i + 5], "big")
        if ln == 0 or ln > 0x5000 or ver[0] != 3:
            break
        out.append((ct, ver, stream[i + 5:i + 5 + ln]))
        i += 5 + ln
    return out


def build_stream(seq_map):
    out, nxt = b"", None
    for seq in sorted(seq_map):
        if nxt is None or seq >= nxt:
            out += seq_map[seq]
            nxt = seq + len(seq_map[seq])
    return out


def decrypt_dir(recs, key, iv):
    """Decrypt one direction's application_data records (GCM). seq starts at 0
    on the first record after ChangeCipherSpec."""
    seq, started, out = -1, False, []
    for ct, ver, b in recs:
        if ct == 20:  # ChangeCipherSpec
            started, seq = True, 0
            continue
        if not started:
            continue
        try:
            plen = len(b) - 8 - 16
            aad = struct.pack(">Q", seq) + bytes([ct]) + ver + struct.pack(">H", plen)
            pt = AESGCM(key).decrypt(iv + b[:8], b[8:], aad)
            seq += 1
            if ct == 23:
                out.append(pt)
        except Exception:
            seq += 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--keylog")
    ap.add_argument("--server-ip")
    ap.add_argument("--port", type=int, default=443)
    args = ap.parse_args()

    keys = load_keylog_from_text(args.keylog) if args.keylog else load_keylog_from_pcapng(args.pcap)
    if not keys:
        sys.exit("No CLIENT_RANDOM keys found (need embedded DSB or --keylog).")
    print(f"[+] loaded {len(keys)} session key(s)")

    conns = defaultdict(lambda: {"c2s": {}, "s2c": {}})
    for pkt in reader(args.pcap):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        ip, tcp = pkt[IP], pkt[TCP]
        load = bytes(tcp[Raw].load)
        if tcp.dport == args.port:
            key, d = (ip.src, tcp.sport, ip.dst, args.port), "c2s"
        elif tcp.sport == args.port:
            key, d = (ip.dst, tcp.dport, ip.src, args.port), "s2c"
        else:
            continue
        conns[key][d][tcp.seq] = load

    for (cli, sp, srv, dp), dirs in conns.items():
        if args.server_ip and srv != args.server_ip:
            continue
        rc, rs = records(build_stream(dirs["c2s"])), records(build_stream(dirs["s2c"]))
        cr = next((b[6:38] for ct, _, b in rc if ct == 22 and b and b[0] == 1), None)
        sh = next(((b[6:38], b) for ct, _, b in rs if ct == 22 and b and b[0] == 2), None)
        if not cr or not sh or cr.hex() not in keys:
            continue
        sr, shb = sh
        sidlen = shb[38]
        suite = int.from_bytes(shb[39 + sidlen:41 + sidlen], "big")
        if suite not in SUITES:
            continue
        hname, klen = SUITES[suite]
        h = getattr(hashlib, hname)
        kb = p_hash(keys[cr.hex()], b"key expansion" + sr + cr, 2 * klen + 8, h)
        cwk, swk = kb[:klen], kb[klen:2 * klen]
        civ, siv = kb[2 * klen:2 * klen + 4], kb[2 * klen + 4:2 * klen + 8]

        print(f"\n=== {cli}:{sp} -> {srv}:{dp}  suite={hex(suite)} ===")
        for pt in decrypt_dir(rc, cwk, civ):
            t = pt.decode("latin1")
            if t.startswith(("GET ", "POST ", "PUT ")):
                print("  -> " + t.split("\r\n", 1)[0])
            elif "grant_type" in t:
                print("  -> body: " + t.split("\r\n\r\n", 1)[-1][:200])
        for pt in decrypt_dir(rs, swk, siv):
            t = pt.decode("latin1")
            status = t.split("\r\n", 1)[0]
            body = t.split("\r\n\r\n", 1)[-1][:160] if "\r\n\r\n" in t else ""
            if status.startswith("HTTP/"):
                print(f"  <- {status} | {body}")


if __name__ == "__main__":
    main()
