#!/usr/bin/env python3
"""Check SOCKS5 UDP ASSOCIATE on vpn-manager (no dependencies, stdlib only).

Usage (from the host or the LAN):
    python3 test-udp-associate.py <HOST> 1080          # the client's group: its rule, otherwise the default group
A group routed through Tor answers 0x07.

Step 1: TCP handshake + UDP ASSOCIATE; expects 0x00 (success),
0x07 (command not supported) means no UDP on this path.
Step 2 (if step 1 succeeds): sends a real DNS query A example.com to 1.1.1.1
through the UDP relay; the answer must come back through the VPN tunnel.
"""
import socket, struct, sys

REP = {0x00:"SUCCESS", 0x01:"general failure", 0x02:"not allowed", 0x03:"network unreachable",
       0x04:"host unreachable", 0x05:"connection refused", 0x06:"TTL expired",
       0x07:"COMMAND NOT SUPPORTED (no UDP on this path)", 0x08:"address type not supported"}

def dns_query(name):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)  # A, IN

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1080

    tcp = socket.create_connection((host, port), timeout=10)
    tcp.sendall(b"\x05\x01\x00")
    assert tcp.recv(2) == b"\x05\x00", "SOCKS5 greeting failed"
    tcp.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)  # UDP ASSOCIATE 0.0.0.0:0
    rep = tcp.recv(10)
    code = rep[1]
    print(f"UDP ASSOCIATE → 0x{code:02x} ({REP.get(code, '?')})")
    if code != 0x00:
        sys.exit(1)
    bnd_host, bnd_port = socket.inet_ntoa(rep[4:8]), struct.unpack(">H", rep[8:10])[0]
    if bnd_host in ("0.0.0.0", "127.0.0.1"):
        bnd_host = host
    print(f"UDP relay: {bnd_host}:{bnd_port}")

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(10)
    payload = dns_query("example.com")
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack(">H", 53) + payload
    udp.sendto(pkt, (bnd_host, bnd_port))
    try:
        data, _ = udp.recvfrom(4096)
    except socket.timeout:
        print("NO ANSWER: the relay is open but the datagram did not come back "
              "(check udp:true in xray / vpn-manager logs)")
        sys.exit(2)
    dns = data[10:]  # strip the SOCKS5 UDP header (atyp 0x01)
    ancount = struct.unpack(">H", dns[6:8])[0]
    print(f"DNS answer via VPN received: {len(dns)}b, answers={ancount}")
    print("OK — UDP (DNS) passes through the SOCKS5 tunnel")

if __name__ == "__main__":
    main()
