#!/usr/bin/env python3
"""Probe both sensors from the machine "internet" and print one JSON object with the observations. Needs root and scapy."""
import collections, json, logging, random, socket, ssl, sys, time
from concurrent.futures import ThreadPoolExecutor
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import ARP, ICMP, IP, TCP, UDP, AsyncSniffer, Ether, conf, sendp

conf.verb = 0
# {interface: (hardware address and own address of the sensor)}. sensor-1 has routed addresses, sensor-2 answers ARP.
LINKS = {"site1": ("52:54:00:00:02:02", "198.18.3.2"), "site2": ("52:54:00:00:02:22", "198.51.100.2")}
RESPONDER = [f"203.0.113.{i}" for i in range(96, 104)] + [f"198.51.100.{i}" for i in range(64, 72) if i != 70]
WEB = [f"203.0.113.{i}" for i in range(48)] + [f"198.51.100.{i}" for i in range(112, 120)]
SSH = [f"203.0.113.{i}" for i in range(64, 88)] + [f"198.51.100.{i}" for i in range(104, 112)]
SILENT = [f"203.0.113.{i}" for i in range(112, 256, 7)] + [f"198.51.100.{i}" for i in range(80, 104, 3)]
random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 1)


def client():
    return f"192.0.2.{random.randint(2, 250)}"


def connect(address, port, send=b"", source=None, tls=False, limit=200):
    s = socket.socket()
    s.settimeout(6)
    s.bind((source or client(), 0))
    try:
        s.connect((address, port))
        if tls:
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            s = context.wrap_socket(s, server_hostname="shop.example")
        s.sendall(send)
        return s.recv(limit)
    except OSError as e:
        return type(e).__name__.encode()
    finally:
        s.close()


def arp(addresses):
    """Return {address: delay in ms} for the addresses that the sensor answers for."""
    replies = AsyncSniffer(iface="site2", filter=f"arp[6:2] = 2 and ether src {LINKS['site2'][0]}")
    replies.start()
    time.sleep(0.5)
    sent = {}
    for a in addresses:
        sent[a] = time.time()
        sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=a, psrc="198.51.100.1"), iface="site2")
    time.sleep(1.5)
    return {p.psrc: round((float(p.time) - sent[p.psrc]) * 1000, 1) for p in reversed(replies.stop()) if p.psrc in sent}


out = {}
lan = [f"198.51.100.{i}" for i in range(64, 128)]
claimed = arp(lan)
out["arp_answered"], out["arp_expected"] = len(claimed), len(lan) - 1
out["arp_excluded_address_claimed"] = "198.51.100.70" in claimed
out["arp_median_ms"] = sorted(claimed.values())[len(claimed) // 2] if claimed else None

get = b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
out["web"] = collections.Counter(connect(a, 80, get % a.encode())[:15].decode("latin1") for a in WEB)
out["web_tls"] = collections.Counter(connect(a, 443, get % a.encode(), tls=True)[:15].decode("latin1") for a in WEB[::8])
out["ssh"] = collections.Counter(connect(a, 22)[:8].decode("latin1") for a in SSH)
out["telnet"] = collections.Counter(len(connect(a, 23)) > 0 for a in SSH[::8])
ports = [22, 80, 443, 6443, 10250, 30000] + random.sample(range(1024, 65000), 4)
out["responder_connections"] = len(ports) * len(RESPONDER)
out["responder"] = collections.Counter(
    connect(a, p, f"probe {p}".encode()).decode("latin1") or "closed without data" for a in RESPONDER for p in ports)



def link(address):
    return "site1" if address.startswith("203.0.113.") else "site2"


probes = {name: [] for name in LINKS}
for a in SILENT + [WEB[3], WEB[-1], SSH[3], SSH[-1]]:
    def packet(ttl=64):
        return Ether(dst=LINKS[link(a)][0]) / IP(src=client(), dst=a, ttl=ttl)
    closed = 8081 if a in WEB + SSH else 22
    probes[link(a)] += [
        packet() / TCP(sport=4000, dport=closed, flags="S"), packet() / TCP(sport=4000, dport=6443, flags="S"),
        packet() / TCP(sport=4000, dport=10250, flags="S"), packet() / UDP(sport=4000, dport=1900) / b"x",
        packet() / ICMP(), packet(1) / UDP(sport=4000, dport=33434), packet(1) / TCP(sport=4000, dport=80, flags="S")]
# Packets of a sensor with the address of a client: an answer goes to one, and a probe that the sensor sends on comes from
# one. The sensors send other packets by themselves at the same time, to the controller, to DNS and to time servers.
# 192.0.2.1 is the registry of the lab.
sniffers = [AsyncSniffer(iface=name, filter=f"ip and ether src {mac} and net 192.0.2.0/24 and not host 192.0.2.1")
            for name, (mac, _) in LINKS.items()]
for s in sniffers:
    s.start()
time.sleep(0.5)
for name, packets in probes.items():
    sendp(packets, iface=name)
time.sleep(4)
out["silent_probes"] = sum(map(len, probes.values()))
out["silent_answers"] = collections.Counter(
    p.sprintf("%IP.src% {TCP:TCP %TCP.flags%}{ICMP:ICMP %ICMP.type%}{UDP:UDP %UDP.dport%}") for s in sniffers for p in s.stop())

ports = [(address, p) for _, address in LINKS.values() for p in (22, 80, 6443, 10250, 10256, 30000)]
with ThreadPoolExecutor(len(ports)) as pool:
    out["sensor_ports"] = {f"{a}:{p}": answer[:12].decode("latin1")
                           for (a, p), answer in zip(ports, pool.map(lambda target: connect(*target), ports))}
print(json.dumps(out))
