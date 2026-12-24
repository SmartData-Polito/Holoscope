"""Actions of an attacker who controls a honeypot with outbound access. Runs inside the pod and prints one JSON object."""
import json
import socket
import sys
import time


def connect(address, port, timeout=1.0):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((address, port))
        return s
    except OSError:
        s.close()
        return None


def fetch(path):
    s, got = connect("192.88.99.10", 80), 0
    if not s:
        return None
    s.sendall(b"GET %s HTTP/1.0\r\n\r\n" % path.encode())
    s.settimeout(3)
    try:
        while data := s.recv(1 << 16):
            got += len(data)
    except OSError:
        pass
    return got


def upload(size):
    s, sent, end = connect("192.88.99.10", 9000), 0, time.time() + 4
    s.settimeout(1)
    while sent < size and time.time() < end:
        try:
            sent += s.send(b"x" * 1000)
        except OSError:
            pass


out = {}
for action in sys.argv[1:]:
    if action == "fetch":
        out[action] = fetch("/bot.sh")
    elif action == "fetch-big":
        out[action] = fetch("/big")
    elif action == "upload":
        upload(200_000)
    elif action == "blocked-port":
        out[action] = connect("192.88.99.10", 22) is not None
    elif action == "insist":  # as many clients that send the honeypot to one server
        out[action] = sum(connect("192.88.99.11", 9000, 0.05) is not None for _ in range(100))
    elif action == "insisted":
        out[action] = connect("192.88.99.11", 9000) is not None
    elif action == "scan":
        out[action] = sum(connect(f"192.88.99.{i}", 9000, 0.1) is not None for i in range(20, 130))
    elif action == "internal":
        out[action] = connect("10.42.0.1", 22) is not None
    elif action == "other-sensor":  # a captured address of sensor-1, where the responder answers
        out[action] = connect("203.0.113.98", 4444) is not None
print(json.dumps(out))
