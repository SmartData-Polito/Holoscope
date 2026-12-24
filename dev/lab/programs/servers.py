"""Servers of an attacker in the "internet" VM: files over HTTP, and a sink that writes what it receives to a log."""
import json
import socket
import threading

FILES = {"/bot.sh": b"#!/bin/sh\necho lab\n", "/big": b"z" * 40_000_000}
LOG = open("/tmp/servers.log", "w", buffering=1)


def files(c, peer):
    request = c.recv(2000).decode("latin1")
    path = (request.split() + ["", ""])[1]
    body = FILES.get(path, b"")
    LOG.write(json.dumps({"server": "files", "client": peer[0], "path": path}) + "\n")
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)


def sink(c, peer):
    received = 0
    c.settimeout(3)
    LOG.write(json.dumps({"server": "sink", "client": peer[0], "address": c.getsockname()[0]}) + "\n")
    try:
        while data := c.recv(1 << 16):
            received += len(data)
    except OSError:
        pass
    LOG.write(json.dumps({"server": "sink", "client": peer[0], "received": received}) + "\n")


def handle(function, c, peer):
    try:
        with c:
            function(c, peer)
    except OSError:
        pass


def serve(address, port, function):
    s = socket.create_server((address, port), backlog=200)
    while True:
        threading.Thread(target=handle, args=(function, *s.accept()), daemon=True).start()


threading.Thread(target=serve, args=("192.88.99.10", 80, files)).start()
threading.Thread(target=serve, args=("198.51.100.1", 5201, files)).start()
threading.Thread(target=serve, args=("0.0.0.0", 9000, sink)).start()
