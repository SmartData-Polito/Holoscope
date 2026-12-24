"""Try to open connections from inside a honeypot. Prints one JSON object {destination: result}.

Arguments: HOST:PORT[/udp]..."""
import json, socket, sys

out = {}
for target in sys.argv[1:]:
    address, _, protocol = target.partition("/")
    host, port = address.rsplit(":", 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((host, int(port)))
        if protocol == "udp":
            s.send(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09localhost\x00\x00\x01\x00\x01")
            s.recv(100)
        out[target] = "OPEN"
    except OSError as e:
        out[target] = type(e).__name__
    s.close()
print(json.dumps(out))
