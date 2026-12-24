"""Sign of life of a service, for the program that restarts it.

A service calls report() at its start and after each round of its main loop.
  systemd   A service of systemd has the socket in NOTIFY_SOCKET. systemd restarts a service that sends no report within
            its WatchdogSec.
  kubelet   A service in a pod has the directory of FILE, a volume in memory. The check of its container is
            "python3 -P -m holoscope.alive", which fails when the time of the file is STALE seconds old.

The check starts every 30 seconds, so this module imports no other module of the program.
"""
import os
import socket
import sys
import time

FILE = "/run/holoscope/alive"
STALE = 180  # seconds without a round after which the check of a pod fails. A command of a round may take system.TIMEOUT.
failed = []  # the last error of report()


def report(path=None):
    """Report that the main loop runs. The journal gets a failure once for each error, and the loop continues."""
    address, path = os.environ.get("NOTIFY_SOCKET", ""), path or FILE
    try:
        if address:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.sendto(b"WATCHDOG=1", "\0" + address[1:] if address.startswith("@") else address)
        if os.path.isdir(os.path.dirname(path)):
            with open(path, "ab"):
                os.utime(path)
    except OSError as e:
        if failed != [str(e)]:
            import json
            failed[:] = [str(e)]
            print(json.dumps({"event": "alive-not-reported", "error": str(e)}), flush=True)


def silence(path=None):
    """Return the seconds since the last report in the file, None if there is no file."""
    try:
        return max(int(time.time() - os.stat(path or FILE).st_mtime), 0)
    except OSError:
        return None


def main():
    silent = silence()
    if silent is None:
        sys.exit("holoscope: the service has reported no round")
    if silent >= STALE:
        sys.exit(f"holoscope: no round for {silent} seconds")


if __name__ == "__main__":
    main()
