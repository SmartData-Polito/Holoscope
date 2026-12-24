"""Files of the recordings: they grow in one directory and move to another one when they are complete."""
import os
import time

STAMP = "%Y%m%dT%H%M%SZ"


def sync(path):
    """Write a file or the names in a directory to the disk."""
    descriptor = os.open(path, os.O_RDONLY)
    os.fsync(descriptor)
    os.close(descriptor)


def replace(path, text):
    """Replace the content of a file. After a power failure it has the old or the new content."""
    with open(path + ".new", "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)
    sync(os.path.dirname(path))


def move(path, folder, stem, extension):
    """Move a file to a name of the folder that is free: STEM or STEM-NUMBER, with the extension. Return the name."""
    name, number = stem + extension, 0
    while os.path.exists(os.path.join(folder, name)):
        number += 1
        name = f"{stem}-{number}{extension}"
    os.rename(path, os.path.join(folder, name))
    return name


class Lines:
    """A file NAME-TIME.jsonl. It moves from active/ to ready/ when it is closed."""

    def __init__(self, active, ready, name, now):
        self.stem, self.ready, self.since = f"{name}-{time.strftime(STAMP, time.gmtime(now))}", ready, now
        self.path = os.path.join(active, self.stem + ".jsonl")
        self.file, self.bytes, self.lines, self.synced = open(self.path, "ab"), 0, 0, 0

    def write(self, line):
        self.file.write(line + b"\n")
        self.bytes += len(line) + 1
        self.lines += 1

    def sync(self):
        if self.synced < self.bytes:
            self.file.flush()
            os.fsync(self.file.fileno())
            self.synced = self.bytes

    def ends(self, now, seconds):
        """Return whether the file belongs to an earlier period. Periods begin at multiples of their length, in UTC."""
        return int(now) // seconds != int(self.since) // seconds

    def close(self):
        """Return the name in ready/."""
        self.sync()
        self.file.close()
        name = move(self.path, self.ready, self.stem, ".jsonl")
        sync(self.ready)
        return name
