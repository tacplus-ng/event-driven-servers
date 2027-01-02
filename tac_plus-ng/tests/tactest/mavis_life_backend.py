"""An external-mt MAVIS back-end for the tests of the life of a request (test_mavis_external_mt_queue.py).

    python3 -I mavis_life_backend.py <dir> [small]

Each child writes its pid to <dir>/pid.<pid> and then <dir>/ready.<pid> when it is ready to read. "small": the child
sets its stdin pipe to one page first (F_SETPIPE_SZ), so that a small request fills it.

While <dir>/stall exists, the child reads nothing from stdin and writes "<bytes in its stdin pipe> <pipe size>" to
<dir>/level (FIONREAD and F_GETPIPE_SZ).

Each whole request becomes one JSON line in <dir>/journal, in the order of the reads: pid, serial, user, tactype and
len (the length of the frame). A thread answers each request: ACK, with result code 0. A user that starts with "hang"
gets no answer. When <dir>/hold.<user> exists, the answer waits until the test removes it, and then the child creates
<dir>/answered.<user>.
"""

import array
import fcntl
import json
import os
import struct
import sys
import termios
import threading
import time

MT_MAGIC = 0x4d610001       # MAVIS_EXT_MAGIC_V1, mavis/mavis.h
F_SETPIPE_SZ = 1031
F_GETPIPE_SZ = 1032
PAGE = 4096


def main(d, options=""):
    pid = os.getpid()
    lock = threading.Lock()

    def path(name):
        return os.path.join(d, name)

    def put(name, text):
        """Write a file in one step: the test never reads a part of it."""
        tmp = path("new.%d.%d.%s" % (pid, threading.get_ident(), name))
        with open(tmp, "w") as f:
            f.write(text)
        os.rename(tmp, path(name))

    put("pid.%d" % pid, str(pid))
    if "small" in options.split(","):
        fcntl.fcntl(0, F_SETPIPE_SZ, PAGE)
    put("ready.%d" % pid, "")

    def exact(n):
        buf = b""
        while len(buf) < n:
            part = os.read(0, n - len(buf))
            if not part:
                os._exit(0)
            buf += part
        return buf

    def answer(av):
        user = av.get(b"4", b"").decode()
        if user.startswith("hang"):
            return
        while os.path.exists(path("hold." + user)):
            time.sleep(0.01)
        av = {k: v for k, v in av.items() if k not in (b"8", b"50")}
        av[b"6"] = b"ACK"
        body = b"".join(b"%s %s\n" % kv for kv in av.items())
        with lock:
            os.write(1, struct.pack("!III", MT_MAGIC, len(body), 0) + body)
        put("answered." + user, "")

    size = fcntl.fcntl(0, F_GETPIPE_SZ)
    while True:
        while os.path.exists(path("stall")):
            n = array.array("i", [0])
            fcntl.ioctl(0, termios.FIONREAD, n)
            put("level", "%d %d" % (n[0], size))
            time.sleep(0.01)
        header = exact(12)
        _, length, _ = struct.unpack("!III", header)
        av = dict(line.split(b" ", 1) for line in exact(length).split(b"\n") if b" " in line)
        entry = {"pid": pid, "len": 12 + length}
        for key, number in (("serial", b"21"), ("user", b"4"), ("tactype", b"49")):
            entry[key] = av.get(number, b"").decode(errors="replace")
        with open(path("journal"), "a") as f:
            f.write(json.dumps(entry) + "\n")
        threading.Thread(target=answer, args=(av,), daemon=True).start()


if __name__ == "__main__":
    main(*sys.argv[1:3])
