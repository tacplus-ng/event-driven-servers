"""A FUSE file system with one empty root directory. While the flag file holds "1", it holds each request without an answer.

usage: fuse_stall.py <mount point> <flag file> <parent pid>   (in a user and mount namespace, as its root; prints "ready")
It ends with its parent: a held request must not outlive the test.
"""
import ctypes
import errno
import os
import signal
import struct
import sys
import time

INIT, GETATTR, FORGET, STATFS, OPENDIR, READDIR, RELEASEDIR, ACCESS, INTERRUPT, BATCH_FORGET, LOOKUP = 26, 3, 2, 17, 27, 28, 29, 34, 36, 42, 1

mp, flag, parent = sys.argv[1], sys.argv[2], int(sys.argv[3])
libc = ctypes.CDLL(None, use_errno=True)
PR_SET_PDEATHSIG = 1
if libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0):
    raise OSError(ctypes.get_errno(), "prctl")
if os.getppid() != parent:     # the parent ended before prctl()
    sys.exit(1)
fd = os.open("/dev/fuse", os.O_RDWR)
opts = ("fd=%d,rootmode=40000,user_id=%d,group_id=%d" % (fd, os.getuid(), os.getgid())).encode()
if libc.mount(b"fuse", mp.encode(), b"fuse", 6, opts):
    raise OSError(ctypes.get_errno(), "mount")


def stalled():
    try:
        with open(flag) as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def reply(unique, error=0, body=b""):
    os.write(fd, struct.pack("<IiQ", 16 + len(body), -error, unique) + body)


ready = False
while True:
    try:
        buf = os.read(fd, 1 << 20)
    except OSError as e:
        if e.errno == errno.ENODEV:     # unmounted
            break
        if e.errno in (errno.EINTR, errno.ENOENT):
            continue
        raise
    length, opcode, unique, nodeid, uid, gid, pid = struct.unpack_from("<IIQQIII", buf)
    while opcode != INIT and stalled():
        time.sleep(0.05)
    if opcode == INIT:
        major, minor, readahead, flags = struct.unpack_from("<IIII", buf, 40)
        body = struct.pack("<IIIIHHIIHHI", 7, 31, readahead, 0, 12, 9, 65536, 1, 0, 0, 0) + b"\0" * 28
        reply(unique, body=body)
        if not ready:
            ready = True
            print("ready", flush=True)
    elif opcode == GETATTR:
        now = int(time.time())
        attr = struct.pack("<QQQQQQIIIIIIIIII", 1, 0, 0, now, now, now, 0, 0, 0, 0o040755, 2, os.getuid(), os.getgid(), 0, 4096, 0)
        reply(unique, body=struct.pack("<QII", 0, 0, 0) + attr)
    elif opcode in (ACCESS, RELEASEDIR):
        reply(unique)
    elif opcode == OPENDIR:
        reply(unique, body=struct.pack("<QII", 0, 0, 0))
    elif opcode == READDIR:
        reply(unique)
    elif opcode in (FORGET, BATCH_FORGET, INTERRUPT):
        pass
    elif opcode == LOOKUP:
        reply(unique, errno.ENOENT)
    else:
        reply(unique, errno.ENOSYS)
