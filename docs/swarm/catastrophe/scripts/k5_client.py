"""Pod K5 raw framed MessagePack UDS client with SCM_RIGHTS receive helper.

Usage: import from k5_pressure_probe.py or a probe script. Requires Python msgpack.
No credentials are embedded; tokens are read only from the caller-supplied temp socket's
`.token` file.
"""
import array
import os
import socket
import struct
import time

import msgpack


def connect(sock_path, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    return s


def encode_frame(obj):
    body = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(body)) + body


def send_obj(sock, obj):
    sock.sendall(encode_frame(obj))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def recv_obj(sock):
    header = recv_exact(sock, 4)
    length = struct.unpack(">I", header)[0]
    return msgpack.unpackb(recv_exact(sock, length), raw=False, strict_map_key=False)


def recv_obj_fd(sock):
    """Receive one framed response plus any SCM_RIGHTS fds."""
    fds = []
    data = b""
    need = None
    while need is None or len(data) < need:
        chunk, anc, _flags, _addr = sock.recvmsg(65536, socket.CMSG_SPACE(4 * 4))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
        for level, typ, cdata in anc:
            if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                arr = array.array("i")
                limit = len(cdata) - (len(cdata) % arr.itemsize)
                arr.frombytes(cdata[:limit])
                fds.extend(arr.tolist())
        if len(data) >= 4 and need is None:
            need = 4 + struct.unpack(">I", data[:4])[0]
    obj = msgpack.unpackb(data[4:need], raw=False, strict_map_key=False)
    return obj, fds, data[need:]


def read_token(sock_path):
    token_path = sock_path + ".token"
    for _ in range(100):
        if os.path.exists(token_path):
            with open(token_path, encoding="utf-8") as f:
                return f.read().strip()
        time.sleep(0.05)
    raise RuntimeError("token missing")


def rpc(sock, method, params=None, token=None, request_id=None, timeout=None):
    if timeout is not None:
        sock.settimeout(timeout)
    obj = {"method": method}
    if params is not None:
        obj["params"] = params
    if token is not None:
        obj["session_token"] = token
    if request_id is not None:
        obj["request_id"] = request_id
    send_obj(sock, obj)
    return recv_obj(sock)


def rpc_fd(sock, method, params=None, token=None, timeout=None):
    if timeout is not None:
        sock.settimeout(timeout)
    obj = {"method": method}
    if params is not None:
        obj["params"] = params
    if token is not None:
        obj["session_token"] = token
    send_obj(sock, obj)
    return recv_obj_fd(sock)
