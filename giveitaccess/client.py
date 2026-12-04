"""Talk to the broker over its Unix socket: one request, one answer."""

from __future__ import annotations

import json
import os
import socket
from typing import Any

SOCKET = os.environ.get("GIVEITACCESS_SOCKET", "/run/giveitaccess/broker.sock")


def call(request: dict[str, Any], path: str | None = None, timeout: float = 86500) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path or SOCKET)
        sock.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)
