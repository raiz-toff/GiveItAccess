"""Talk to the broker over its local IPC channel: one request, one answer.

- Linux/macOS: Unix domain socket (default /run/giveitaccess/broker.sock)
- Windows: Named Pipe (default \\\\.\\pipe\\giveitaccess)
"""

from __future__ import annotations

import json
import os
import socket
import sys
from typing import Any

DEFAULT_ENDPOINT = r"\\.\pipe\giveitaccess" if sys.platform == "win32" else "/run/giveitaccess/broker.sock"
SOCKET = os.environ.get("GIVEITACCESS_SOCKET", DEFAULT_ENDPOINT)


def call(request: dict[str, Any], path: str | None = None, timeout: float = 86500) -> dict[str, Any]:
    endpoint = path or SOCKET
    if sys.platform == "win32":
        from giveitaccess.win32_platform import win32_pipe_call

        return win32_pipe_call(request, endpoint, timeout=timeout)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(endpoint)
        sock.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)
