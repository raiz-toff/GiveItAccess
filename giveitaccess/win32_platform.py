r"""Native Windows platform primitives for GiveItAccess (zero third-party deps).

Provides:
- Named Pipe server/client (\\.\pipe\giveitaccess) with restrictive DACL,
  PIPE_REJECT_REMOTE_CLIENTS, and GetNamedPipeClientProcessId peer SID verification.
- Windows DPAPI (CryptProtectData / CryptUnprotectData) secret encryption.
- Windows Security / Credentials UI (CredUIPromptForWindowsCredentialsW) authorizer.
- Windows account name <-> SID resolution via advapi32.
"""

from __future__ import annotations

import ctypes
import json
import os
import threading
import time
from ctypes import wintypes
from typing import Any

# ---- Win32 constants -------------------------------------------------------
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PIPE_UNLIMITED_INSTANCES = 255
ERROR_PIPE_CONNECTED = 535
ERROR_BROKEN_PIPE = 109
ERROR_MORE_DATA = 234

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TokenUser = 1

SDDL_REVISION_1 = 1

# DPAPI flags
CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04

# CredUI flags
CREDUIWIN_GENERIC = 0x00000001
CREDUIWIN_CHECKBOX = 0x00000002
CREDUIWIN_ENUMERATE_CURRENT_USER = 0x00000200
ERROR_SUCCESS = 0

kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32
crypt32 = ctypes.windll.crypt32


# ---- Structures ------------------------------------------------------------
class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


class CREDUI_INFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hwndParent", wintypes.HWND),
        ("pszMessageText", wintypes.LPCWSTR),
        ("pszCaptionText", wintypes.LPCWSTR),
        ("hbmBanner", wintypes.HANDLE),
    ]


# Configure pointer-returning / pointer-taking signatures explicitly for 64-bit safety
kernel32.CreateNamedPipeW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
    wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SECURITY_ATTRIBUTES),
]
kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.ConnectNamedPipe.restype = wintypes.BOOL
kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
kernel32.WaitNamedPipeW.restype = wintypes.BOOL
kernel32.ReadFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.ReadFile.restype = wintypes.BOOL
kernel32.WriteFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.WriteFile.restype = wintypes.BOOL
kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
kernel32.FlushFileBuffers.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p

advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
advapi32.GetTokenInformation.restype = wintypes.BOOL
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
]
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
advapi32.LookupAccountNameW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
    wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
]
advapi32.LookupAccountNameW.restype = wintypes.BOOL

crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptProtectData.restype = wintypes.BOOL
crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptUnprotectData.restype = wintypes.BOOL


# ---- SID & Process Helpers -------------------------------------------------
def _sid_ptr_to_string(sid_ptr: ctypes.c_void_p) -> str:
    str_ptr = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        raise ctypes.WinError()
    try:
        return str_ptr.value or ""
    finally:
        kernel32.LocalFree(str_ptr)


def get_process_sid(pid: int) -> str:
    """Return the Windows SID string (S-1-5-...) of the user owning ``pid``."""
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        raise ctypes.WinError()
    try:
        htoken = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(hproc, TOKEN_QUERY, ctypes.byref(htoken)):
            raise ctypes.WinError()
        try:
            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(htoken, TokenUser, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                raise ctypes.WinError()
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(htoken, TokenUser, buf, needed.value, ctypes.byref(needed)):
                raise ctypes.WinError()
            tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
            return _sid_ptr_to_string(tu.User.Sid)
        finally:
            kernel32.CloseHandle(htoken)
    finally:
        kernel32.CloseHandle(hproc)


def get_process_exe(pid: int) -> str:
    """Return the executable path of ``pid``, or '?' if inaccessible."""
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        return "?"
    try:
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            return buf.value
        return "?"
    finally:
        kernel32.CloseHandle(hproc)


def current_user_sid() -> str:
    return get_process_sid(os.getpid())


def lookup_account_sid(name: str) -> str:
    """Resolve a Windows username (or pass through an S-1-... SID) to its SID string."""
    if name.startswith("S-1-"):
        return name
    sid_size = wintypes.DWORD(0)
    dom_size = wintypes.DWORD(0)
    use = wintypes.DWORD(0)
    advapi32.LookupAccountNameW(
        None, name, None, ctypes.byref(sid_size), None, ctypes.byref(dom_size), ctypes.byref(use)
    )
    if sid_size.value == 0:
        raise KeyError(name)
    sid_buf = ctypes.create_string_buffer(sid_size.value)
    dom_buf = ctypes.create_unicode_buffer(dom_size.value + 1)
    if not advapi32.LookupAccountNameW(
        None, name, sid_buf, ctypes.byref(sid_size), dom_buf, ctypes.byref(dom_size), ctypes.byref(use)
    ):
        raise KeyError(name)
    return _sid_ptr_to_string(ctypes.cast(sid_buf, ctypes.c_void_p))


# ---- Windows DPAPI Secret Encryption ---------------------------------------
def _make_blob(data: bytes) -> tuple[DATA_BLOB, Any]:
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    return DATA_BLOB(len(data), buf), buf


def dpapi_protect(plaintext: bytes, entropy: bytes = b"") -> bytes:
    """Encrypt bytes using Windows DPAPI scoped to the current user/service account."""
    in_blob, _keep1 = _make_blob(plaintext)
    ent_ptr = None
    _keep2 = None
    if entropy:
        ent_blob, _keep2 = _make_blob(entropy)
        ent_ptr = ctypes.byref(ent_blob)
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob), "GiveItAccess", ent_ptr, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, entropy: bytes = b"") -> bytes:
    """Decrypt bytes previously encrypted with dpapi_protect."""
    in_blob, _keep1 = _make_blob(ciphertext)
    ent_ptr = None
    _keep2 = None
    if entropy:
        ent_blob, _keep2 = _make_blob(entropy)
        ent_ptr = ctypes.byref(ent_blob)
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, ent_ptr, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


# ---- Windows Human Approval Authorizer (CredUI / Windows Hello) ------------
class WindowsAuthorizer:
    """Prompts the user via the native Windows Security / Windows Hello dialog
    (CredUIPromptForWindowsCredentialsW) to approve admin broker calls.

    Caches a successful authorization per caller (PID + SID + exe) for
    ``keep_seconds`` (default 300s, matching Linux Polkit ``auth_admin_keep``)
    so the same GUI window does not re-prompt on every click.
    """

    def __init__(self, keep_seconds: int = 300) -> None:
        self.keep_seconds = max(0, int(keep_seconds))
        self._lock = threading.Lock()
        self._cache: dict[tuple[int, str, str], float] = {}

    def check(self, peer: Any) -> bool:
        now = time.monotonic()
        key = (int(peer.pid), str(peer.uid), get_process_exe(int(peer.pid)))
        if self.keep_seconds > 0:
            with self._lock:
                self._cache = {k: exp for k, exp in self._cache.items() if exp > now}
                if key in self._cache:
                    return True
        try:
            credui = ctypes.windll.credui
        except OSError:
            return False
        info = CREDUI_INFOW()
        info.cbSize = ctypes.sizeof(CREDUI_INFOW)
        info.hwndParent = None
        info.pszCaptionText = "GiveItAccess Admin Approval"
        info.pszMessageText = f"Confirm your identity to unlock broker admin controls (PID {peer.pid})."
        info.hbmBanner = None

        auth_pkg = wintypes.ULONG(0)
        out_buf = ctypes.c_void_p()
        out_size = wintypes.ULONG(0)
        save = wintypes.BOOL(False)

        rc = credui.CredUIPromptForWindowsCredentialsW(
            ctypes.byref(info),
            0,
            ctypes.byref(auth_pkg),
            None,
            0,
            ctypes.byref(out_buf),
            ctypes.byref(out_size),
            ctypes.byref(save),
            CREDUIWIN_ENUMERATE_CURRENT_USER,
        )
        if out_buf:
            # CoTaskMemFree frees CredUI output buffer
            try:
                ctypes.windll.ole32.CoTaskMemFree(out_buf)
            except Exception:
                pass
        ok = rc == ERROR_SUCCESS
        if ok and self.keep_seconds > 0:
            with self._lock:
                self._cache[key] = time.monotonic() + self.keep_seconds
        return ok


# ---- Named Pipe Client & Server --------------------------------------------
def normalize_pipe_name(path: str) -> str:
    if path.startswith("\\\\.\\pipe\\"):
        return path
    clean = path.replace("/", "\\").lstrip("\\")
    return f"\\\\.\\pipe\\{clean}"


def _read_line_handle(handle: wintypes.HANDLE, max_bytes: int) -> bytes:
    data = bytearray()
    chunk = ctypes.create_string_buffer(65536)
    read_len = wintypes.DWORD(0)
    while len(data) <= max_bytes:
        ok = kernel32.ReadFile(handle, chunk, 65536, ctypes.byref(read_len), None)
        if read_len.value > 0:
            data.extend(chunk.raw[: read_len.value])
            if b"\n" in data:
                break
        if not ok:
            break
    return bytes(data)


def _write_all_handle(handle: wintypes.HANDLE, payload: bytes) -> None:
    view = memoryview(payload)
    written = wintypes.DWORD(0)
    total = 0
    while total < len(payload):
        sub = view[total:].tobytes()
        ok = kernel32.WriteFile(handle, sub, len(sub), ctypes.byref(written), None)
        if not ok:
            raise ctypes.WinError()
        total += written.value
    kernel32.FlushFileBuffers(handle)


def win32_pipe_call(request: dict[str, Any], pipe_name: str, timeout: float = 30.0) -> dict[str, Any]:
    """Connect to the GiveItAccess Named Pipe, send one JSON line, return one JSON answer."""
    full_name = normalize_pipe_name(pipe_name)
    timeout_ms = max(100, min(int(timeout * 1000), 0xFFFFFFFE))

    handle = kernel32.CreateFileW(full_name, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
    if handle == INVALID_HANDLE_VALUE:
        if kernel32.WaitNamedPipeW(full_name, timeout_ms):
            handle = kernel32.CreateFileW(full_name, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        if handle == INVALID_HANDLE_VALUE:
            raise OSError(f"cannot connect to Named Pipe {full_name}: WinError {ctypes.get_last_error()}")

    try:
        payload = json.dumps(request).encode("utf-8") + b"\n"
        _write_all_handle(handle, payload)
        raw = _read_line_handle(handle, 4 * 1024 * 1024)
        if not raw:
            raise OSError("broker closed pipe without a response")
        line = raw.split(b"\n", 1)[0]
        return json.loads(line.decode("utf-8"))
    finally:
        kernel32.CloseHandle(handle)


def _build_pipe_sddl(allowed_sids: set[Any]) -> str:
    """Build a restrictive SDDL granting local read/write only to SYSTEM, Admins, and allowed SIDs."""
    aces = ["(A;;GRGW;;;SY)", "(A;;GRGW;;;BA)"]
    for sid in sorted(str(s) for s in allowed_sids):
        if sid.startswith("S-1-"):
            aces.append(f"(A;;GRGW;;;{sid})")
    return "D:" + "".join(aces)


class Win32PipeServer:
    """Multi-threaded Named Pipe server compatible with serve_forever() / shutdown()."""

    def __init__(self, broker: Any, pipe_name: str, peer_cls: Any, max_request: int) -> None:
        self.broker = broker
        self.pipe_name = normalize_pipe_name(pipe_name)
        self.peer_cls = peer_cls
        self.max_request = max_request
        self._stop = threading.Event()
        self._sddl = _build_pipe_sddl(broker.allowed_uids)

    def _create_pipe_instance(self) -> wintypes.HANDLE:
        sd = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            self._sddl, SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            raise ctypes.WinError()
        try:
            sa = SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
            sa.lpSecurityDescriptor = sd
            sa.bInheritHandle = False
            handle = kernel32.CreateNamedPipeW(
                self.pipe_name,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                ctypes.byref(sa),
            )
            if handle == INVALID_HANDLE_VALUE:
                raise ctypes.WinError()
            return handle
        finally:
            kernel32.LocalFree(sd)

    def _handle_client(self, handle: wintypes.HANDLE) -> None:
        try:
            pid = wintypes.ULONG(0)
            if not kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
                return
            try:
                sid = get_process_sid(pid.value)
            except OSError:
                sid = ""
            raw = _read_line_handle(handle, self.max_request + 1)
            line = raw.split(b"\n", 1)[0] if raw else b""
            try:
                req = json.loads(line.decode("utf-8")) if line and len(line) <= self.max_request else None
            except (json.JSONDecodeError, UnicodeDecodeError):
                req = None
            answer = self.broker.handle(req, self.peer_cls(pid=int(pid.value), uid=sid))
            _write_all_handle(handle, json.dumps(answer).encode("utf-8") + b"\n")
        except OSError:
            pass
        finally:
            kernel32.DisconnectNamedPipe(handle)
            kernel32.CloseHandle(handle)

    def serve_forever(self) -> None:
        while not self._stop.is_set():
            handle = self._create_pipe_instance()
            connected = kernel32.ConnectNamedPipe(handle, None)
            if not connected and ctypes.GetLastError() != ERROR_PIPE_CONNECTED:
                kernel32.CloseHandle(handle)
                continue
            if self._stop.is_set():
                kernel32.DisconnectNamedPipe(handle)
                kernel32.CloseHandle(handle)
                break
            t = threading.Thread(target=self._handle_client, args=(handle,), daemon=True)
            t.start()

    def shutdown(self) -> None:
        self._stop.set()
        # Wake blocked ConnectNamedPipe by briefly connecting and closing
        try:
            h = kernel32.CreateFileW(self.pipe_name, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
            if h != INVALID_HANDLE_VALUE:
                kernel32.CloseHandle(h)
        except OSError:
            pass

    def server_close(self) -> None:
        self.shutdown()
