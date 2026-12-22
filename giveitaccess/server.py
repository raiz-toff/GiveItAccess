"""The broker service.

It runs as its own system user. It holds the secrets and runs the actions of
the action file for callers on the same computer.

- An action with access "read" runs at once.
- An action with access "write" runs at once only when an unexpired grant
  covers the action and the target. If not, the broker stores a request for
  that exact call, and a person approves or denies it.
- Grants, approvals and secrets are admin calls. An admin call needs polkit
  authentication of the calling process (a password or a fingerprint).

    python3 -m giveitaccess.server --config /etc/giveitaccess/config.toml
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import secrets as pysecrets
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

if sys.platform != "win32":
    import pwd

from giveitaccess.actions import SECRET, Action, ConfigError, RequestError, load_actions

ADMIN_ACTION = "io.github.giveitaccess.admin"
MAX_REQUEST = 256 * 1024
MAX_OUTPUT = 512 * 1024


@dataclass(frozen=True)
class Peer:
    pid: int
    uid: int | str

    def describe(self) -> dict[str, Any]:
        if sys.platform == "win32":
            from giveitaccess.win32_platform import get_process_exe

            exe = get_process_exe(self.pid)
        else:
            try:
                exe = os.readlink(f"/proc/{self.pid}/exe")
            except OSError:
                exe = "?"
        return {"pid": self.pid, "uid": self.uid, "exe": exe}


class PolkitAuthorizer:
    """Asks polkit to authenticate the calling process. polkit can show the
    system authentication window in the desktop session of the caller."""

    def check(self, peer: Peer) -> bool:
        try:
            start = Path(f"/proc/{peer.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        except (OSError, IndexError):
            return False
        try:
            proc = subprocess.run(
                ["pkcheck", "--action-id", ADMIN_ACTION, "--process", f"{peer.pid},{start},{peer.uid}",
                 "--allow-user-interaction"], capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return proc.returncode == 0


class SecretStore:
    """One file per secret. Uses systemd-creds on Linux or Windows DPAPI on
    Windows when available; falls back to plain files readable only by the
    broker user/service account."""

    def __init__(self, directory: Path, backend: str = "auto") -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(self.dir, 0o700)
        if backend == "auto":
            if sys.platform == "win32":
                backend = "dpapi"
            else:
                backend = "systemd-creds" if self._systemd_ok() else "plain"
        self.backend = backend

    @staticmethod
    def _systemd_ok() -> bool:
        if sys.platform == "win32" or not shutil.which("systemd-creds"):
            return False
        try:
            probe = subprocess.run(["systemd-creds", "--user", "encrypt", "--name=probe", "-", "-"],
                                   input=b"x", capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return probe.returncode == 0

    def _path(self, name: str) -> Path:
        if not SECRET.fullmatch(name):
            raise RequestError(f"{name!r} is not a secret name")
        ext = {"systemd-creds": "cred", "dpapi": "dpapi"}.get(self.backend, "plain")
        return self.dir / f"{name}.{ext}"

    def set(self, name: str, value: str) -> None:
        path, data = self._path(name), value.encode("utf-8")
        if self.backend == "systemd-creds":
            proc = subprocess.run(["systemd-creds", "--user", "encrypt", f"--name={name}", "-", "-"],
                                  input=data, capture_output=True)
            if proc.returncode != 0:
                raise RuntimeError("could not encrypt the secret")
            data = proc.stdout
        elif self.backend == "dpapi":
            from giveitaccess.win32_platform import dpapi_protect

            data = dpapi_protect(data, entropy=name.encode("utf-8"))
        new = path.with_name(path.name + ".new")
        if sys.platform == "win32":
            new.write_bytes(data)
        else:
            fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        os.replace(new, path)

    def get(self, name: str) -> str | None:
        path = self._path(name)
        if not path.is_file():
            return None
        if self.backend == "systemd-creds":
            proc = subprocess.run(["systemd-creds", "--user", "decrypt", f"--name={name}", str(path), "-"],
                                  capture_output=True)
            return proc.stdout.decode("utf-8") if proc.returncode == 0 else None
        if self.backend == "dpapi":
            from giveitaccess.win32_platform import dpapi_unprotect

            try:
                return dpapi_unprotect(path.read_bytes(), entropy=name.encode("utf-8")).decode("utf-8")
            except OSError:
                return None
        return path.read_text(encoding="utf-8")

    def delete(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)

    def age_days(self, name: str) -> int | None:
        path = self._path(name)
        return int((time.time() - path.stat().st_mtime) // 86400) if path.is_file() else None


Runner = Callable[[list[str], dict[str, str], int], tuple[int, str]]


def run_command(argv: list[str], env: dict[str, str], timeout: int) -> tuple[int, str]:
    default_cwd = env.get("HOME", str(Path.home()) if sys.platform == "win32" else "/")
    try:
        proc = subprocess.run(argv, env=env, cwd=default_cwd, capture_output=True, text=True,
                              errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, f"The action did not finish in {timeout} seconds."
    except OSError as err:
        return 127, f"The program could not start: {err.strerror}"
    text = proc.stdout + (("\n[stderr]\n" + proc.stderr) if proc.stderr.strip() else "")
    return proc.returncode, text


class Broker:
    def __init__(self, *, state_dir: Path, actions_file: Path, allowed_uids: list[int | str], authorizer: Any,
                 runner: Runner | None = None, secret_backend: str = "auto", approval_minutes: int = 15,
                 max_grant_minutes: int = 720) -> None:
        self.state, self.actions_file = Path(state_dir), Path(actions_file)
        self.allowed_uids, self.authorizer = set(allowed_uids), authorizer
        self.runner = runner or run_command
        self.approval_minutes, self.max_grant_minutes = approval_minutes, max_grant_minutes
        self.lock = threading.RLock()
        self._cond = threading.Condition(self.lock)
        self.state.mkdir(parents=True, exist_ok=True)
        self.secrets = SecretStore(self.state / "secrets", secret_backend)
        self._actions: dict[str, Action] = {}
        self._actions_stamp = 0.0
        self.actions_error = ""
        self.actions()  # a wrong file fails here, at the start

    # ---- configuration ---------------------------------------------------
    def actions(self) -> dict[str, Action]:
        """The actions of the file. A changed file is read again. A changed
        file with an error keeps the last good actions."""
        with self.lock:
            stamp = self.actions_file.stat().st_mtime if self.actions_file.exists() else -1.0
            if stamp != self._actions_stamp:
                try:
                    self._actions, self.actions_error = load_actions(self.actions_file), ""
                except ConfigError as err:
                    if not self._actions_stamp:
                        raise
                    self.actions_error = str(err)
                self._actions_stamp = stamp
            return self._actions

    def secret_names(self) -> list[str]:
        return sorted({name for action in self.actions().values() for name in action.secrets})

    def plain_names(self) -> list[str]:
        secrets = set(self.secret_names())
        return sorted({name for action in self.actions().values() for name in action.plain} - secrets)

    # ---- stored state ------------------------------------------------------
    def _load(self, name: str) -> dict[str, Any]:
        path = self.state / f"{name}.json"
        try:
            return json.loads(path.read_text()) if path.is_file() else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save(self, name: str, data: dict[str, Any]) -> None:
        path = self.state / f"{name}.json"
        new = path.with_name(path.name + ".new")
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(data, handle, indent=1, sort_keys=True)
        os.replace(new, path)

    def _audit(self, peer: Peer, event: str, **fields: Any) -> None:
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event,
                  "caller": peer.describe(), **fields}
        with self.lock:
            fd = os.open(self.state / "audit.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as handle:
                handle.write(json.dumps(record) + "\n")

    def _grants(self) -> dict[str, Any]:
        now = time.time()
        return {k: g for k, g in self._load("grants").items() if g["expires"] > now and not g.get("revoked")}

    def _matching_grant(self, action: str, target: str) -> str | None:
        for gid, grant in self._grants().items():
            if any(fnmatch.fnmatchcase(action, pattern) for pattern in grant["actions"]) and (
                    "*" in grant["targets"] or target in grant["targets"]):
                return gid
        return None

    # ---- running -------------------------------------------------------------
    def _execute(self, action: Action, argv: list[str]) -> dict[str, Any]:
        if sys.platform == "win32":
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
                "COMSPEC": os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe"),
                "PATHEXT": os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
                "HOME": str(self.state),
                "USERPROFILE": str(self.state),
                "GIVEITACCESS_ACTION": action.name,
                **action.env,
            }
        else:
            env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.state),
                   "LANG": "C.UTF-8", "GIVEITACCESS_ACTION": action.name, **action.env}
        values = []
        for name in action.secrets:
            value = self.secrets.get(name)
            if value is not None:
                env[name] = value
                values.append(value)
        for name in action.plain:
            value = self.secrets.get(name)
            if value is not None:
                env[name] = value
        code, output = self.runner(argv, env, action.timeout)
        for value in sorted(values, key=len, reverse=True):   # a secret never goes back to the caller
            for form in {value, value.strip()}:
                if len(form) >= 4:
                    output = output.replace(form, "[secret]")
        return {"exit_code": code, "output": output[:MAX_OUTPUT], "truncated": len(output) > MAX_OUTPUT}

    # ---- calls for every allowed user --------------------------------------
    def op_status(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        now = time.time()
        out: dict[str, Any] = {
            "ok": True,
            "grants": [{"id": k, "actions": g["actions"], "targets": g["targets"], "note": g.get("note", ""),
                        "minutes_left": int((g["expires"] - now) // 60)} for k, g in self._grants().items()],
            "pending": [{"id": k, "kind": a["kind"], "summary": a["summary"]}
                        for k, a in self._load("requests").items()
                        if a["status"] == "pending" and a["expires"] > now],
        }
        if req.get("actions"):
            out["actions"] = {name: {"access": a.access, "about": a.about, "defaults": a.defaults,
                                     "params": {k: p.pattern for k, p in a.params.items()}}
                              for name, a in self.actions().items()}
        return out

    def op_run(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        name = str(req.get("action", ""))
        action = self.actions().get(name)
        if action is None:
            raise RequestError(f"unknown action {name!r}")
        argv, used = action.build(req.get("params") or {})
        target = used.get("target", "-")
        call_id = hashlib.sha256(json.dumps([name, used], sort_keys=True).encode()).hexdigest()[:16]
        grant = self._matching_grant(name, target) if action.access == "write" else None
        if action.access == "write" and not grant:
            rid = self._new_request(peer, "run", f"{name} {json.dumps(used, sort_keys=True)}",
                                    {"action": name, "params": used}, str(req.get("reason", ""))[:300])
            self._audit(peer, "approval_requested", action=name, call=call_id, request=rid)
            return {"ok": False, "status": "approval_required", "request_id": rid,
                    "hint": "This action changes something. Ask for a grant, or wait for an approval."}
        result = self._execute(action, argv)
        self._audit(peer, "run", action=name, target=target, call=call_id, grant=grant,
                    exit_code=result["exit_code"])
        return {"ok": result["exit_code"] == 0, "status": "done", "grant": grant, **result}

    def op_request_grant(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        grant = self._clean_grant(req)
        summary = (f"grant {', '.join(grant['actions'])} on {', '.join(grant['targets'])} "
                   f"for {grant['minutes']} minutes")
        rid = self._new_request(peer, "grant", summary, grant, str(req.get("reason", ""))[:300])
        self._audit(peer, "grant_requested", request=rid, summary=summary)
        return {"ok": False, "status": "approval_required", "request_id": rid}

    def _event_payload(self, rid: str, item: dict[str, Any], event: str) -> dict[str, Any]:
        now = time.time()
        payload: dict[str, Any] = {
            "ok": event == "approved",
            "event": event,
            "status": "done" if event == "approved" else event,
            "request_id": rid,
            "kind": item["kind"],
        }
        if item["kind"] == "grant":
            req_payload = item["payload"]
            payload["actions"] = list(req_payload["actions"])
            payload["targets"] = list(req_payload["targets"])
            if event == "approved":
                gid = (item.get("result") or {}).get("grant")
                grant = self._load("grants").get(gid) if gid else None
                payload["grant_id"] = gid
                payload["minutes_left"] = max(0, int((grant["expires"] - now) // 60)) if grant else int(req_payload["minutes"])
            else:
                payload["grant_id"] = None
                payload["minutes_left"] = 0
        if item.get("result") is not None:
            payload["result"] = item["result"]
        return payload

    def op_result(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        item = self._load("requests").get(str(req.get("id", "")))
        if not item:
            return {"ok": False, "status": "unknown", "error": "unknown request id"}
        status = "expired" if item["status"] == "pending" and item["expires"] < time.time() else item["status"]
        return {"ok": status == "done", "status": status, "result": item.get("result")}

    def op_wait(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        rid = str(req.get("id", ""))
        raw_timeout = req.get("timeout")
        if raw_timeout is None:
            timeout = self.approval_minutes * 60
        elif isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)) or raw_timeout < 0:
            raise RequestError("'timeout' must be a non-negative number of seconds")
        else:
            timeout = min(float(raw_timeout), self.approval_minutes * 60 + 60)
        deadline = time.time() + timeout
        with self._cond:
            while True:
                item = self._load("requests").get(rid)
                if not item:
                    return {"ok": False, "event": "unknown", "status": "unknown", "request_id": rid,
                            "error": "unknown request id"}
                status = item["status"]
                if status == "done":
                    return self._event_payload(rid, item, "approved")
                if status == "denied":
                    return self._event_payload(rid, item, "denied")
                now = time.time()
                if status == "pending" and item["expires"] <= now:
                    return self._event_payload(rid, item, "expired")
                remaining = min(deadline, item["expires"]) - now if status == "pending" else deadline - now
                if remaining <= 0:
                    if status == "pending" and item["expires"] <= time.time():
                        return self._event_payload(rid, item, "expired")
                    return {"ok": False, "event": "pending", "status": "pending", "request_id": rid}
                self._cond.wait(timeout=remaining)

    # ---- shared ----------------------------------------------------------------
    def _clean_grant(self, req: dict[str, Any]) -> dict[str, Any]:
        actions, targets, minutes = req.get("actions"), req.get("targets", ["*"]), req.get("minutes")
        if not (isinstance(actions, list) and actions and all(isinstance(a, str) and a for a in actions)):
            raise RequestError("'actions' must be a list of action names or patterns such as host.*")
        known = [name for name, action in self.actions().items() if action.access == "write"]
        if not any(fnmatch.fnmatchcase(name, pattern) for pattern in actions for name in known):
            raise RequestError("no write action matches 'actions'")
        if not (isinstance(targets, list) and targets and all(isinstance(t, str) and t for t in targets)):
            raise RequestError("'targets' must be a list of target names, or [\"*\"]")
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= self.max_grant_minutes:
            raise RequestError(f"'minutes' must be 1 to {self.max_grant_minutes}")
        return {"actions": actions, "targets": targets, "minutes": minutes, "note": str(req.get("note", ""))[:200]}

    def _new_request(self, peer: Peer, kind: str, summary: str, payload: dict[str, Any], reason: str) -> str:
        with self.lock:
            now = time.time()
            items = {k: v for k, v in self._load("requests").items() if v["expires"] > now - 86400}
            rid = pysecrets.token_hex(6)
            items[rid] = {"kind": kind, "summary": summary[:600], "payload": payload, "reason": reason,
                          "caller": peer.describe(), "created": now,
                          "expires": now + self.approval_minutes * 60, "status": "pending"}
            self._save("requests", items)
        return rid

    def _add_grant(self, grant: dict[str, Any]) -> str:
        with self.lock:
            grants = self._load("grants")
            gid = pysecrets.token_hex(4)
            grants[gid] = {"actions": grant["actions"], "targets": grant["targets"], "note": grant.get("note", ""),
                           "created": time.time(), "expires": time.time() + grant["minutes"] * 60}
            self._save("grants", grants)
        return gid

    # ---- admin calls (polkit) ---------------------------------------------------
    def admin_overview(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        out = self.op_status({"actions": True}, peer)
        now = time.time()
        out["requests"] = [{"id": k, "kind": a["kind"], "summary": a["summary"], "reason": a["reason"],
                            "caller": a["caller"], "minutes_left": int((a["expires"] - now) // 60)}
                           for k, a in self._load("requests").items()
                           if a["status"] == "pending" and a["expires"] > now]
        users: dict[str, list[str]] = {}
        plain_users: dict[str, list[str]] = {}
        labels: dict[str, str] = {}
        for name, action in sorted(self.actions().items()):
            for secret in action.secrets:
                users.setdefault(secret, []).append(name)
            for item in action.plain:
                plain_users.setdefault(item, []).append(name)
            for key, label in action.labels.items():
                labels.setdefault(key, label)
        out["secrets"] = []
        for s in self.secret_names():
            entry: dict[str, Any] = {"name": s, "set": self.secrets.age_days(s) is not None,
                                     "age_days": self.secrets.age_days(s), "used_by": sorted(users[s])}
            if s in labels:
                entry["label"] = labels[s]
            out["secrets"].append(entry)
        out["plain"] = []
        for p in self.plain_names():
            value = self.secrets.get(p)
            entry = {"name": p, "set": self.secrets.age_days(p) is not None,
                     "age_days": self.secrets.age_days(p), "used_by": sorted(plain_users[p]),
                     "value": value if value is not None else ""}
            if p in labels:
                entry["label"] = labels[p]
            out["plain"].append(entry)
        out["secret_backend"] = self.secrets.backend
        out["actions_error"] = self.actions_error
        log = self.state / "audit.jsonl"
        out["audit"] = log.read_text().splitlines()[-80:] if log.is_file() else []
        return out

    def admin_decide(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        rid, approve = str(req.get("id", "")), req.get("approve") is True
        with self.lock:
            items = self._load("requests")
            item = items.get(rid)
            if not item or item["status"] != "pending" or item["expires"] < time.time():
                return {"ok": False, "error": "this request is not pending"}
            item["status"] = "running" if approve else "denied"   # used up: it cannot be approved again
            self._save("requests", items)
            if not approve:
                self._cond.notify_all()
        self._audit(peer, "approved" if approve else "denied", request=rid, summary=item["summary"])
        if not approve:
            return {"ok": True, "status": "denied"}
        if item["kind"] == "grant":
            result: Any = {"grant": self._add_grant(item["payload"])}
        else:
            action = self.actions().get(item["payload"]["action"])
            try:
                if action is None:
                    raise RequestError("the action is no longer in the action file")
                argv, _ = action.build(item["payload"]["params"])
                result = self._execute(action, argv)
            except RequestError as err:
                result = {"exit_code": None, "output": str(err)}
        with self._cond:
            items = self._load("requests")
            items[rid].update(status="done", result=result)
            self._save("requests", items)
            self._cond.notify_all()
        return {"ok": True, "status": "done", "result": result}

    def admin_grant(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        grant = self._clean_grant(req)
        gid = self._add_grant(grant)
        self._audit(peer, "grant_created", grant=gid, actions=grant["actions"], targets=grant["targets"],
                    minutes=grant["minutes"])
        return {"ok": True, "grant": gid}

    def admin_revoke(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        with self.lock:
            grants, gid = self._load("grants"), str(req.get("id", ""))
            if gid not in grants:
                return {"ok": False, "error": "unknown grant"}
            grants[gid]["revoked"] = True
            self._save("grants", grants)
        self._audit(peer, "grant_revoked", grant=gid)
        return {"ok": True}

    def admin_secret_set(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        name, value = str(req.get("name", "")), req.get("value")
        is_secret = name in self.secret_names()
        is_plain = name in self.plain_names()
        if not (is_secret or is_plain):
            raise RequestError("no action uses a secret or plain value with this name")
        if not isinstance(value, str) or not value or len(value) > 16384:
            raise RequestError("'value' must be text")
        self.secrets.set(name, value)
        self._audit(peer, "secret_set" if is_secret else "plain_set", name=name)
        return {"ok": True}

    def admin_secret_delete(self, req: dict[str, Any], peer: Peer) -> dict[str, Any]:
        name = str(req.get("name", ""))
        self.secrets.delete(name)
        self._audit(peer, "secret_deleted", name=name)
        return {"ok": True}

    # ---- dispatch ------------------------------------------------------------------
    def handle(self, req: Any, peer: Peer) -> dict[str, Any]:
        if peer.uid not in self.allowed_uids:
            return {"ok": False, "error": "this user may not use the broker"}
        if not isinstance(req, dict) or not isinstance(req.get("op"), str):
            return {"ok": False, "error": "a request must be an object with 'op'"}
        op = req["op"]
        try:
            if op.startswith("admin."):
                method = getattr(self, "admin_" + op[6:], None)
                if method is None:
                    return {"ok": False, "error": f"unknown op {op!r}"}
                if not self.authorizer.check(peer):
                    self._audit(peer, "admin_refused", op=op)
                    return {"ok": False, "status": "auth_required", "error": "authentication is required"}
                return method(req, peer)
            method = getattr(self, "op_" + op, None)
            if method is None:
                return {"ok": False, "error": f"unknown op {op!r}"}
            return method(req, peer)
        except RequestError as err:
            return {"ok": False, "error": str(err)}
        except Exception as err:  # one bad request must not stop the service
            return {"ok": False, "error": f"internal error: {type(err).__name__}"}


def serve(broker: Broker, socket_path: Path | str) -> Any:
    if sys.platform == "win32":
        from giveitaccess.win32_platform import Win32PipeServer

        return Win32PipeServer(broker, str(socket_path), Peer, MAX_REQUEST)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", creds)
            line = self.rfile.readline(MAX_REQUEST + 1)
            try:
                req = json.loads(line) if len(line) <= MAX_REQUEST else None
            except (json.JSONDecodeError, UnicodeDecodeError):
                req = None
            self.wfile.write(json.dumps(broker.handle(req, Peer(pid=pid, uid=uid))).encode() + b"\n")

    Path(socket_path).unlink(missing_ok=True)
    server = socketserver.ThreadingUnixStreamServer(str(socket_path), Handler)
    server.daemon_threads = True
    os.chmod(socket_path, 0o666)  # any local user can connect; the user id of the caller decides
    return server


def _uids(names: Any) -> list[int | str]:
    if not isinstance(names, list) or not names:
        raise ConfigError("'allowed_users' must list one user or more")
    out: list[int | str] = []
    if sys.platform == "win32":
        from giveitaccess.win32_platform import lookup_account_sid

        for name in names:
            try:
                out.append(lookup_account_sid(str(name)))
            except KeyError as err:
                raise ConfigError(f"user {name!r} does not exist") from err
        return out
    for name in names:
        try:
            out.append(name if isinstance(name, int) and not isinstance(name, bool) else pwd.getpwnam(str(name)).pw_uid)
        except KeyError as err:
            raise ConfigError(f"user {name!r} does not exist") from err
    return out


def main(argv: list[str] | None = None) -> int:
    is_win = sys.platform == "win32"
    default_cfg = Path(r"C:\ProgramData\GiveItAccess\config.toml") if is_win else Path("/etc/giveitaccess/config.toml")
    parser = argparse.ArgumentParser(description="GiveItAccess broker service")
    parser.add_argument("--config", type=Path, default=default_cfg)
    args = parser.parse_args(argv)
    if not is_win and os.geteuid() == 0:
        sys.exit("The broker must not run as root.")
    try:
        cfg = tomllib.loads(args.config.read_text(encoding="utf-8"))
        if is_win:
            from giveitaccess.win32_platform import WindowsAuthorizer

            authorizer: Any = WindowsAuthorizer()
            default_state = r"C:\ProgramData\GiveItAccess\state"
            default_actions = r"C:\ProgramData\GiveItAccess\actions.toml"
            default_sock = r"\\.\pipe\giveitaccess"
        else:
            authorizer = PolkitAuthorizer()
            default_state = "/var/lib/giveitaccess"
            default_actions = "/etc/giveitaccess/actions.toml"
            default_sock = "/run/giveitaccess/broker.sock"
        broker = Broker(
            state_dir=Path(cfg.get("state_dir", default_state)),
            actions_file=Path(cfg.get("actions_file", default_actions)),
            allowed_uids=_uids(cfg.get("allowed_users")), authorizer=authorizer,
            approval_minutes=int(cfg.get("approval_minutes", 15)),
            max_grant_minutes=int(cfg.get("max_grant_minutes", 720)),
        )
    except (OSError, tomllib.TOMLDecodeError, ConfigError, ValueError) as err:
        sys.exit(f"Configuration error: {err}")
    endpoint = cfg.get("socket", default_sock)
    server = serve(broker, endpoint if is_win else Path(endpoint))
    print(f"ready: {len(broker.actions())} actions, secrets stored with {broker.secrets.backend}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
