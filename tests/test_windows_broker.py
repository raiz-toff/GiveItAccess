"""Native Windows Named Pipe, SID verification, DPAPI, and CLI tests (Issue #3)."""

from __future__ import annotations

import os
import secrets
import sys
import threading
import time
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only Named Pipe & DPAPI tests", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from giveitaccess import cli, client  # noqa: E402
from giveitaccess.server import Broker, Peer, SecretStore, serve  # noqa: E402
from giveitaccess.win32_platform import current_user_sid, lookup_account_sid  # noqa: E402

PY = sys.executable.replace("\\", "\\\\")
WIN_ACTIONS = f'''
[actions."demo.read"]
about = "read probe"
access = "read"
argv = ["{PY}", "-c", "print('read', '{{target}}')"]
params.target = "web1|web2"

[actions."demo.write"]
about = "write action"
access = "write"
argv = ["{PY}", "-c", "print('wrote', '{{text}}', 'on', '{{target}}')"]
params.target = "web1|web2"
params.text = "[a-z ]{{1,20}}"

[actions."secret.echo"]
about = "verify secret redaction"
access = "read"
argv = ["{PY}", "-c", "import os; print('leak=' + os.environ.get('API_TOKEN', ''))"]
secrets = ["API_TOKEN"]
'''


class FakeAuthorizer:
    def __init__(self, allow: bool = False) -> None:
        self.allow = allow
        self.calls: list[Peer] = []

    def check(self, peer: Peer) -> bool:
        self.calls.append(peer)
        return self.allow


def _start_pipe_broker(tmp_path: Path, *, allow_admin: bool = False, allowed_sids: list[str] | None = None):
    actions = tmp_path / "actions.toml"
    actions.write_text(WIN_ACTIONS, encoding="utf-8")
    auth = FakeAuthorizer(allow=allow_admin)
    sids = allowed_sids if allowed_sids is not None else [current_user_sid()]
    broker = Broker(
        state_dir=tmp_path / "state",
        actions_file=actions,
        allowed_uids=sids,
        authorizer=auth,
        secret_backend="auto",
    )
    pipe_name = rf"\\.\pipe\giveitaccess-test-{secrets.token_hex(6)}"
    server = serve(broker, pipe_name)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.15)
    return broker, auth, pipe_name, server, thread


def test_sid_lookup_matches_current_user():
    sid = current_user_sid()
    assert sid.startswith("S-1-5-")
    assert lookup_account_sid(os.environ["USERNAME"]) == sid
    assert lookup_account_sid(sid) == sid


def test_dpapi_secret_store_encrypts_at_rest(tmp_path: Path):
    store = SecretStore(tmp_path / "secrets", backend="auto")
    assert store.backend == "dpapi"
    secret_val = "super-sensitive-network-token-98765"
    store.set("API_TOKEN", secret_val)

    blob_path = tmp_path / "secrets" / "API_TOKEN.dpapi"
    assert blob_path.is_file()
    raw = blob_path.read_bytes()
    assert secret_val.encode("utf-8") not in raw
    assert store.get("API_TOKEN") == secret_val

    store.delete("API_TOKEN")
    assert store.get("API_TOKEN") is None


def test_named_pipe_read_write_approval_and_cli_exit_code_3(tmp_path: Path, monkeypatch):
    broker, auth, pipe_name, server, thread = _start_pipe_broker(tmp_path, allow_admin=False)
    try:
        # 1. Read action runs immediately over Named Pipe
        read_out = client.call({"op": "run", "action": "demo.read", "params": {"target": "web1"}}, path=pipe_name)
        assert read_out["ok"] is True
        assert read_out["status"] == "done"
        assert read_out["output"].strip() == "read web1"

        # 2. Ungranted write returns approval_required and CLI returns exit code 3
        monkeypatch.setattr(client, "SOCKET", pipe_name)
        rc = cli.main(["run", "demo.write", "target=web2", "text=hello"])
        assert rc == 3

        status = client.call({"op": "status"}, path=pipe_name)
        assert status["ok"] is True
        assert len(status["pending"]) == 1
        rid = status["pending"][0]["id"]

        # 3. Unauthenticated admin approval is refused
        refused = client.call({"op": "admin.decide", "id": rid, "approve": True}, path=pipe_name)
        assert refused["status"] == "auth_required"

        # 4. After Windows Hello / UAC authorizer succeeds, write executes and cannot replay
        auth.allow = True
        approved = client.call({"op": "admin.decide", "id": rid, "approve": True}, path=pipe_name)
        assert approved["ok"] is True
        assert approved["result"]["output"].strip() == "wrote hello on web2"

        replay = client.call({"op": "admin.decide", "id": rid, "approve": True}, path=pipe_name)
        assert replay["ok"] is False

        # 5. DPAPI secret injection & redaction over Named Pipe
        set_res = client.call(
            {"op": "admin.secret_set", "name": "API_TOKEN", "value": "topsecretvalue123"}, path=pipe_name
        )
        assert set_res["ok"] is True
        sec_out = client.call({"op": "run", "action": "secret.echo"}, path=pipe_name)
        assert sec_out["ok"] is True
        assert "topsecretvalue123" not in sec_out["output"]
        assert "[secret]" in sec_out["output"]
    finally:
        server.shutdown()
        thread.join(timeout=3)


def test_named_pipe_rejects_unauthorized_sid(tmp_path: Path):
    # Allow only Built-in Guest SID so our current user is denied by Broker.handle
    broker, _auth, pipe_name, server, thread = _start_pipe_broker(tmp_path, allowed_sids=["S-1-5-32-546"])
    try:
        # Either the pipe DACL denies connection (OSError) OR Broker rejects the SID
        try:
            ans = client.call({"op": "status"}, path=pipe_name)
            assert ans["ok"] is False
            assert "may not use the broker" in ans["error"]
        except OSError:
            pass
    finally:
        server.shutdown()
        thread.join(timeout=3)
