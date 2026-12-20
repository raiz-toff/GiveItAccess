"""No test here needs root, polkit or a network."""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from giveitaccess import cli, client, notify  # noqa: E402
from giveitaccess.actions import ConfigError, RequestError, load_actions  # noqa: E402
from giveitaccess.server import (  # noqa: E402
    AwsSecretsStore,
    BitwardenStore,
    Broker,
    Peer,
    VaultStore,
    _build_secret_store,
    run_command,
    serve,
)

ME = Peer(pid=os.getpid(), uid=os.getuid())
ACTIONS = '''
[actions."demo.read"]
about = "read"
access = "read"
argv = ["echo", "read", "{target}"]
params.target = "web1|web2"

[actions."demo.write"]
access = "write"
argv = ["echo", "wrote", "{text}", "on", "{target}"]
params.target = "web1|web2"
params.text = "[a-z ]{1,20}"

[actions."api.get"]
access = "read"
argv = ["sh", "-c", "printf %s \\"$API_TOKEN\\""]
secrets = ["API_TOKEN"]

[actions."other.write"]
access = "write"
argv = ["true"]
'''


class Auth:
    def __init__(self, allow: bool) -> None:
        self.allow = allow

    def check(self, peer: Peer) -> bool:
        return self.allow


def make(tmp_path: Path, *, admin: bool = False, uids=None, text: str = ACTIONS) -> Broker:
    actions = tmp_path / "actions.toml"
    actions.write_text(text)
    return Broker(state_dir=tmp_path / "state", actions_file=actions,
                  allowed_uids=[os.getuid()] if uids is None else uids, authorizer=Auth(admin),
                  secret_backend="plain")


def run(broker: Broker, action: str, **params):
    return broker.handle({"op": "run", "action": action, "params": params}, ME)


def test_read_runs_at_once(tmp_path):
    out = run(make(tmp_path), "demo.read", target="web1")
    assert out["ok"] and out["status"] == "done" and out["output"].strip() == "read web1"


def test_write_waits_and_nothing_runs(tmp_path):
    broker = make(tmp_path)
    calls = []
    broker.runner = lambda argv, env, timeout: calls.append(argv) or (0, "")
    out = run(broker, "demo.write", target="web1", text="hello")
    assert out["status"] == "approval_required" and calls == []
    assert broker.handle({"op": "result", "id": out["request_id"]}, ME)["status"] == "pending"


def test_caller_without_authentication_cannot_use_admin_calls(tmp_path):
    broker = make(tmp_path, admin=False)
    rid = run(broker, "demo.write", target="web1", text="hello")["request_id"]
    for req in ({"op": "admin.decide", "id": rid, "approve": True},
                {"op": "admin.grant", "actions": ["*"], "targets": ["*"], "minutes": 5},
                {"op": "admin.secret_set", "name": "API_TOKEN", "value": "x"},
                {"op": "admin.overview"}):
        assert broker.handle(req, ME)["status"] == "auth_required"
    assert broker.handle({"op": "result", "id": rid}, ME)["status"] == "pending"
    assert broker.handle({"op": "status"}, ME)["grants"] == []


def test_approval_runs_the_stored_call_one_time(tmp_path):
    broker = make(tmp_path, admin=True)
    rid = run(broker, "demo.write", target="web2", text="hello")["request_id"]
    done = broker.handle({"op": "admin.decide", "id": rid, "approve": True}, ME)
    assert done["result"]["output"].strip() == "wrote hello on web2"
    assert broker.handle({"op": "admin.decide", "id": rid, "approve": True}, ME)["ok"] is False
    assert broker.handle({"op": "result", "id": rid}, ME)["status"] == "done"


def test_denied_request_does_not_run(tmp_path):
    broker = make(tmp_path, admin=True)
    calls = []
    broker.runner = lambda argv, env, timeout: calls.append(argv) or (0, "")
    rid = run(broker, "demo.write", target="web1", text="hello")["request_id"]
    broker.handle({"op": "admin.decide", "id": rid, "approve": False}, ME)
    assert calls == [] and broker.handle({"op": "result", "id": rid}, ME)["status"] == "denied"


def test_grant_covers_only_its_actions_and_targets(tmp_path):
    broker = make(tmp_path, admin=True)
    gid = broker.handle({"op": "admin.grant", "actions": ["demo.*"], "targets": ["web1"], "minutes": 10}, ME)["grant"]
    assert run(broker, "demo.write", target="web1", text="hello")["grant"] == gid
    assert run(broker, "demo.write", target="web2", text="hello")["status"] == "approval_required"
    assert run(broker, "other.write")["status"] == "approval_required"
    broker.handle({"op": "admin.revoke", "id": gid}, ME)
    assert run(broker, "demo.write", target="web1", text="hello")["status"] == "approval_required"


def test_grant_expires(tmp_path, monkeypatch):
    import time as real
    broker = make(tmp_path, admin=True)
    broker.handle({"op": "admin.grant", "actions": ["demo.write"], "targets": ["*"], "minutes": 1}, ME)
    later = real.time() + 61
    monkeypatch.setattr("giveitaccess.server.time.time", lambda: later)
    assert broker._matching_grant("demo.write", "web1") is None


def test_caller_can_ask_for_a_grant_and_a_person_approves_it(tmp_path):
    broker = make(tmp_path, admin=True)
    ask = broker.handle({"op": "request_grant", "actions": ["demo.*"], "targets": ["web1"], "minutes": 30}, ME)
    assert ask["status"] == "approval_required" and broker.handle({"op": "status"}, ME)["grants"] == []
    broker.handle({"op": "admin.decide", "id": ask["request_id"], "approve": True}, ME)
    grants = broker.handle({"op": "status"}, ME)["grants"]
    assert len(grants) == 1 and 28 <= grants[0]["minutes_left"] <= 30


def test_wait_receives_immediate_grant_approved_event(tmp_path):
    broker = make(tmp_path, admin=True)
    rid = broker.handle({"op": "request_grant", "actions": ["demo.*"], "targets": ["web1"], "minutes": 30}, ME)["request_id"]
    out: dict = {}
    waiter = threading.Thread(target=lambda: out.update(broker.handle({"op": "wait", "id": rid, "timeout": 5}, ME)))
    waiter.start()
    decided = broker.handle({"op": "admin.decide", "id": rid, "approve": True}, ME)
    waiter.join(timeout=3)
    assert not waiter.is_alive()
    assert out["ok"] is True and out["event"] == "approved" and out["status"] == "done"
    assert out["request_id"] == rid and out["grant_id"] == decided["result"]["grant"]
    assert out["actions"] == ["demo.*"] and out["targets"] == ["web1"]
    assert 28 <= out["minutes_left"] <= 30


def test_wait_reports_denied_and_expired_grant_events(tmp_path):
    import time as real
    broker = make(tmp_path, admin=True)
    rid_deny = broker.handle({"op": "request_grant", "actions": ["demo.*"], "targets": ["web1"], "minutes": 10}, ME)["request_id"]
    broker.handle({"op": "admin.decide", "id": rid_deny, "approve": False}, ME)
    denied = broker.handle({"op": "wait", "id": rid_deny, "timeout": 1}, ME)
    assert denied["ok"] is False and denied["event"] == "denied" and denied["status"] == "denied"
    assert denied["grant_id"] is None and denied["minutes_left"] == 0

    rid_exp = broker.handle({"op": "request_grant", "actions": ["demo.*"], "targets": ["web1"], "minutes": 10}, ME)["request_id"]
    reqs = broker._load("requests")
    reqs[rid_exp]["expires"] = real.time() - 1
    broker._save("requests", reqs)
    expired = broker.handle({"op": "wait", "id": rid_exp, "timeout": 1}, ME)
    assert expired["ok"] is False and expired["event"] == "expired" and expired["status"] == "expired"
    assert expired["grant_id"] is None and expired["minutes_left"] == 0


@pytest.mark.parametrize("bad", [
    {"actions": ["demo.*"], "minutes": 100000},
    {"actions": ["demo.read"], "minutes": 5},          # a read action needs no grant
    {"actions": ["nothing"], "minutes": 5},
    {"actions": [], "minutes": 5},
    {"actions": ["demo.*"], "targets": "web1", "minutes": 5},
    {"actions": ["demo.*"], "minutes": True},
])
def test_bad_grants_are_refused(tmp_path, bad):
    assert make(tmp_path, admin=True).handle({"op": "admin.grant", **bad}, ME)["ok"] is False


@pytest.mark.parametrize("params", [
    {"target": "web3"},
    {"target": "web1; rm -rf /"},
    {"target": "web1\nweb2"},
    {"target": "web1", "extra": "x"},
    {"target": ["web1"]},
    {"target": True},
    {},
])
def test_values_outside_the_pattern_are_refused(tmp_path, params):
    out = run(make(tmp_path), "demo.read", **params)
    assert out["ok"] is False and "error" in out


def test_a_value_is_one_argument_and_no_shell_reads_it(tmp_path):
    text = '[actions.a]\naccess = "read"\nargv = ["printf", "%s|", "{v}", "end"]\nparams.v = ".{1,40}"\n'
    out = run(make(tmp_path, text=text), "a", v="x; echo hacked $(id) `id` > /tmp/x")
    assert out["output"] == "x; echo hacked $(id) `id` > /tmp/x|end|"


def test_a_value_cannot_start_an_option(tmp_path):
    text = '[actions.a]\naccess = "read"\nargv = ["echo", "{v}"]\nparams.v = ".{1,40}"\n'
    assert "must not start" in run(make(tmp_path, text=text), "a", v="--help")["error"]


def test_secret_reaches_only_its_action_and_never_the_caller(tmp_path):
    broker = make(tmp_path, admin=True)
    assert broker.handle({"op": "admin.secret_set", "name": "API_TOKEN", "value": "s3cret-value"}, ME)["ok"]
    out = run(broker, "api.get")
    assert out["output"] == "[secret]" and "s3cret-value" not in json.dumps(out)
    seen = {}
    broker.runner = lambda argv, env, timeout: seen.update(env) or (0, "")
    run(broker, "demo.read", target="web1")
    assert "API_TOKEN" not in seen
    overview = broker.handle({"op": "admin.overview"}, ME)
    assert overview["secrets"] == [{"name": "API_TOKEN", "set": True, "age_days": 0, "used_by": ["api.get"]}]
    assert overview["plain"] == []
    assert "s3cret-value" not in json.dumps(overview)
    assert broker.handle({"op": "admin.secret_set", "name": "PATH", "value": "x"}, ME)["ok"] is False
    assert oct((tmp_path / "state" / "secrets" / "API_TOKEN.plain").stat().st_mode & 0o777) == "0o600"


def test_plain_value_reaches_only_its_action_and_can_be_read_back(tmp_path):
    text = '''
[actions."api.auth"]
access = "read"
argv = ["sh", "-c", "printf %s:%s \\"$API_USER\\" \\"$API_TOKEN\\""]
plain = ["API_USER"]
secrets = ["API_TOKEN"]
labels = { API_USER = "Username", API_TOKEN = "Password" }

[actions."other.read"]
access = "read"
argv = ["true"]
'''
    broker = make(tmp_path, admin=True, text=text)
    assert broker.handle({"op": "admin.secret_set", "name": "API_USER", "value": "alice"}, ME)["ok"]
    assert broker.handle({"op": "admin.secret_set", "name": "API_TOKEN", "value": "s3cret-pass"}, ME)["ok"]
    out = run(broker, "api.auth")
    assert out["output"] == "alice:[secret]"
    seen = {}
    broker.runner = lambda argv, env, timeout: seen.update(env) or (0, "")
    run(broker, "other.read")
    assert "API_USER" not in seen and "API_TOKEN" not in seen
    overview = broker.handle({"op": "admin.overview"}, ME)
    assert overview["plain"] == [
        {"name": "API_USER", "set": True, "age_days": 0, "used_by": ["api.auth"], "value": "alice", "label": "Username"}
    ]
    assert overview["secrets"] == [
        {"name": "API_TOKEN", "set": True, "age_days": 0, "used_by": ["api.auth"], "label": "Password"}
    ]
    assert "s3cret-pass" not in json.dumps(overview)


def test_other_users_are_refused(tmp_path):
    broker = make(tmp_path, uids=[os.getuid() + 1])
    assert broker.handle({"op": "status"}, ME) == {"ok": False, "error": "this user may not use the broker"}


def test_every_decision_is_in_the_log(tmp_path):
    broker = make(tmp_path, admin=True)
    run(broker, "demo.read", target="web1")
    rid = run(broker, "demo.write", target="web1", text="hello")["request_id"]
    broker.handle({"op": "admin.decide", "id": rid, "approve": True}, ME)
    lines = (tmp_path / "state" / "audit.jsonl").read_text().splitlines()
    assert [json.loads(line)["event"] for line in lines] == ["run", "approval_requested", "approved"]


def test_changed_action_file_is_read_again_and_a_bad_one_is_ignored(tmp_path):
    broker = make(tmp_path)
    path = tmp_path / "actions.toml"
    path.write_text(ACTIONS + '\n[actions.new]\naccess = "read"\nargv = ["true"]\n')
    os.utime(path, (1, 1))
    assert "new" in broker.actions()
    path.write_text("this is not toml [")
    os.utime(path, (2, 2))
    assert "new" in broker.actions() and broker.actions_error


@pytest.mark.parametrize("body", [
    'access = "admin"\nargv = ["true"]',
    'access = "read"\nargv = []',
    'access = "read"\nargv = ["{prog}"]\nparams.prog = ".*"',
    'access = "read"\nargv = ["echo", "{x}"]',
    'access = "read"\nargv = ["echo"]\nparams.x = ".*"',
    'access = "read"\nargv = ["echo", "{x}"]\nparams.x = "("',
    'access = "read"\nargv = ["true"]\nsecrets = ["PATH"]',
    'access = "read"\nargv = ["true"]\nsecrets = ["LD_PRELOAD"]',
    'access = "read"\nargv = ["true"]\nplain = ["PATH"]',
    'access = "read"\nargv = ["true"]\nplain = ["LD_PRELOAD"]',
    'access = "read"\nargv = ["true"]\nsecrets = ["API_KEY"]\nplain = ["API_KEY"]',
    'access = "read"\nargv = ["true"]\nsecrets = ["API_KEY"]\nlabels = { UNKNOWN = "Key" }',
    'access = "read"\nargv = ["true"]\nenv = { LD_PRELOAD = "x" }',
    'access = "read"\nargv = ["true"]\nshell = true',
])
def test_wrong_action_files_do_not_load(tmp_path, body):
    path = tmp_path / "a.toml"
    path.write_text(f"[actions.a]\n{body}\n")
    with pytest.raises(ConfigError):
        load_actions(path)


def test_name_cannot_be_secret_and_plain_across_actions(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text(
        '[actions.one]\naccess = "read"\nargv = ["true"]\nsecrets = ["SHARED"]\n'
        '[actions.two]\naccess = "read"\nargv = ["true"]\nplain = ["SHARED"]\n'
    )
    with pytest.raises(ConfigError):
        load_actions(path)


def test_example_action_file_loads():
    actions = load_actions(Path(__file__).resolve().parents[1] / "examples" / "actions.toml")
    assert actions["demo.uptime"].access == "read" and actions["demo.echo"].access == "write"
    with pytest.raises(RequestError):
        actions["demo.echo"].build({"text": "a;b"})


def test_program_that_does_not_exist_gives_an_error_not_a_crash():
    assert run_command(["/nonexistent/program"], {"HOME": "/"}, 5)[0] == 127


def test_notifier_shows_each_request_one_time():
    seen: set[str] = set()
    first = notify.new_requests([{"id": "a"}], seen)
    second = notify.new_requests([{"id": "a"}, {"id": "b"}], seen)
    third = notify.new_requests([], seen)
    again = notify.new_requests([{"id": "a"}], seen)
    assert [[i["id"] for i in x] for x in (first, second, third, again)] == [["a"], ["b"], [], ["a"]]
    assert notify.run(lambda: {"ok": False}, lambda item: None, sleep=lambda s: None, rounds=2) == 1


@pytest.mark.parametrize("clicked", ["default", "review"])
def test_notifier_click_opens_requests_view(monkeypatch, clicked):
    import types
    opened = []
    monkeypatch.setattr(notify.subprocess, "run", lambda *a, **k: types.SimpleNamespace(stdout=f"{clicked}\n"))
    monkeypatch.setattr(notify.subprocess, "Popen", lambda cmd, **k: opened.append(cmd))
    notify.show({"id": "abc", "kind": "grant", "summary": "grant demo.* on web1"})
    assert opened == [[*notify.WINDOW, "--page=requests"]]


def test_socket_round_trip_with_the_command(tmp_path, capsys, monkeypatch):
    broker = make(tmp_path)
    sock = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / f"gia-test-{os.getpid()}.sock"
    server = serve(broker, sock)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(client, "SOCKET", str(sock))
        assert cli.main(["run", "demo.read", "target=web1"]) == 0
        assert json.loads(capsys.readouterr().out)["output"].strip() == "read web1"
        assert cli.main(["run", "demo.write", "target=web1", "text=true"]) == 3
        assert cli.main(["run", "demo.read", "target=nope"]) == 1
        assert cli.main(["status", "--actions"]) == 0
    finally:
        server.shutdown()
        server.server_close()
        sock.unlink(missing_ok=True)


def test_skill_file_has_a_name_and_a_description():
    text = (Path(__file__).resolve().parents[1] / "skills" / "giveitaccess" / "SKILL.md").read_text()
    head = text.split("---")[1]
    assert "name: giveitaccess" in head and "description: " in head
    for command in ("gia status --actions", "gia run ", "gia request-grant ", "gia result "):
        assert command in text


def test_bitwarden_store_uses_bws_and_keeps_token_isolated(tmp_path, monkeypatch):
    import types
    token_file = tmp_path / "bws.token"
    token_file.write_text("bws-machine-token\n")
    calls = []

    def fake_run(cmd, env=None, **_kwargs):
        calls.append((cmd, env))
        if cmd[-3:] == ["secret", "list", "proj-1"]:
            return types.SimpleNamespace(
                returncode=0, stderr="",
                stdout=json.dumps([{"id": "s1", "key": "API_TOKEN", "value": "bw-secret",
                                    "revisionDate": "2026-12-20T00:00:00Z"}]),
            )
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("giveitaccess.server.subprocess.run", fake_run)
    store = BitwardenStore(token_file=token_file, project_id="proj-1", server_url="https://vault.example.com")
    assert store.get("API_TOKEN") == "bw-secret"
    assert store.get("MISSING") is None
    assert calls[0][0] == ["bws", "--server-url", "https://vault.example.com", "--output", "json",
                           "secret", "list", "proj-1"]
    assert calls[0][1]["BWS_ACCESS_TOKEN"] == "bws-machine-token"
    store.set("API_TOKEN", "new-val")
    assert calls[-1][0][-5:] == ["secret", "edit", "--value", "new-val", "s1"]
    store.set("NEW_KEY", "created-val")
    assert ["secret", "create", "NEW_KEY", "created-val", "proj-1"] == calls[-1][0][-5:]
    store.delete("API_TOKEN")
    assert calls[-1][0][-3:] == ["secret", "delete", "s1"]
    assert isinstance(store.age_days("API_TOKEN"), int)


def test_vault_store_reads_writes_and_deletes_kv_v2(tmp_path, monkeypatch):
    import types
    token_file = tmp_path / "vault.token"
    token_file.write_text("hvs.scoped-token\n")
    calls = []

    def fake_run(cmd, env=None, **_kwargs):
        calls.append((cmd, env))
        if cmd[1:3] == ["kv", "get"] and cmd[-1].endswith("/API_TOKEN"):
            return types.SimpleNamespace(
                returncode=0, stderr="",
                stdout=json.dumps({"data": {"data": {"value": "vault-secret"},
                                            "metadata": {"created_time": "2026-12-20T00:00:00Z"}}}),
            )
        if cmd[1:3] == ["kv", "get"]:
            return types.SimpleNamespace(returncode=2, stdout="", stderr="")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("giveitaccess.server.subprocess.run", fake_run)
    store = VaultStore(addr="https://vault.example.com:8200", token_file=token_file,
                       mount="secret", path="giveitaccess", namespace="ops")
    assert store.get("API_TOKEN") == "vault-secret"
    assert store.get("MISSING") is None
    assert calls[0][1]["VAULT_ADDR"] == "https://vault.example.com:8200"
    assert calls[0][1]["VAULT_TOKEN"] == "hvs.scoped-token"
    assert calls[0][1]["VAULT_NAMESPACE"] == "ops"
    store.set("API_TOKEN", "updated")
    assert calls[-1][0] == ["vault", "kv", "put", "secret/giveitaccess/API_TOKEN", "value=updated"]
    store.delete("API_TOKEN")
    assert calls[-1][0] == ["vault", "kv", "metadata", "delete", "secret/giveitaccess/API_TOKEN"]
    assert isinstance(store.age_days("API_TOKEN"), int)


def test_aws_secrets_store_reads_writes_and_deletes(monkeypatch):
    import types
    calls = []

    def fake_run(cmd, env=None, **_kwargs):
        calls.append(cmd)
        if "get-secret-value" in cmd:
            if "giveitaccess/API_TOKEN" in cmd:
                return types.SimpleNamespace(returncode=0, stderr="",
                                             stdout=json.dumps({"SecretString": "aws-secret"}))
            return types.SimpleNamespace(returncode=254, stdout="", stderr="ResourceNotFoundException")
        if "describe-secret" in cmd:
            if "giveitaccess/API_TOKEN" in cmd:
                return types.SimpleNamespace(returncode=0, stderr="",
                                             stdout=json.dumps({"LastChangedDate": "2026-12-20T00:00:00Z"}))
            return types.SimpleNamespace(returncode=254, stdout="", stderr="ResourceNotFoundException")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("giveitaccess.server.subprocess.run", fake_run)
    store = AwsSecretsStore(prefix="giveitaccess/", region="us-east-1")
    assert store.get("API_TOKEN") == "aws-secret"
    assert store.get("MISSING") is None
    assert "--region" in calls[0] and "us-east-1" in calls[0]
    store.set("API_TOKEN", "updated")
    assert "put-secret-value" in calls[-1]
    store.set("NEW_KEY", "created")
    assert "create-secret" in calls[-1]
    store.delete("API_TOKEN")
    assert "delete-secret" in calls[-1]
    assert isinstance(store.age_days("API_TOKEN"), int)


def test_build_secret_store_selects_and_validates_enterprise_backends(tmp_path):
    bw_tok = tmp_path / "bw.token"
    bw_tok.write_text("tok")
    assert _build_secret_store({"secret_backend": "bitwarden", "bws_token_file": str(bw_tok)}, tmp_path).backend == "bitwarden"
    v_tok = tmp_path / "v.token"
    v_tok.write_text("tok")
    assert _build_secret_store({"secret_backend": "vault", "vault_addr": "https://v", "vault_token_file": str(v_tok)}, tmp_path).backend == "vault"
    assert _build_secret_store({"secret_backend": "aws"}, tmp_path).backend == "aws"
    with pytest.raises(ConfigError):
        _build_secret_store({"secret_backend": "bitwarden"}, tmp_path)
    with pytest.raises(ConfigError):
        _build_secret_store({"secret_backend": "vault"}, tmp_path)
    with pytest.raises(ConfigError):
        _build_secret_store({"secret_backend": "bogus"}, tmp_path)
