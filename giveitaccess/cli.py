"""gia: the command that an agent or a script uses. One call, one JSON answer.

    gia status [--actions]
    gia run ACTION [name=value ...] [--reason TEXT] [--wait SECONDS]
    gia request-grant --actions PATTERN... [--targets NAME...] --minutes N [--reason TEXT] [--wait SECONDS]
    gia result REQUEST_ID

A read action runs at once. A write action runs at once when a grant covers
it. If not, the answer has the status "approval_required", and a person
approves or denies it in the GiveItAccess window.

Exit code: 0 done, 1 failed or denied, 2 usage or no broker, 3 waiting for a person.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from giveitaccess import client


def _params(pairs: list[str]) -> dict[str, str]:
    out = {}
    for pair in pairs:
        if "=" not in pair:
            raise SystemExit(f"expected name=value, got {pair!r}")
        name, value = pair.split("=", 1)
        out[name] = value
    return out


def _wait(answer: dict[str, Any], seconds: int) -> dict[str, Any]:
    end = time.time() + seconds
    while answer.get("status") == "approval_required" and time.time() < end:
        time.sleep(2)
        later = client.call({"op": "result", "id": answer["request_id"]})
        if later.get("status") != "pending":
            return {**later, "request_id": answer["request_id"]}
    return answer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gia", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status").add_argument("--actions", action="store_true", help="also list the actions")
    run = sub.add_parser("run")
    run.add_argument("action")
    run.add_argument("params", nargs="*")
    grant = sub.add_parser("request-grant")
    grant.add_argument("--actions", nargs="+", required=True)
    grant.add_argument("--targets", nargs="+", default=["*"])
    grant.add_argument("--minutes", type=int, required=True)
    for item in (run, grant):
        item.add_argument("--reason", default="", help="shown to the person who approves")
        item.add_argument("--wait", type=int, default=0, help="seconds to wait for the person")
    sub.add_parser("result").add_argument("id")
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            answer = client.call({"op": "status", "actions": args.actions})
        elif args.command == "run":
            answer = _wait(client.call({"op": "run", "action": args.action, "params": _params(args.params),
                                        "reason": args.reason}), args.wait)
        elif args.command == "request-grant":
            answer = _wait(client.call({"op": "request_grant", "actions": args.actions, "targets": args.targets,
                                        "minutes": args.minutes, "reason": args.reason, "note": args.reason}),
                           args.wait)
        else:
            answer = client.call({"op": "result", "id": args.id})
    except (OSError, json.JSONDecodeError) as err:
        print(json.dumps({"ok": False, "error": f"cannot reach the broker at {client.SOCKET}: {err}"}))
        return 2
    print(json.dumps(answer, indent=1))
    if answer.get("status") in ("approval_required", "pending"):
        return 3
    return 0 if answer.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
