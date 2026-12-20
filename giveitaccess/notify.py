"""Show a desktop notification when a caller asks for an approval or a grant.

It runs in the desktop session of the user. The notification is only a
reminder: an approval still needs the GiveItAccess window, which
authenticates the person and shows the exact call.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from giveitaccess.client import call

POLL_SECONDS = 5
WINDOW = [sys.executable, "-m", "giveitaccess.window"]


def new_requests(pending: list[dict[str, Any]], seen: set[str]) -> list[dict[str, Any]]:
    """Return the requests that were not shown before. Forget the ids that
    are not pending now."""
    current = {str(item["id"]) for item in pending}
    fresh = [item for item in pending if str(item["id"]) not in seen]
    seen.intersection_update(current)
    seen.update(current)
    return fresh


def show(item: dict[str, Any]) -> None:
    title = "A grant is requested" if item.get("kind") == "grant" else "An approval is requested"
    try:
        proc = subprocess.run(
            ["notify-send", "--app-name=GiveItAccess", "--icon=dialog-password", "--urgency=critical",
             "--action=default=Open", "--action=review=Review", "--", title, str(item.get("summary", ""))[:300]],
            capture_output=True, text=True)
    except OSError:
        return
    if proc.stdout.strip() in ("default", "review"):
        subprocess.Popen([*WINDOW, "--page=requests"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)


def run(poll: Callable[[], dict[str, Any]], notify: Callable[[dict[str, Any]], None],
        sleep: Callable[[float], None] = time.sleep, rounds: int | None = None) -> int:
    seen: set[str] = set()
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            answer = poll()
        except (OSError, json.JSONDecodeError):
            answer = None             # the broker is not running: try again later
        if answer is not None:
            if not answer.get("ok"):
                return 1              # the broker does not allow this user
            for item in new_requests(answer.get("pending", []), seen):
                threading.Thread(target=notify, args=(item,), daemon=True).start()
        sleep(POLL_SECONDS)
    return 0


def main() -> int:
    return run(lambda: call({"op": "status"}, timeout=10), show)


if __name__ == "__main__":
    sys.exit(main())
