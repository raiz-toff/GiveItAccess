"""Load the action file and turn a request into one command line.

The owner of the computer writes the actions in a TOML file that only root
can change. A caller picks an action by name and gives values for its
parameters. A value is checked against the pattern of its parameter and then
placed into one argument. No shell reads it.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]*)\}")
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
SECRET = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
RESERVED_ENV = {"PATH", "HOME", "LANG", "USER", "SHELL", "PYTHONPATH", "IFS", "ENV", "BASH_ENV"}


class ConfigError(Exception):
    """The action file is wrong. The service does not start with it."""


class RequestError(Exception):
    """The caller sent a request that is not allowed."""


@dataclass(frozen=True)
class Action:
    name: str
    about: str
    access: str                       # "read" or "write"
    argv: tuple[str, ...]
    params: dict[str, re.Pattern[str]]
    defaults: dict[str, str]
    secrets: tuple[str, ...]
    timeout: int
    allow_leading_dash: bool = False
    env: dict[str, str] = field(default_factory=dict)
    plain: tuple[str, ...] = ()
    labels: dict[str, str] = field(default_factory=dict)

    def build(self, values: Any) -> tuple[list[str], dict[str, str]]:
        """Check ``values`` and return (command line, the values that were used)."""
        if not isinstance(values, dict):
            raise RequestError("params must be an object")
        merged = {**self.defaults, **values}
        for name in merged:
            if name not in self.params:
                raise RequestError(f"param {name!r} is not allowed for {self.name}")
        used: dict[str, str] = {}
        for name, pattern in self.params.items():
            if name not in merged:
                raise RequestError(f"param {name!r} is required for {self.name}")
            value = merged[name]
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                raise RequestError(f"param {name!r} must be text")
            value = str(value)
            if "\x00" in value or not pattern.fullmatch(value):
                raise RequestError(f"param {name!r} has a value that is not allowed")
            if value.startswith("-") and not self.allow_leading_dash:
                raise RequestError(f"param {name!r} must not start with '-'")
            used[name] = value
        argv = [PLACEHOLDER.sub(lambda m: used[m.group(1)], part) for part in self.argv]
        return argv, used

    @property
    def target_param(self) -> bool:
        return "target" in self.params


def _action(name: str, raw: Any) -> Action:
    def fail(text: str) -> ConfigError:
        return ConfigError(f"action {name!r}: {text}")

    if not NAME.fullmatch(name):
        raise ConfigError(f"action name {name!r} is not valid")
    if not isinstance(raw, dict):
        raise fail("must be a table")
    unknown = set(raw) - {"about", "access", "argv", "params", "defaults", "secrets", "plain", "labels", "timeout",
                          "allow_leading_dash", "env"}
    if unknown:
        raise fail(f"unknown keys {sorted(unknown)}")
    access = raw.get("access")
    if access not in ("read", "write"):
        raise fail("'access' must be \"read\" or \"write\"")
    argv = raw.get("argv")
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv)):
        raise fail("'argv' must be a list of text with one item or more")
    if PLACEHOLDER.search(argv[0]):
        raise fail("the program (first item of 'argv') must not contain a parameter")
    params: dict[str, re.Pattern[str]] = {}
    for key, pattern in (raw.get("params") or {}).items():
        if not PLACEHOLDER.fullmatch("{" + str(key) + "}") or not isinstance(pattern, str):
            raise fail(f"param {key!r} needs a lowercase name and a pattern")
        try:
            params[key] = re.compile(pattern, re.DOTALL)
        except re.error as err:
            raise fail(f"param {key!r} has a bad pattern: {err}") from err
    used = {m for part in argv for m in PLACEHOLDER.findall(part)}
    if used - set(params):
        raise fail(f"'argv' uses parameters with no pattern: {sorted(used - set(params))}")
    if set(params) - used:
        raise fail(f"parameters are not used in 'argv': {sorted(set(params) - used)}")
    defaults = raw.get("defaults") or {}
    if not (isinstance(defaults, dict) and all(k in params and isinstance(v, str) for k, v in defaults.items())):
        raise fail("'defaults' must give text for known parameters")
    secrets = raw.get("secrets") or []
    if not (isinstance(secrets, list) and all(isinstance(s, str) and SECRET.fullmatch(s) for s in secrets)):
        raise fail("'secrets' must be a list of names such as API_TOKEN")
    if RESERVED_ENV & set(secrets) or any(s.startswith("LD_") for s in secrets):
        raise fail("a secret must not use a reserved environment name")
    plain = raw.get("plain") or []
    if not (isinstance(plain, list) and all(isinstance(s, str) and SECRET.fullmatch(s) for s in plain)):
        raise fail("'plain' must be a list of names such as API_USER")
    if RESERVED_ENV & set(plain) or any(s.startswith("LD_") for s in plain):
        raise fail("a plain value must not use a reserved environment name")
    if set(secrets) & set(plain):
        raise fail("a name must not be in both 'secrets' and 'plain'")
    labels = raw.get("labels") or {}
    known_values = set(secrets) | set(plain)
    if not (isinstance(labels, dict) and all(k in known_values and isinstance(v, str) and v for k, v in labels.items())):
        raise fail("'labels' must map secret or plain names to short text")
    env = raw.get("env") or {}
    if not (isinstance(env, dict) and all(SECRET.fullmatch(str(k)) and isinstance(v, str) and k not in RESERVED_ENV
                                           and not str(k).startswith("LD_") for k, v in env.items())):
        raise fail("'env' must map names such as API_URL to text")
    timeout = raw.get("timeout", 120)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 86400:
        raise fail("'timeout' must be 1 to 86400 seconds")
    return Action(name=name, about=str(raw.get("about", "")), access=access, argv=tuple(argv), params=params,
                  defaults=dict(defaults), secrets=tuple(secrets), timeout=timeout,
                  allow_leading_dash=bool(raw.get("allow_leading_dash", False)), env=dict(env),
                  plain=tuple(plain), labels=dict(labels))


def load_actions(path: Path) -> dict[str, Action]:
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise ConfigError(f"cannot read {path}: {err}") from err
    actions = data.get("actions")
    if not isinstance(actions, dict) or not actions:
        raise ConfigError(f"{path} has no [actions.<name>] table")
    loaded = {name: _action(name, raw) for name, raw in actions.items()}
    secret_names = {s for action in loaded.values() for s in action.secrets}
    plain_names = {p for action in loaded.values() for p in action.plain}
    overlap = sorted(secret_names & plain_names)
    if overlap:
        raise ConfigError(f"names must not be both secret and plain across actions: {overlap}")
    return loaded
