"""Redis ACL admission.

Seven ordered stages: config, auth, select, key, command, channel, reply.
Key and channel patterns use the full glob form, a deny rule always beats an
allow rule no matter where it appears in the list, and the selected database
is part of the reply digest.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re

ERROR = "invalid acl request"
STAGES = ("config", "auth", "select", "key", "command", "channel", "reply")
COMMANDS = ("get", "set", "hget", "hset", "del", "publish", "subscribe", "expire")
USER = re.compile(r"^[a-z][a-z0-9_-]{1,15}$")
PASSWORD = re.compile(r"^p_[0-9a-f]{24}$")
KEYPAT = re.compile(r"^[a-z0-9*][a-z0-9*:._-]{0,31}$")
RULE = re.compile(r"^[+-][a-z]{2,12}$")
MAX_USERS = 4
MAX_KEYS = 3
MAX_RULES = 3
MAX_CHANNELS = 2
MAX_DATABASES = 16
MIN_KEY_LEN = 8
MAX_KEY_LEN = 128
KEYS = ("user", "password", "db", "key", "command", "channel")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, command table and numeric bounds."""
    return {
        "stages": list(STAGES),
        "commands": list(COMMANDS),
        "databases": [0, MAX_DATABASES - 1],
        "users": [1, MAX_USERS],
        "keys": [1, MAX_KEYS],
    }


def compile_acl(document):
    """Validate one ACL file and freeze its user rules."""
    raw = _exact(document, ("users", "databases", "max_key_len"))
    users = []
    names = set()
    for item in _items(raw["users"], 1, MAX_USERS):
        entry = _exact(item, ("name", "password", "keys", "commands", "channels"))
        name = _text(entry["name"], 16)
        if USER.match(name) is None:
            _fail()
        if name in names:
            _fail()
        names.add(name)
        secret = _text(entry["password"], 32)
        if PASSWORD.match(secret) is None:
            _fail()
        patterns = []
        for value in _items(entry["keys"], 1, MAX_KEYS):
            pattern = _text(value, 32)
            if KEYPAT.match(pattern) is None:
                _fail()
            patterns.append(pattern)
        rules = []
        for value in _items(entry["commands"], 1, MAX_RULES):
            rule = _text(value, 16)
            if RULE.match(rule) is None or rule[1:] not in COMMANDS:
                _fail()
            if any(existing[0] == rule[0] and existing[1:] == rule[1:] for existing in rules):
                _fail()
            rules.append(rule)
        channels = []
        for value in _items(entry["channels"], 0, MAX_CHANNELS):
            pattern = _text(value, 32)
            if KEYPAT.match(pattern) is None:
                _fail()
            channels.append(pattern)
        users.append(
            {
                "name": name,
                "password": secret,
                "keys": patterns,
                "commands": rules,
                "channels": channels,
            }
        )
    databases = _int(raw["databases"], 1, MAX_DATABASES)
    limit = _int(raw["max_key_len"], MIN_KEY_LEN, MAX_KEY_LEN)
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "users": users,
        "databases": databases,
        "max_key_len": limit,
    }


def authenticate(configured, request):
    """Resolve the user and compare the full password."""
    if configured.get("state") != "configured":
        return configured
    body = _exact(request, KEYS)
    name = _text(body["user"], 16)
    known = None
    for item in configured["users"]:
        if item["name"] == name:
            known = item
    if known is None:
        return _skip("auth", "user")
    password = _text(body["password"], 32)
    if password != known["password"]:
        return _skip("auth", "password")
    state = dict(configured)
    state.update(
        {
            "state": "authed",
            "stage": "auth",
            "stages": list(STAGES[:2]),
            "user": known,
        }
    )
    return state


def select_db(authed, request):
    """Select one database below the configured count."""
    if authed.get("state") != "authed":
        return authed
    body = _exact(request, KEYS)
    db = _int(body["db"], 0, authed["databases"] - 1)
    state = dict(authed)
    state.update(
        {
            "state": "selected",
            "stage": "select",
            "stages": list(STAGES[:3]),
            "db": db,
        }
    )
    return state


def check_key(selected, request):
    """Match the key against the user glob patterns."""
    if selected.get("state") != "selected":
        return selected
    body = _exact(request, KEYS)
    key = _text(body["key"], selected["max_key_len"])
    if not any(fnmatch.fnmatchcase(key, item) for item in selected["user"]["keys"]):
        return {
            "state": "skipped",
            "stage": "key",
            "stages": list(STAGES[:4]),
            "allowed": False,
            "reason": "key",
        }
    state = dict(selected)
    state.update(
        {
            "state": "keyed",
            "stage": "key",
            "stages": list(STAGES[:4]),
            "key": key,
        }
    )
    return state


def check_command(keyed, request):
    """Apply the command rules, letting a deny beat any allow."""
    if keyed.get("state") != "keyed":
        return keyed
    body = _exact(request, KEYS)
    command = _text(body["command"], 16)
    if command not in COMMANDS:
        _fail()
    rules = keyed["user"]["commands"]
    for rule in rules:
        if rule[0] == "-" and rule[1:] == command:
            return _skip("command", "denied")
    for rule in rules:
        if rule[0] == "+" and rule[1:] == command:
            state = dict(keyed)
            state.update(
                {
                    "state": "commanded",
                    "stage": "command",
                    "stages": list(STAGES[:5]),
                    "command": command,
                }
            )
            return state
    return _skip("command", "denied")


def check_channel(commanded, request):
    """Check the pub/sub channel for channel-scoped commands only."""
    if commanded.get("state") != "commanded":
        return commanded
    body = _exact(request, KEYS)
    channel = _text(body["channel"], 32)
    if commanded["command"] in ("publish", "subscribe"):
        if not any(fnmatch.fnmatchcase(channel, item) for item in commanded["user"]["channels"]):
            return _skip("channel", "denied")
    state = dict(commanded)
    state.update(
        {
            "state": "channelled",
            "stage": "channel",
            "stages": list(STAGES[:6]),
            "channel": channel,
        }
    )
    return state


def seal_reply(channelled, now):
    """Derive the execution digest and its stable handle."""
    if channelled.get("state") != "channelled":
        return channelled
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join(
        [
            channelled["user"]["name"],
            str(channelled["db"]),
            channelled["key"],
            channelled["command"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    return {
        "state": "executed",
        "stage": "reply",
        "stages": list(STAGES),
        "allowed": True,
        "handle": "redis_" + digest,
        "digest": digest,
        "user": channelled["user"]["name"],
        "db": channelled["db"],
        "key": channelled["key"],
        "command": channelled["command"],
        "channel": channelled["channel"],
        "served_at": stamp,
    }


def run_command(document, request, now):
    """Drive config, auth, select, key, command, channel and reply."""
    try:
        configured = compile_acl(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_acl")
    try:
        authed = authenticate(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("auth", "malformed_auth")
    if authed["state"] != "authed":
        return authed
    try:
        selected = select_db(authed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("select", "malformed_db")
    if selected["state"] != "selected":
        return selected
    try:
        keyed = check_key(selected, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("key", "malformed_key")
    if keyed["state"] != "keyed":
        return keyed
    try:
        commanded = check_command(keyed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("command", "malformed_command")
    if commanded["state"] != "commanded":
        return commanded
    try:
        channelled = check_channel(commanded, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("channel", "malformed_channel")
    if channelled["state"] != "channelled":
        return channelled
    try:
        return seal_reply(channelled, now)
    except (ValueError, TypeError):
        return _rejected("reply", "malformed_clock")