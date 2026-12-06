"""Public acceptance tests for Redis ACL admission."""

from __future__ import annotations

import pytest

from redisacl import (
    STAGES,
    authenticate,
    check_channel,
    check_command,
    check_key,
    compile_acl,
    profile,
    run_command,
    seal_reply,
    select_db,
)

PW = "p_" + "a" * 24


def user(**over):
    raw = {"name": "app-cache", "password": PW, "keys": ["orders:*"], "commands": ["+get", "-set"], "channels": ["events:*"]}
    raw.update(over)
    return raw


def doc(**over):
    raw = {
        "users": [user(), user(name="app-pub", password="p_" + "b" * 24, keys=["logs:*"], commands=["+publish", "+subscribe"])],
        "databases": 4,
        "max_key_len": 64,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "user": "app-cache",
        "password": PW,
        "db": 1,
        "key": "orders:1",
        "command": "get",
        "channel": "events:1",
    }
    raw.update(over)
    return raw


def configured(**over):
    return compile_acl(doc(**over))


def authed(**over):
    return authenticate(configured(), req(**over))


def selected(**over):
    return select_db(authed(), req(**over))


def keyed(**over):
    return check_key(selected(), req(**over))


def commanded(**over):
    return check_command(keyed(), req(**over))


def test_acl_table_and_user_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 7
    assert front["databases"] == [0, 15]
    assert compile_acl(doc())["state"] == "configured"

    many = [user(name="app-%s" % chr(ord("a") + i)) for i in range(5)]
    with pytest.raises(ValueError):
        compile_acl(doc(users=many))
    with pytest.raises(ValueError):
        compile_acl(doc(users=[user(), user()]))


def test_password_must_match_completely():
    state = authenticate(configured(), req(password=PW + "x"))
    assert state["state"] == "skipped" and state["reason"] == "password"
    assert state["stages"] == list(STAGES[:2])

    short = authenticate(configured(), req(password=PW[:-1]))
    assert short["state"] == "skipped" and short["reason"] == "password"
    assert authed()["state"] == "authed"


def test_database_index_must_stay_below_the_count():
    with pytest.raises(ValueError):
        select_db(authed(), req(db=4))
    assert select_db(authed(), req(db=3))["db"] == 3
    with pytest.raises(ValueError):
        select_db(authed(), req(db=-1))


def test_key_patterns_are_globs_not_substrings():
    state = check_key(selected(), req(key="x-orders:1"))
    assert state["state"] == "skipped" and state["reason"] == "key"
    assert state["stages"] == list(STAGES[:4])

    assert check_key(selected(), req(key="orders:1"))["state"] == "keyed"
    assert check_key(selected(), req(key="orders"))["reason"] == "key"


def test_deny_rules_win_over_allow_rules():
    rules = user(commands=["+get", "-get"])
    state = check_command(
        check_key(select_db(authenticate(compile_acl(doc(users=[rules])), req()), req()), req()),
        req(),
    )
    assert state["state"] == "skipped" and state["reason"] == "denied"

    assert commanded()["state"] == "commanded"
    assert check_command(keyed(), req(command="set"))["reason"] == "denied"

    done = seal_reply(check_channel(commanded(), req()), 800)
    assert done["state"] == "executed" and done["stages"] == list(STAGES)
    assert done["handle"].startswith("redis_") and len(done["digest"]) == 20
    whole = run_command(doc(), req(), 800)
    assert whole["state"] == "executed" and whole["served_at"] == 800