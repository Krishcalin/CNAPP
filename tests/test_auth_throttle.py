"""Review R-03: the sign-in throttle.

Before it, nothing limited attempts on /auth/*. Five wrong TOTP codes and then a right one
signed in, so a 6-digit code could be guessed online; and because a right password on a
2FA account answers ``totp_required`` while a wrong one answers ``invalid``, the login form
confirmed guessed passwords at the speed of the endpoint.

What these tests hold:
  * a locked account or client is refused BEFORE the credential is looked at, so the reply
    is identical whether the password was right or wrong;
  * every failure counts, the ``totp_required`` reply included, so confirming a password on
    a 2FA account costs exactly what guessing one costs anywhere else;
  * an unknown username is throttled exactly as a real one (no existence oracle);
  * the lock expires, escalates, is capped, and an administrator's reset lifts it;
  * a client address is throttled across accounts (password spraying).
"""
from __future__ import annotations

import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_totp                                                     # noqa: E402
from hub import cnapp_authn                                                     # noqa: E402
from store import cnapp_backend                                                 # noqa: E402


@pytest.fixture(autouse=True)
def _cheap_hashing(monkeypatch):
    """These tests are about locking and counting, not hash strength, and each sign-in ran
    real PBKDF2 at the production cost (600,000 iterations), dummy hash included. The cost
    is lowered here only, and restored after each test;
    tests/test_authn.py::test_the_production_hashing_cost_is_pinned pins the production
    cost."""
    from engine import aws_authn
    monkeypatch.setattr(aws_authn, "PBKDF2_ITERATIONS", 1000)
    monkeypatch.setattr(cnapp_authn, "_DUMMY_HASH", None)

GOOD = "correct-horse-battery"
BAD = "wrong-horse-battery"
T0 = 1_800_000_000


class Clock:
    def __init__(self, t: int = T0):
        self.t = t

    def __call__(self) -> int:
        return self.t


def _store(clock=None):
    db = os.path.join(tempfile.mkdtemp(), "t.db")
    return cnapp_authn.UserStore(cnapp_backend.backend_for(f"sqlite:///{db}"), now=clock)


def _fail(store, user="u", password=BAD, *, source=None, code=""):
    with pytest.raises((cnapp_authn.AuthError, cnapp_authn.SecondFactorRequired)):
        store.authenticate(user, password, totp_code=code, source=source)


def _lock(store, user="u", *, source=None):
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        _fail(store, user, source=source)


# ── the lock itself ──────────────────────────────────────────────────────────

def test_a_locked_account_refuses_the_right_password_too():
    """The whole point: once locked, the reply says nothing about the credential."""
    store = _store(Clock())
    store.create_user("u", GOOD)
    _lock(store)
    with pytest.raises(cnapp_authn.Throttled) as right:
        store.authenticate("u", GOOD)
    with pytest.raises(cnapp_authn.Throttled) as wrong:
        store.authenticate("u", BAD)
    assert right.value.retry_after == wrong.value.retry_after == cnapp_authn.LOCK_SECONDS


def test_fewer_failures_than_the_limit_do_not_lock():
    store = _store(Clock())
    store.create_user("u", GOOD)
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        _fail(store)
    assert store.authenticate("u", GOOD)


def test_the_lock_expires_and_a_good_sign_in_then_clears_the_count():
    clock = Clock()
    store = _store(clock)
    store.create_user("u", GOOD)
    _lock(store)
    clock.t += cnapp_authn.LOCK_SECONDS - 1
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", GOOD)
    clock.t += 1
    assert store.authenticate("u", GOOD)
    # cleared: a fresh run of near-limit failures does not lock
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        _fail(store)
    assert store.authenticate("u", GOOD)


def test_failures_outside_the_window_do_not_accumulate():
    clock = Clock()
    store = _store(clock)
    store.create_user("u", GOOD)
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        _fail(store)
    clock.t += cnapp_authn.FAILURE_WINDOW_SECONDS + 1
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        _fail(store)
    assert store.authenticate("u", GOOD)


def test_consecutive_locks_escalate_and_are_capped():
    clock = Clock()
    store = _store(clock)
    store.create_user("u", GOOD)
    seen = []
    for _ in range(8):
        _lock(store)
        with pytest.raises(cnapp_authn.Throttled) as exc:
            store.authenticate("u", BAD)
        seen.append(exc.value.retry_after)
        clock.t += exc.value.retry_after          # wait the lock out, then fail again
    assert seen[0] == cnapp_authn.LOCK_SECONDS
    assert seen[1] == 2 * cnapp_authn.LOCK_SECONDS
    assert seen == sorted(seen), "a repeat offender's lock never shortens"
    assert max(seen) == cnapp_authn.LOCK_MAX_SECONDS, "never permanent: capped"


def test_strikes_are_forgotten_after_a_quiet_day():
    clock = Clock()
    store = _store(clock)
    store.create_user("u", GOOD)
    _lock(store)
    clock.t += cnapp_authn.LOCK_SECONDS + cnapp_authn.STRIKE_MEMORY_SECONDS + 1
    _lock(store)
    with pytest.raises(cnapp_authn.Throttled) as exc:
        store.authenticate("u", GOOD)
    assert exc.value.retry_after == cnapp_authn.LOCK_SECONDS


def test_an_administrators_reset_lifts_the_lock():
    store = _store(Clock())
    store.create_user("u", GOOD)
    _lock(store)
    store.set_password("u", "a-brand-new-passphrase")
    assert store.authenticate("u", "a-brand-new-passphrase")


# ── what the throttle must not disclose ──────────────────────────────────────

def test_an_unknown_username_is_throttled_exactly_like_a_real_one():
    """A lock that only real accounts acquire would turn the throttle itself into the
    username oracle the undifferentiated error message exists to prevent."""
    store = _store(Clock())
    store.create_user("real", GOOD)
    _lock(store, "real")
    _lock(store, "nobody")
    with pytest.raises(cnapp_authn.Throttled) as real:
        store.authenticate("real", BAD)
    with pytest.raises(cnapp_authn.Throttled) as ghost:
        store.authenticate("nobody", BAD)
    assert real.value.retry_after == ghost.value.retry_after


def test_the_username_is_matched_case_insensitively():
    store = _store(Clock())
    store.create_user("u", GOOD)
    for name in ("u", "U", " u ", "U", "u"):
        _fail(store, name)
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", GOOD)


# ── the second factor ────────────────────────────────────────────────────────

def _enrolled(store):
    store.create_user("u", GOOD)
    enrol = store.begin_totp_enrolment("u")
    store.confirm_totp_enrolment("u", aws_totp.code_now(enrol["secret"]))
    return enrol["secret"]


def _wrong_code(secret: str) -> str:
    """Six digits no drift window currently accepts (never a lucky "000000")."""
    now = aws_totp.counter_at()
    valid = {aws_totp.code_at(secret, now + d) for d in (-2, -1, 0, 1, 2)}
    return next(c for c in (f"{i:06d}" for i in range(1000)) if c not in valid)


def test_wrong_totp_codes_lock_before_a_right_one_can_land():
    """The review's reproduction: five wrong codes then the right one used to sign in."""
    store = _store()                                  # real clock: TOTP reads real time
    secret = _enrolled(store)
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        _fail(store, "u", GOOD, code=_wrong_code(secret))
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", GOOD,
                           totp_code=aws_totp.code_at(secret, aws_totp.counter_at() + 1))


def test_the_totp_required_reply_counts_as_a_failure():
    """``totp_required`` confirms the password. Counting it means a password check on a
    2FA account is rationed exactly like a guess on any other account."""
    store = _store()
    _enrolled(store)
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        with pytest.raises(cnapp_authn.SecondFactorRequired):
            store.authenticate("u", GOOD)
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", GOOD)
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", BAD)


def test_the_normal_two_step_sign_in_is_not_penalised_for_long():
    """The console asks for the password, gets ``totp_required``, then sends both. The
    first step counts as a failure; the completed sign-in clears it."""
    store = _store()
    secret = _enrolled(store)
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        with pytest.raises(cnapp_authn.SecondFactorRequired):
            store.authenticate("u", GOOD)
    # (the enrolment consumed the current step's code; the next step's is accepted)
    assert store.authenticate("u", GOOD,
                              totp_code=aws_totp.code_at(secret, aws_totp.counter_at() + 1))
    assert store._throttle_row(cnapp_authn._user_key("u")) is None
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER - 1):
        with pytest.raises(cnapp_authn.SecondFactorRequired):
            store.authenticate("u", GOOD)


# ── per client address (spraying) ────────────────────────────────────────────

def test_one_address_spraying_many_accounts_is_locked_and_others_are_not():
    store = _store(Clock())
    store.create_user("victim", GOOD)
    # one guess per account never trips an account lock, only the address's
    for i in range(cnapp_authn.MAX_FAILURES_PER_SOURCE):
        _fail(store, f"user{i}", source="203.0.113.7")
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("victim", GOOD, source="203.0.113.7")
    assert store.authenticate("victim", GOOD, source="198.51.100.2")
    assert store.authenticate("victim", GOOD)          # no address known: account only


def test_a_good_sign_in_does_not_reset_its_addresss_spraying_budget():
    store = _store(Clock())
    store.create_user("mine", GOOD)
    for i in range(cnapp_authn.MAX_FAILURES_PER_SOURCE - 1):
        _fail(store, f"user{i}", source="203.0.113.7")
    assert store.authenticate("mine", GOOD, source="203.0.113.7")
    _fail(store, "another", source="203.0.113.7")
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("mine", GOOD, source="203.0.113.7")


def test_stale_rows_from_made_up_usernames_are_pruned():
    clock = Clock()
    store = _store(clock)
    for i in range(20):
        _fail(store, f"ghost{i}")
    clock.t += cnapp_authn.STRIKE_MEMORY_SECONDS + 1
    _fail(store, "fresh")
    keys = {dict(r)["key"] for r in store._be.query_all("SELECT key FROM app_auth_throttle")}
    assert keys == {cnapp_authn._user_key("fresh")}


def test_pruning_never_forgets_a_live_lock(monkeypatch):
    # With the shipped constants a lock (<= 4 h) never outlives the strike memory (24 h);
    # shrink the memory so the prune really meets a locked row that is "old".
    monkeypatch.setattr(cnapp_authn, "STRIKE_MEMORY_SECONDS", 60)
    clock = Clock()
    store = _store(clock)
    store.create_user("u", GOOD)
    _lock(store)
    clock.t += 120                                        # idle past memory, still locked
    _fail(store, "someone-else")                          # triggers a prune
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate("u", GOOD)


# ── HTTP ─────────────────────────────────────────────────────────────────────

@pytest.fixture()
def client(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from hub import cnapp_server
    db = os.path.join(tempfile.mkdtemp(), "t.db")
    monkeypatch.setenv("CNAPP_DB_URL", f"sqlite:///{db}")
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_USER", "admin")
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_PASSWORD", GOOD)
    monkeypatch.delenv("CNAPP_AUTH_SOURCE_HEADER", raising=False)
    return TestClient(cnapp_server.create_app_with_local_auth())


def _login(c, password, **extra):
    return c.post("/api/auth/login", json={"username": "admin", "password": password, **extra})


def test_login_answers_429_with_retry_after_and_the_same_body_for_right_and_wrong(client):
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        assert _login(client, BAD).status_code == 401
    right, wrong = _login(client, GOOD), _login(client, BAD)
    assert right.status_code == wrong.status_code == 429
    assert right.json() == wrong.json()
    # the lock is in whole seconds: one may pass between locking and asking
    assert int(right.headers["Retry-After"]) in (cnapp_authn.LOCK_SECONDS - 1,
                                                 cnapp_authn.LOCK_SECONDS)
    assert "Set-Cookie" not in right.headers


def test_the_totp_guessing_reproduction_through_the_api(client):
    client.post("/api/auth/login", json={"username": "admin", "password": GOOD})
    begin = client.post("/api/auth/totp/begin").json()
    client.post("/api/auth/totp/confirm", json={"totp_code": aws_totp.code_now(begin["secret"])})
    client.post("/api/auth/logout")
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        assert _login(client, GOOD, totp_code=_wrong_code(begin["secret"])).status_code == 401
    code = aws_totp.code_at(begin["secret"], aws_totp.counter_at() + 1)
    assert _login(client, GOOD, totp_code=code).status_code == 429


def test_the_change_password_route_is_throttled_too(client):
    """It re-authenticates with credentials and no session, so it is a second login form."""
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        r = client.post("/api/auth/password", json={
            "username": "admin", "current_password": BAD, "new_password": "another-good-passphrase"})
        assert r.status_code in (401, 403)
    r = client.post("/api/auth/password", json={
        "username": "admin", "current_password": GOOD, "new_password": "another-good-passphrase"})
    assert r.status_code == 429


def test_the_source_header_is_used_only_when_the_operator_names_it(client, monkeypatch):
    from hub import cnapp_authn_api

    class Req:
        def __init__(self, headers, host):
            self.headers = headers
            self.client = type("C", (), {"host": host})()

    spoof = Req({"X-Forwarded-For": "203.0.113.9, 10.0.0.1"}, "10.0.0.1")
    assert cnapp_authn_api._client_source(spoof) == "10.0.0.1", \
        "an unconfigured header is attacker-controlled and must be ignored"
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_HEADER", "X-Forwarded-For")
    # the value the proxy appended, not the one the client sent in front of it (AU-5)
    assert cnapp_authn_api._client_source(spoof) == "10.0.0.1"
    assert cnapp_authn_api._client_source(Req({}, "10.0.0.1")) == "10.0.0.1"


# ── review PG-1: the count is read and written under a lock on Postgres ──────
def test_a_failure_is_counted_under_a_lock_on_its_key_on_postgres():
    """Postgres reads without a lock, so two concurrent failures for one key both read
    the same count and one was lost: 16 wrong passwords, four at a time, locked the
    account only at the sixteenth. The lock on the key must be the FIRST statement of
    the transaction, before the read."""
    from fake_psycopg import FakeConn
    from store.aws_state_dialect import PG_ADVISORY_LOCK, PG_LOCK_CLASS
    fc = FakeConn()
    store = cnapp_authn.UserStore(cnapp_backend.PostgresBackend(fc), now=Clock())
    store.note_failure("Alice", "198.51.100.7")
    firsts = fc.first_in_txn()
    keys = [cnapp_authn._user_key("alice"), cnapp_authn._source_key("198.51.100.7")]
    assert firsts == [(PG_ADVISORY_LOCK, (PG_LOCK_CLASS, "auth-throttle:" + k)) for k in keys]
    # ...and the read of each key comes after its lock, inside the same transaction.
    for start, key in zip(fc.txn_starts, keys):
        sql, params = fc.execute_log[start + 1]
        assert "FROM app_auth_throttle WHERE key=%s" in sql and params == (key,)


def test_the_lock_changes_nothing_on_sqlite():
    """SQLite's BEGIN IMMEDIATE already orders the writers: the same counts as before."""
    store = _store(Clock())
    for n in range(1, cnapp_authn.MAX_FAILURES_PER_USER):
        store.note_failure("u")
        assert store._throttle_row(cnapp_authn._user_key("u"))["failures"] == n
    with pytest.raises(RuntimeError):
        store._be.lock_key("outside-a-transaction")


class _Req:
    """A request as ``_client_source`` reads one: header lines in order, and a peer."""

    def __init__(self, lines, host="10.0.0.1", name="X-Forwarded-For"):
        self.client = type("C", (), {"host": host})()
        self.headers = type("H", (), {
            "get": staticmethod(lambda n, d=None: (lines[0] if lines and n == name else d)),
            "getlist": staticmethod(lambda n: list(lines) if n == name else [])})()


@pytest.fixture()
def source(monkeypatch):
    from hub import cnapp_authn_api
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_HEADER", "X-Forwarded-For")
    monkeypatch.delenv("CNAPP_AUTH_SOURCE_TRUSTED_HOPS", raising=False)
    return cnapp_authn_api._client_source


def test_the_source_is_the_value_the_proxy_appended_not_the_one_the_client_sent(source):
    """AU-5. A proxy appends the address it saw; everything before it is the client's own
    text, and believing it gave each attempt a throttle of its own."""
    assert source(_Req(["198.51.100.7"])) == "198.51.100.7"             # the plain case
    assert source(_Req(["1.2.3.4, 198.51.100.7"])) == "198.51.100.7"
    assert source(_Req(["1.2.3.4", "198.51.100.7"])) == "198.51.100.7", \
        "a value appended as a second header line is still the last value"
    assert source(_Req(["1.2.3.4,5.6.7.8", " 198.51.100.7 "])) == "198.51.100.7"
    assert len(source(_Req(["x" * 500]))) == 64


def test_the_trusted_hop_count_picks_the_client_the_outermost_proxy_saw(source, monkeypatch):
    """Two proxies in a row (a CDN, then a load balancer): the last value is the CDN, and
    the client is the one before it. A count the header cannot satisfy, or one that is not
    a count, trusts nothing in the header."""
    chain = _Req(["6.6.6.6, 198.51.100.7, 203.0.113.50"], host="10.0.0.1")
    assert source(chain) == "203.0.113.50"
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_TRUSTED_HOPS", "2")
    assert source(chain) == "198.51.100.7"
    assert source(_Req(["198.51.100.7"], host="10.0.0.1")) == "10.0.0.1", \
        "one value cannot have passed two proxies"
    for bad in ("0", "-1", "two", "1.5", "99"):
        monkeypatch.setenv("CNAPP_AUTH_SOURCE_TRUSTED_HOPS", bad)
        assert source(chain) == "10.0.0.1", bad
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_TRUSTED_HOPS", " 1 ")
    assert source(chain) == "203.0.113.50"


def test_rotating_the_forged_part_of_the_header_does_not_escape_the_throttle(client, monkeypatch):
    """The reproduction: one client behind one proxy sprays accounts, sending a different
    made-up first value each time. The proxy's own value is constant, so the address
    locks; a client the proxy saw at another address is not locked with it."""
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_HEADER", "X-Forwarded-For")
    monkeypatch.delenv("CNAPP_AUTH_SOURCE_TRUSTED_HOPS", raising=False)

    def attempt(i, seen_as):
        return client.post("/api/auth/login", json={"username": f"user{i}", "password": BAD},
                           headers={"X-Forwarded-For": f"10.9.{i // 250}.{i % 250}, {seen_as}"})

    codes = [attempt(i, "203.0.113.7").status_code
             for i in range(cnapp_authn.MAX_FAILURES_PER_SOURCE + 5)]
    assert codes[:cnapp_authn.MAX_FAILURES_PER_SOURCE] == [401] * cnapp_authn.MAX_FAILURES_PER_SOURCE
    assert set(codes[cnapp_authn.MAX_FAILURES_PER_SOURCE:]) == {429}
    # the legitimate case: someone else behind the same proxy still signs in
    r = client.post("/api/auth/login", json={"username": "admin", "password": GOOD},
                    headers={"X-Forwarded-For": "198.51.100.20"})
    assert r.status_code == 200, r.text


def test_a_very_long_sign_in_name_is_not_stored_as_a_throttle_key():
    """The name is whatever the body said, up to the body limit, and every failure wrote
    it into the throttle table. A long one is now keyed by its digest: still throttled,
    still distinct from every other name, and a few dozen bytes."""
    store = _store(Clock())
    long_a, long_b = "a" * 200_000, "a" * 199_999 + "b"
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        _fail(store, long_a)
    keys = [dict(r)["key"] for r in store._be.query_all("SELECT key FROM app_auth_throttle")]
    assert keys and max(len(k) for k in keys) < 100, max(len(k) for k in keys)
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate(long_a, GOOD)
    with pytest.raises(cnapp_authn.AuthError):
        store.authenticate(long_b, GOOD)               # another name: its own count


def test_an_account_with_a_long_name_still_signs_in_and_is_still_throttled():
    """Names are not refused for their length at sign-in: an account made before new
    usernames were limited to 64 characters may hold a long one."""
    store = _store(Clock())
    name = "legacy-" + "x" * 300
    store.create_user(name, GOOD)
    assert store.authenticate(name, GOOD)
    assert store.authenticate(name.upper(), GOOD)      # still matched case-insensitively
    _lock(store, name)
    with pytest.raises(cnapp_authn.Throttled):
        store.authenticate(name, GOOD)
    store.clear_failures(name)
    assert store.authenticate(name, GOOD)
