"""
Local authentication store — users and sessions over the existing Backend.

`aws_authn` owns the cryptography and knows nothing about storage; this module owns
the storage and knows nothing about HTTP. The HTTP layer (`cnapp_api`) turns a
resolved username into a `Principal` using the directory that already exists —
`workspace_members` and `platform_admins` — so logging in adds an identity check and
changes NOTHING about what any identity is permitted to do.

────────────────────────────────────────────────────────────────────────────────
WHY LOGIN IS A PROVIDER, NOT A REPLACEMENT FOR THE IdP HOOK
────────────────────────────────────────────────────────────────────────────────
`cnapp_server.create_app_from_env` leaves `current_principal` unset and every route
403s, with the instruction that a real deployment MUST inject a hook mapping the
authenticated caller to a Principal. This module is one such hook — the built-in one,
for a self-hosted install with no IdP in front of it. The contract is unchanged: an
operator who fronts MonitorCloud with their own IdP injects theirs instead and never
creates a local user.

That is why local auth is not wired into `create_app_from_env` by default. The
fail-closed posture holds; `create_app_with_local_auth` is an explicit opt-in.

────────────────────────────────────────────────────────────────────────────────
THE BOOTSTRAP PROBLEM, AND WHY THERE IS NO DEFAULT PASSWORD
────────────────────────────────────────────────────────────────────────────────
A fresh database has no users, and a console nobody can log into is useless. The two
common answers are both wrong:

  * A well-known default (`admin`/`admin`) is a published credential on every
    install that forgets to change it, which is most of them.
  * Auto-generating one and printing it to stdout puts a live credential in
    container logs, which are aggregated, shipped and retained.

So the first administrator comes from `MONITORCLOUD_BOOTSTRAP_USER` /
`MONITORCLOUD_BOOTSTRAP_PASSWORD` (the pre-rename `OVERWATCH_` names are still read), applied ONCE against an empty user table and
ignored entirely thereafter. The operator chooses the secret, it never appears in a
log line, and re-running with the variables still set cannot silently reset a
password that has since been changed.
"""
from __future__ import annotations

import hashlib
import os
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

from engine import aws_authn
from engine import aws_qr
from engine import aws_totp
from engine import cnapp_envname

#: How long a session survives without being re-issued. Twelve hours is a working
#: day: long enough not to interrupt an investigation, short enough that a forgotten
#: browser on a shared machine is not a standing grant.
SESSION_TTL_SECONDS = 12 * 3600

#: Sessions are extended on use, but never past this from first issue, so a
#: continuously-active session still forces a fresh authentication eventually.
SESSION_ABSOLUTE_MAX_SECONDS = 7 * 24 * 3600


_DUMMY_HASH: Optional[str] = None


def _dummy_hash() -> str:
    """A password hash nobody's password matches, computed once per process."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = aws_authn.hash_password("x" * 16)
    return _DUMMY_HASH


class AuthError(Exception):
    """Authentication failed. Deliberately carries no detail about WHY."""


class SecondFactorRequired(Exception):
    """The password was correct and a TOTP code is still needed.

    A DISTINCT exception because this one IS safe to disclose: by the time it is
    raised the password has already been proven, so it tells nothing to anyone who
    could not already log in. `AuthError` stays undifferentiated.
    """


class AlreadyEnrolled(AuthError):
    """A second factor is already on for the account: there is no enrolment to confirm.
    Turning it off (``/auth/totp/disable``, which asks for both factors) comes first."""


class Throttled(Exception):
    """Too many failed sign-ins for this account or this client: refused BEFORE the
    credential is looked at, so the reply is the same whether it was right or wrong.
    ``retry_after`` is in seconds."""

    def __init__(self, retry_after: int):
        super().__init__("too many failed sign-in attempts")
        self.retry_after = max(1, int(retry_after))


class PasswordLoginDisabled(Exception):
    """The credential was right and this hub requires single sign-on for the account.

    Raised only AFTER both factors are proven, like ``SecondFactorRequired`` and for the
    same reason: by then it tells nothing to anyone who could not already sign in. Raised
    any earlier it would sort usernames into "break-glass" and "not", which is a list of
    the accounts most worth attacking. It still counts as a failure for the throttle."""


# ── single sign-on accounts (hub/cnapp_sso.py) ────────────────────────────────
#: The username prefix of every account single sign-on creates. ``create_new_user``
#: refuses it, so a local account can never pre-empt (and later be handed) an SSO
#: identity's name.
SSO_USERNAME_PREFIX = "sso:"
#: Stored in ``password_hash`` for an SSO account. ``aws_authn.verify_password`` reads it
#: as malformed and returns False for every password, so the account has no password at
#: all; ``set_password`` refuses to give it one.
SSO_PASSWORD_HASH = "sso$no-password"


# ── sign-in throttle (review R-03) ────────────────────────────────────────────
# Before this, nothing limited attempts: six wrong TOTP codes then a right one signed
# in, so the 6-digit code could be guessed online, and the "totp_required" reply
# confirmed a guessed password for any 2FA account at the speed of the endpoint. Every
# failure now counts, the "totp_required" reply included, so confirming a password on
# a 2FA account costs exactly what guessing one costs on any other account.
#
#   * per account: MAX_FAILURES_PER_USER in FAILURE_WINDOW_SECONDS locks it for
#     LOCK_SECONDS, doubling with each consecutive lock up to LOCK_MAX_SECONDS. Unknown
#     usernames are throttled the same way, so the reply never reveals existence. A
#     successful sign-in, or an administrator's password reset, clears it.
#   * per client address: MAX_FAILURES_PER_SOURCE locks the address for LOCK_SECONDS,
#     without escalation, which stops spraying one password across many accounts while
#     bounding what a shared proxy address can cost everyone behind it.
#
# The account lock is the usual trade-off: anyone can lock an account for a while by
# failing on purpose. The cap keeps that to hours, never permanent, and the lock never
# outlasts an administrator's reset.
MAX_FAILURES_PER_USER = 5
MAX_FAILURES_PER_SOURCE = 50
FAILURE_WINDOW_SECONDS = 15 * 60
LOCK_SECONDS = 15 * 60
LOCK_MAX_SECONDS = 4 * 3600
#: Consecutive account locks are forgotten after this long without one.
STRIKE_MEMORY_SECONDS = 24 * 3600


#: A sign-in name longer than this is throttled under a digest of itself. The name is
#: whatever the request body said, up to the body limit, and each failure wrote it into
#: the throttle table as a key. Names are never refused for their length here: an
#: account created before ``check_new_username`` may hold a long one and must still be
#: able to sign in, and be throttled, like any other.
MAX_THROTTLE_NAME_CHARS = 128


def _user_key(username: str) -> str:
    name = (username or "").strip().lower()
    if len(name) > MAX_THROTTLE_NAME_CHARS:
        name = "#" + hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()
    return "user:" + name


# ── usernames ─────────────────────────────────────────────────────────────────
#: What a NEW local account may be called: 1 to 64 characters, lower-case ASCII letters
#: and digits, with ``. _ @ + -`` after the first. Enough for an email address or a
#: short handle. Before this the create route took anything: spaces and tabs, 5,000
#: characters, a path such as ``../x``, and a Cyrillic "о" that reads as the Latin one
#: in ``root`` (review 2026-11-29, AU-10).
#:
#: ONLY ON CREATE. Sign-in, the bootstrap administrator and every lookup take a name as
#: it is, so an account that already exists under another name keeps working. Single
#: sign-on accounts are created by ``create_sso_user`` under ``SSO_USERNAME_PREFIX``,
#: whose colon this pattern does not admit, so the two name spaces cannot meet.
NEW_USERNAME = re.compile(r"[a-z0-9][a-z0-9._@+-]{0,63}")


class InvalidUsername(ValueError):
    """The name asked for a new account is not one an account may have."""


class ReservedUsername(ValueError):
    """The name asked for a new account belongs to single sign-on."""


def check_new_username(username: str) -> str:
    """``username`` normalised (trimmed, lower-cased) if a new account may hold it.
    Raises ``ReservedUsername`` for a single sign-on name and ``InvalidUsername``, saying
    what is allowed, for any other the pattern does not admit."""
    name = (username or "").strip().lower()
    if name.startswith(SSO_USERNAME_PREFIX):
        # Reserved for single sign-on. A local account holding an SSO-shaped name
        # would be a password into whatever role that identity is later mapped to.
        raise ReservedUsername(
            f"usernames starting {SSO_USERNAME_PREFIX!r} are reserved for single "
            "sign-on accounts")
    if not NEW_USERNAME.fullmatch(name):
        raise InvalidUsername(
            "a username is 1 to 64 characters: lower-case letters and digits, and "
            "after the first character also . _ @ + and -")
    return name


def _source_key(source: Optional[str]) -> Optional[str]:
    s = (source or "").strip()
    return ("src:" + s.lower()) if s else None


class UserStore:
    """Users and sessions. All timestamps are integer epoch seconds, matching every
    other table in this schema."""

    def __init__(self, backend, *, now=None):
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    # ── users ────────────────────────────────────────────────────────────────
    def create_user(self, username: str, password: str, *, display_name: str = "",
                    must_change_password: bool = False) -> Dict[str, Any]:
        username = (username or "").strip().lower()
        if not username:
            raise ValueError("username is required")
        aws_authn.check_password_policy(password)
        now = self._now()
        self._be.upsert(
            "app_user",
            ["username", "password_hash", "display_name", "status",
             "must_change_password", "created_at", "updated_at", "last_login_at"],
            ["username"],
            ["password_hash", "display_name", "must_change_password", "updated_at"],
            (username, aws_authn.hash_password(password), display_name or username,
             "active", 1 if must_change_password else 0, now, now, None))
        return self.get_user(username)

    def create_new_user(self, username: str, password: str, *,
                        display_name: str = "") -> Dict[str, Any]:
        """Create a user that does not exist yet. REFUSES to overwrite one.

        WHY THIS EXISTS BESIDE `create_user`. That one is an UPSERT keyed on
        username, and usernames are instance-wide while workspaces are not — so
        a workspace admin "creating" a username that already belongs to another
        workspace's user would silently RESET THAT USER'S PASSWORD and hand
        control of their account across a tenant boundary.

        Bootstrapping still wants the upsert (`create_user` is called once
        against an empty table), so it is left alone. Everything reachable from
        an API uses this.
        """
        username = (username or "").strip().lower()
        if not username:
            raise ValueError("username is required")
        username = check_new_username(username)
        if self.get_user(username) is not None:
            raise ValueError(
                f"{username!r} already exists on this instance. Usernames are "
                "instance-wide; grant that user a role instead of recreating "
                "them.")
        return self.create_user(username, password, display_name=display_name,
                                must_change_password=True)

    def create_sso_user(self, username: str, *, display_name: str = "") -> Dict[str, Any]:
        """Create the local row for a single sign-on identity: no password, ever.

        Sessions join ``app_user``, and a disabled row kills a session, so an SSO
        identity needs a row like anyone else; it just has nothing to sign in with
        here. Refuses a name that is not SSO-shaped or that already exists."""
        username = (username or "").strip().lower()
        if not username.startswith(SSO_USERNAME_PREFIX):
            raise ValueError("an SSO account name must carry the SSO prefix")
        if self.get_user(username) is not None:
            raise ValueError(f"{username!r} already exists")
        now = self._now()
        self._be.upsert(
            "app_user",
            ["username", "password_hash", "display_name", "status",
             "must_change_password", "created_at", "updated_at", "last_login_at"],
            ["username"], [],
            (username, SSO_PASSWORD_HASH, (display_name or username)[:200], "active", 0,
             now, now, None))
        return self.get_user(username)

    def is_sso_user(self, username: str) -> bool:
        user = self.get_user(username)
        return bool(user) and user.get("password_hash") == SSO_PASSWORD_HASH

    def note_sso_login(self, username: str, *, display_name: str = "") -> None:
        now = self._now()
        if display_name:
            self._be.execute(
                "UPDATE app_user SET display_name=?, last_login_at=?, updated_at=? "
                "WHERE username=? AND password_hash=?",
                (display_name[:200], now, now, (username or "").strip().lower(),
                 SSO_PASSWORD_HASH))
        else:
            self._be.execute(
                "UPDATE app_user SET last_login_at=? WHERE username=? AND password_hash=?",
                (now, (username or "").strip().lower(), SSO_PASSWORD_HASH))

    def close_password_sessions(self, *, keep: Iterable[str] = ()) -> None:
        """Close every session held by a PASSWORD account except those in ``keep``.

        Run when single sign-on becomes required: a password session opened before the
        switch would otherwise outlive it by up to SESSION_ABSOLUTE_MAX_SECONDS."""
        keep = sorted({(k or "").strip().lower() for k in keep if k})
        sql = ("DELETE FROM app_session WHERE username IN (SELECT username FROM app_user "
               "WHERE password_hash <> ?")
        params: List[Any] = [SSO_PASSWORD_HASH]
        if keep:
            sql += " AND username NOT IN (%s)" % ",".join("?" * len(keep))
            params.extend(keep)
        self._be.execute(sql + ")", tuple(params))

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        row = self._be.query_one(
            "SELECT username, password_hash, display_name, status, "
            "must_change_password, created_at, updated_at, last_login_at "
            "FROM app_user WHERE username=?", ((username or "").strip().lower(),))
        return dict(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        return [{k: v for k, v in dict(r).items() if k != "password_hash"}
                for r in self._be.query_all(
                    "SELECT username, display_name, status, must_change_password, "
                    "created_at, updated_at, last_login_at FROM app_user "
                    "ORDER BY username")]

    def user_count(self) -> int:
        row = self._be.query_one("SELECT COUNT(*) AS n FROM app_user")
        return int(dict(row)["n"]) if row else 0

    def set_password(self, username: str, password: str, *,
                     revoke_sessions: bool = True) -> None:
        """Change a password and, by default, kill every existing session for it.

        REVOKING THE OTHER SESSIONS IS THE POINT. A password is usually changed
        because it may be known to someone else; leaving that someone else's session
        alive makes the change theatre. The caller's own browser re-authenticates,
        which is a small cost for the guarantee.

        Refuses an SSO account: giving one a password would be a way in that skips the
        identity provider, and its mappings, entirely.
        """
        if self.is_sso_user(username):
            raise ValueError("this account signs in through single sign-on and has no "
                             "password to set")
        aws_authn.check_password_policy(password)
        self._be.execute(
            "UPDATE app_user SET password_hash=?, must_change_password=0, updated_at=? "
            "WHERE username=?",
            (aws_authn.hash_password(password), self._now(),
             (username or "").strip().lower()))
        # A new password lifts the account's sign-in lock: an administrator's reset
        # is how a locked-out user gets back in (review R-03).
        self.clear_failures(username)
        if revoke_sessions:
            self.close_all_sessions(username)

    def delete_user(self, username: str) -> None:
        """Remove an account and its sessions.

        Exists for ONE caller: rolling back a create whose role grant failed.
        Deliberately not exposed as an endpoint — disabling is the reversible
        operation an administrator wants, and a delete that removes the audit
        trail of who existed is not something a UI should offer casually.
        """
        username = (username or "").strip().lower()
        self.close_all_sessions(username)
        self._be.execute("DELETE FROM app_user WHERE username=?", (username,))

    def require_password_change(self, username: str) -> None:
        """Mark an account as holding a credential somebody else has seen.

        `set_password` CLEARS must_change_password, which is right when the
        owner set it and wrong when an administrator did. Rather than give
        set_password a flag every caller has to remember, the administrative
        path sets it back explicitly.
        """
        self._be.execute(
            "UPDATE app_user SET must_change_password=1, updated_at=? "
            "WHERE username=?",
            (self._now(), (username or "").strip().lower()))

    def set_status(self, username: str, status: str) -> None:
        if status not in ("active", "disabled"):
            raise ValueError(f"invalid status {status!r}")
        self._be.execute("UPDATE app_user SET status=?, updated_at=? WHERE username=?",
                         (status, self._now(), (username or "").strip().lower()))
        if status == "disabled":
            # Disabling an account that keeps a live session disables nothing.
            self.close_all_sessions(username)

    # ── authentication ───────────────────────────────────────────────────────
    # -- sign-in throttle -------------------------------------------------------
    def _throttle_row(self, key: str):
        r = self._be.query_one("SELECT * FROM app_auth_throttle WHERE key=?", (key,))
        return dict(r) if r else None

    def check_throttle(self, username: str, source: Optional[str] = None) -> None:
        """Raise ``Throttled`` if the account or the client is locked."""
        now = self._now()
        for key in (_user_key(username), _source_key(source)):
            if not key:
                continue
            row = self._throttle_row(key)
            if row and int(row["locked_until"]) > now:
                raise Throttled(int(row["locked_until"]) - now)

    def _note_failure(self, key: str, limit: int, escalate: bool) -> None:
        now = self._now()
        with self._be.transaction():
            # Read, add one, write: two failures for one key must not both read the same
            # count. SQLite's write lock already orders them; Postgres needs this lock.
            self._be.lock_key("auth-throttle:" + key)
            row = self._throttle_row(key)
            if row is None:
                row = {"failures": 0, "window_start": now, "locked_until": 0, "strikes": 0,
                       "updated_at": now}
            failures, start = int(row["failures"]), int(row["window_start"])
            strikes = int(row["strikes"])
            if now - int(row["updated_at"]) > STRIKE_MEMORY_SECONDS:
                strikes = 0
            if now - start > FAILURE_WINDOW_SECONDS:
                failures, start = 0, now
            failures += 1
            locked_until = int(row["locked_until"])
            if failures >= limit:
                step = LOCK_SECONDS * (2 ** min(strikes, 8)) if escalate else LOCK_SECONDS
                locked_until = now + min(step, LOCK_MAX_SECONDS)
                strikes = strikes + 1 if escalate else 0
                failures, start = 0, now
            self._be.upsert(
                "app_auth_throttle",
                ["key", "failures", "window_start", "locked_until", "strikes", "updated_at"],
                ["key"], ["failures", "window_start", "locked_until", "strikes", "updated_at"],
                (key, failures, start, locked_until, strikes, now))

    def note_failure(self, username: str, source: Optional[str] = None) -> None:
        # Failures against made-up usernames each leave a row, so spraying random names
        # would grow the table forever. A row idle past STRIKE_MEMORY_SECONDS and not
        # locked holds nothing: its window expired and its strikes are forgotten, so
        # deleting it changes no decision.
        now = self._now()
        self._be.execute("DELETE FROM app_auth_throttle WHERE updated_at<? AND locked_until<=?",
                         (now - STRIKE_MEMORY_SECONDS, now))
        self._note_failure(_user_key(username), MAX_FAILURES_PER_USER, escalate=True)
        skey = _source_key(source)
        if skey:
            self._note_failure(skey, MAX_FAILURES_PER_SOURCE, escalate=False)

    def clear_failures(self, username: str) -> None:
        """Forget an account's failures and lock (a successful sign-in, an admin reset).
        A client address's count is left alone: one good sign-in from an address must
        not reset the spraying budget of everything else behind it."""
        self._be.execute("DELETE FROM app_auth_throttle WHERE key=?", (_user_key(username),))

    def authenticate(self, username: str, password: str, *,
                     totp_code: str = "", source: Optional[str] = None,
                     password_login_allowed: Optional[Callable[[str], bool]] = None) -> str:
        """Verify a credential and open a session. Returns the bearer token.

        Every failure raises the SAME `AuthError` with the same message. A distinct
        "no such user" reply is a username oracle: it turns a login form into a
        directory an attacker can enumerate before they start guessing passwords.

        Throttled (review R-03): a locked account or client is refused with
        ``Throttled`` before anything is verified, and every failure counts, the
        ``SecondFactorRequired`` reply included. ``source`` is the client address.

        ``password_login_allowed`` is the single sign-on policy (``cnapp_sso``): asked
        only once BOTH factors are proven, and a refusal raises
        ``PasswordLoginDisabled``, which counts as a failure like the rest.
        """
        self.check_throttle(username, source)
        try:
            token = self._authenticate(username, password, totp_code=totp_code,
                                       allowed=password_login_allowed)
        except (AuthError, SecondFactorRequired, PasswordLoginDisabled):
            self.note_failure(username, source)
            raise
        self.clear_failures(username)
        return token

    def _authenticate(self, username: str, password: str, *, totp_code: str = "",
                      allowed: Optional[Callable[[str], bool]] = None) -> str:
        user = self.get_user(username)
        if user is not None and user.get("password_hash") == SSO_PASSWORD_HASH:
            user = None                       # an SSO account has no password to verify
        if user is None or user.get("status") != "active":
            # Still burn the work factor. Returning early on an unknown user makes
            # "does this account exist" measurable on a stopwatch even when the
            # RESPONSE is identical.
            # ONE verification, against a hash made once. Hashing a dummy on every call
            # and then verifying it ran the work factor twice, so an unknown name took
            # twice as long as a known one: the timing this exists to hide (adversarial
            # review 2026-11-22).
            aws_authn.verify_password(password or "", _dummy_hash())
            raise AuthError("invalid username or password")
        if not aws_authn.verify_password(password or "", user["password_hash"]):
            raise AuthError("invalid username or password")

        # Password proven. If a second factor is enrolled it must be satisfied
        # BEFORE any session exists -- an early session would be a complete
        # login that merely looks unfinished to the UI.
        if self.totp_enabled(user["username"]):
            if not totp_code:
                raise SecondFactorRequired(user["username"])
            if not self.verify_totp(user["username"], totp_code):
                raise AuthError("invalid username or password")

        # Both factors proven. Only now may the SSO policy say no (see
        # PasswordLoginDisabled for why not sooner), and it must say so BEFORE a session
        # exists.
        if allowed is not None and not allowed(user["username"]):
            raise PasswordLoginDisabled(user["username"])

        now = self._now()
        if aws_authn.needs_rehash(user["password_hash"]):
            # Free upgrade on a correct password: raising PBKDF2_ITERATIONS later
            # would otherwise only ever protect accounts created after the change.
            self._be.execute(
                "UPDATE app_user SET password_hash=?, updated_at=? WHERE username=?",
                (aws_authn.hash_password(password), now, user["username"]))
        self._be.execute("UPDATE app_user SET last_login_at=? WHERE username=?",
                         (now, user["username"]))
        return self.open_session(user["username"])

    # -- second factor (TOTP) ------------------------------------------------
    def totp_state(self, username):
        row = self._be.query_one(
            "SELECT username, secret, enabled, last_counter, enrolled_at "
            "FROM app_totp WHERE username=?", ((username or "").strip().lower(),))
        return dict(row) if row else None

    def totp_enabled(self, username) -> bool:
        st = self.totp_state(username)
        return bool(st and st.get("enabled"))

    def begin_totp_enrolment(self, username):
        """Mint a secret and return it with its provisioning URI. NOT yet active.

        Enrolment is two-step on purpose: this hands out a secret, and `confirm`
        only switches the factor on once the user has typed back a code it
        generates. A one-step enable locks out anyone whose transcription was wrong
        or whose phone clock is skewed -- and the person most likely to be hit is the
        first administrator, who has nobody to ask for a reset.
        """
        username = (username or "").strip().lower()
        secret, now = aws_totp.new_secret(), self._now()
        self._be.upsert(
            "app_totp",
            ["username", "secret", "enabled", "last_counter", "enrolled_at",
             "created_at", "updated_at"],
            ["username"], ["secret", "enabled", "last_counter", "updated_at"],
            (username, secret, 0, -1, None, now, now))
        uri = aws_totp.provisioning_uri(secret, username)
        # The QR carries no attacker-controlled text: `to_svg` emits only <rect>
        # elements at numeric coordinates, so the URI (which contains the username)
        # never reaches the markup. That is what makes it safe for the console to
        # inline.
        try:
            qr = aws_qr.to_svg(uri)
        except Exception:
            qr = ""                       # a QR failure must not block enrolment
        return {"secret": secret,
                "formatted_secret": aws_totp.format_secret(secret),
                "uri": uri, "qr_svg": qr}

    def confirm_totp_enrolment(self, username, code, *, source: Optional[str] = None):
        """Verify a code from the pending secret, switch the factor on, and return
        freshly-minted recovery codes. They are shown ONCE -- only fingerprints are
        stored, so they can never be re-displayed, only replaced.

        ONLY A PENDING ENROLMENT CAN BE CONFIRMED. On an account whose factor was
        already on, this checked the code against the LIVE secret with a session and
        nothing else: no password, no limit on attempts. So a borrowed session could
        guess the six digits at the speed of the endpoint, and a hit replaced the
        owner's recovery codes with ten the guesser was shown (review 2026-11-29, AU-8).
        An enrolled account now raises ``AlreadyEnrolled`` before any code is looked at.

        A wrong code counts as a failed sign-in for the account and the client
        (``note_failure``), and a locked account or client is refused before the code is
        looked at, like every other place a code can be tried. A right one does not
        clear the count: it proves the holder of a session can read a secret they were
        just shown, which is not what a sign-in proves."""
        st = self.totp_state(username)
        if st is None:
            raise AuthError("no enrolment in progress")
        if st.get("enabled"):
            raise AlreadyEnrolled("already enrolled")
        self.check_throttle(username, source)
        counter = aws_totp.verify(st["secret"], code,
                                  after_counter=int(st.get("last_counter", -1)))
        if counter is None:
            self.note_failure(username, source)
            raise AuthError("that code is not valid")
        now = self._now()
        self._be.execute(
            "UPDATE app_totp SET enabled=1, last_counter=?, enrolled_at=?, updated_at=? "
            "WHERE username=?", (counter, now, now, (username or "").strip().lower()))
        return self.reset_recovery_codes(username)

    def verify_totp(self, username, code) -> bool:
        """Check a code AND consume its counter, so it cannot be replayed. Falls
        back to a recovery code. Both paths are single-use -- that is exactly what
        `last_counter` and `used_at` are for."""
        st = self.totp_state(username)
        if not st or not st.get("enabled"):
            return False
        counter = aws_totp.verify(st["secret"], code,
                                  after_counter=int(st.get("last_counter", -1)))
        if counter is not None:
            self._be.execute(
                "UPDATE app_totp SET last_counter=?, updated_at=? WHERE username=?",
                (counter, self._now(), st["username"]))
            return True
        return self._consume_recovery_code(username, code)

    def disable_totp(self, username) -> None:
        username = (username or "").strip().lower()
        self._be.execute("DELETE FROM app_totp WHERE username=?", (username,))
        self._be.execute("DELETE FROM app_recovery_code WHERE username=?", (username,))

    # -- recovery codes ------------------------------------------------------
    def reset_recovery_codes(self, username):
        username = (username or "").strip().lower()
        self._be.execute("DELETE FROM app_recovery_code WHERE username=?", (username,))
        codes, now = aws_totp.new_recovery_codes(), self._now()
        for code in codes:
            self._be.upsert(
                "app_recovery_code",
                ["fingerprint", "username", "used_at", "created_at"],
                ["fingerprint"], [],
                (aws_totp.recovery_fingerprint(code), username, None, now))
        return codes

    def unused_recovery_code_count(self, username) -> int:
        row = self._be.query_one(
            "SELECT COUNT(*) AS n FROM app_recovery_code "
            "WHERE username=? AND used_at IS NULL",
            ((username or "").strip().lower(),))
        return int(dict(row)["n"]) if row else 0

    def _consume_recovery_code(self, username, code) -> bool:
        row = self._be.query_one(
            "SELECT fingerprint FROM app_recovery_code "
            "WHERE username=? AND fingerprint=? AND used_at IS NULL",
            ((username or "").strip().lower(), aws_totp.recovery_fingerprint(code)))
        if row is None:
            return False
        self._be.execute("UPDATE app_recovery_code SET used_at=? WHERE fingerprint=?",
                         (self._now(), dict(row)["fingerprint"]))
        return True

    # ── sessions ─────────────────────────────────────────────────────────────
    def open_session(self, username: str, *, ttl: int = SESSION_TTL_SECONDS) -> str:
        token = aws_authn.new_session_token()
        now = self._now()
        self._be.upsert(
            "app_session",
            ["fingerprint", "username", "created_at", "expires_at", "last_seen_at"],
            ["fingerprint"], ["expires_at", "last_seen_at"],
            (aws_authn.token_fingerprint(token), (username or "").strip().lower(),
             now, now + int(ttl), now))
        return token

    def resolve_session(self, token: str) -> Optional[str]:
        """Username for a live session token, or None. Extends the sliding window.

        The lookup is BY FINGERPRINT, so the presented token is never compared
        against stored material in the database — there is no stored material to
        compare it against.
        """
        if not token:
            return None
        now = self._now()
        row = self._be.query_one(
            "SELECT s.username AS username, s.expires_at AS expires_at, "
            "s.created_at AS created_at, u.status AS status "
            "FROM app_session s JOIN app_user u ON u.username = s.username "
            "WHERE s.fingerprint=?", (aws_authn.token_fingerprint(token),))
        if row is None:
            return None
        rec = dict(row)
        if rec.get("status") != "active":
            return None                       # disabled mid-session ⇒ dead immediately
        if int(rec["expires_at"]) <= now:
            return None
        if now - int(rec["created_at"]) > SESSION_ABSOLUTE_MAX_SECONDS:
            return None                       # sliding window cannot outrun this
        self._be.execute(
            "UPDATE app_session SET last_seen_at=?, expires_at=? WHERE fingerprint=?",
            (now, now + SESSION_TTL_SECONDS, aws_authn.token_fingerprint(token)))
        return rec["username"]

    def close_session(self, token: str) -> None:
        self._be.execute("DELETE FROM app_session WHERE fingerprint=?",
                         (aws_authn.token_fingerprint(token or ""),))

    def close_all_sessions(self, username: str) -> None:
        self._be.execute("DELETE FROM app_session WHERE username=?",
                         ((username or "").strip().lower(),))

    def purge_expired(self) -> int:
        """Housekeeping. Expired rows are already refused by `resolve_session`, so
        this is hygiene rather than a security control."""
        now = self._now()
        self._be.execute("DELETE FROM app_session WHERE expires_at <= ?", (now,))
        return 0


#: Groups of five from an unambiguous alphabet — no O/0, no l/1/I. A credential
#: an administrator reads aloud or copies out of a terminal should not fail on a
#: character nobody can tell apart.
_PW_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"


def issue_initial_password(groups: int = 4, group_len: int = 5) -> str:
    """A one-time credential for a new account.

    GENERATED, NEVER CHOSEN BY THE ADMINISTRATOR. An administrator picking
    passwords picks a house pattern, and a house pattern means every account on
    the instance shares a guessable prefix. It is still a credential somebody
    else has seen, which is why every account created with it carries
    `must_change_password` and is not the user's own account until they have
    changed it.
    """
    import secrets

    return "-".join("".join(secrets.choice(_PW_ALPHABET)
                            for _ in range(group_len))
                    for _ in range(groups))


def bootstrap_admin(store: UserStore, workspaces=None, *,
                    env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Create the first administrator from the environment, ONCE, on an empty table.

    Returns the username created, or None when it did not apply — which is the normal
    case on every start after the first. Never logs the password. See the module
    docstring for why there is no default credential and nothing is printed.
    """
    env = env if env is not None else os.environ
    username = (cnapp_envname.read("BOOTSTRAP_USER", "", env) or "").strip().lower()
    password = cnapp_envname.read("BOOTSTRAP_PASSWORD", "", env) or ""
    if not username or not password:
        return None
    if store.user_count() > 0:
        # Deliberately NOT an upsert. If this ran on a populated table, leaving the
        # variables set in a manifest would silently reset the admin password on
        # every restart — and would hand it back to anyone who had once seen them.
        return None
    try:
        aws_authn.check_password_policy(password)
    except aws_authn.WeakPassword:
        return None
    store.create_user(username, password, display_name=username)
    if workspaces is not None:
        # The first user is a platform admin: superadmin acts as admin in every
        # workspace, so a single-tenant install needs no membership rows at all.
        try:
            workspaces.add_platform_admin(username, now_epoch=int(time.time()))
        except Exception:
            pass                              # a directory hiccup must not block login
    return username
