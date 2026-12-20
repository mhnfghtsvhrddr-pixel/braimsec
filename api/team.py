"""Team management backend: invites + member administration.

This module is the service layer only — HTTP routes, dashboard UI and
OpenAPI entries are wired up by the caller (main.py). Every function
enforces its own permission rules so a route cannot accidentally skip
them; the caller only has to pass the authenticated actor's role (and
user id when the actor is a human session rather than an API key).

Invite flow:
- ``create_invite`` mints a raw ``bsi_`` token, returned exactly once.
  Only its SHA-256 hash is stored. Invites expire after 7 days and are
  single-use.
- Creating a new invite for an email that already has a pending invite
  in the same org revokes the old one (the newest link wins).
- ``accept_invite`` creates the user in the invite's org with the
  invite's role and returns the user plus a fresh ``bss_`` session
  token (same shape auth.login_account produces).

Permission rules (enforced here, not just at the HTTP layer):
- owner may invite admin/member/viewer; admin may invite member/viewer
  only; member/viewer may not invite. Nobody may invite an owner —
  ownership is granted by an owner via ``update_member_role``.
- admin may not change or remove an owner or another admin, and may
  only assign viewer/member. Owner may change/remove anyone.
- The last remaining owner can never be demoted or removed, and nobody
  can remove or demote themselves (lockout prevention). An API-key
  actor has no user id, so the self-checks simply do not apply to it;
  the last-owner rule still does.
- An email that already belongs to a user in ANY org is a conflict
  (users.email is globally unique in auth.py).

Seat limits: when the org's effective plan has ``max_seats > 0``
(free/starter 1, pro 3, advanced/team 10; enterprise -1 = unlimited),
invites are refused once members + pending invites would exceed it,
and acceptance is refused once members alone reach it (the invite
stays pending, so upgrading the plan unblocks it). The built-in
``owner`` org (master key) is unlimited. If plan data is unavailable
the check is skipped rather than breaking team management.

Exceptions (map at the HTTP layer):
- TeamValidationError (ValueError)   -> 400 bad input
- TeamPermissionError (PermissionError) -> 403 actor may not do this
- TeamNotFoundError (KeyError)       -> 404 org/member/invite/token
- TeamConflictError                  -> 409 email taken / seat limit /
                                        invite already accepted
"""
import hashlib
import os
import secrets
import sqlite3
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth as _auth  # noqa: E402
from database import get_db, init_db  # noqa: E402

INVITE_PREFIX = "bsi_"
INVITE_DAYS = 7
ROLES = ("viewer", "member", "admin", "owner")
_ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
_INVITABLE_ROLES = ("viewer", "member", "admin")
_OWNER_ORG_ID = "owner"  # billing.OWNER_ORG_ID; duplicated to avoid a cycle


class TeamError(Exception):
    """Base class for team-management failures."""


class TeamValidationError(TeamError, ValueError):
    """Bad input (email, role, password shape)."""


class TeamPermissionError(TeamError, PermissionError):
    """The actor's role does not allow this operation."""


class TeamNotFoundError(TeamError, KeyError):
    """Org, member, invite or token does not exist (or is unusable)."""


class TeamConflictError(TeamError):
    """Email already registered, seat limit reached, invite consumed."""


def _now_dt():
    return datetime.now(timezone.utc)


def _now():
    return _now_dt().isoformat()


def _token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


_db_ready = False


def init_team_tables():
    """Create team_invites (and auth tables) if missing. Idempotent."""
    global _db_ready
    if not _db_ready:
        init_db()  # organizations/plans/subscriptions; once per process
        _db_ready = True
    _auth.init_auth_tables()
    db = get_db()
    try:
        db.execute(
            """CREATE TABLE IF NOT EXISTS team_invites (
                   id          TEXT PRIMARY KEY,
                   org_id      TEXT NOT NULL,
                   email       TEXT NOT NULL,
                   role        TEXT NOT NULL,
                   token_hash  TEXT NOT NULL UNIQUE,
                   created_by  TEXT NOT NULL DEFAULT '',
                   created_at  TEXT NOT NULL,
                   expires_at  TEXT NOT NULL,
                   accepted_at TEXT,
                   revoked_at  TEXT
               )""")
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_team_invites_org "
            "ON team_invites (org_id, email)")
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _invite_status(row, now=None):
    if row["accepted_at"]:
        return "accepted"
    if row["revoked_at"]:
        return "revoked"
    if row["expires_at"] <= (now or _now()):
        return "expired"
    return "pending"


def _invite_dict(row, now=None):
    """Public invite shape — never includes token_hash."""
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "email": row["email"],
        "role": row["role"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "accepted_at": row["accepted_at"],
        "revoked_at": row["revoked_at"],
        "status": _invite_status(row, now),
    }


def _member_dict(row):
    """Public member shape — never includes password_hash."""
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "email": row["email"],
        "role": row["role"],
        "created_at": row["created_at"],
    }


def _resolve_actor_role(db, org_id, actor_role, actor_ref):
    """Explicit role wins; otherwise look the actor up as a user of the
    org (by id or email). Returns None when the actor is unknown."""
    if actor_role:
        if actor_role not in ROLES:
            raise TeamPermissionError(f"Unknown actor role: {actor_role}")
        return actor_role
    if actor_ref:
        row = db.execute(
            "SELECT role FROM users WHERE org_id=? AND (id=? OR email=?)",
            (org_id, actor_ref, _auth.normalize_email(actor_ref)),
        ).fetchone()
        if row:
            return row["role"]
    return None


def _require_org(db, org_id):
    row = db.execute(
        "SELECT id FROM organizations WHERE id=? AND status='active'",
        (org_id,)).fetchone()
    if not row:
        raise TeamNotFoundError(f"No active org: {org_id}")


def _max_seats(db, org_id):
    """Effective seat limit for the org, or None for unlimited/unknown.

    Mirrors billing.effective_plan (expired subscription -> free plan)
    but read-only: no subscription row is created as a side effect.
    """
    if org_id == _OWNER_ORG_ID:
        return None
    try:
        row = db.execute(
            """SELECT p.max_seats AS seats, s.status AS status
               FROM subscriptions s JOIN plans p ON p.plan_id = s.plan_id
               WHERE s.org_id=?""", (org_id,)).fetchone()
        if row is not None and row["status"] != "expired":
            seats = row["seats"]
        elif row is not None:  # expired -> free plan limits
            free = db.execute(
                "SELECT max_seats FROM plans WHERE plan_id='free'"
            ).fetchone()
            seats = free["max_seats"] if free else 1
        else:
            org = db.execute("SELECT plan FROM organizations WHERE id=?",
                             (org_id,)).fetchone()
            plan_id = org["plan"] if org else "free"
            plan = db.execute(
                "SELECT max_seats FROM plans WHERE plan_id=?",
                (plan_id,)).fetchone()
            if plan is not None:
                seats = plan["max_seats"]
            else:
                # Plans table not seeded yet: fall back to the seed
                # catalog in billing.py rather than guessing.
                from billing import SEED_PLANS
                seats = next((s[6] for s in SEED_PLANS if s[0] == plan_id),
                             None)
    except sqlite3.Error:
        return None  # never break team management on plan lookup
    if seats is None or seats <= 0:
        return None
    return int(seats)


def _seat_count(db, org_id, exclude_pending_email=None):
    """Members + pending invites (the seats already spoken for)."""
    members = db.execute(
        "SELECT COUNT(*) AS n FROM users WHERE org_id=?",
        (org_id,)).fetchone()["n"]
    sql = ("SELECT COUNT(*) AS n FROM team_invites WHERE org_id=? "
           "AND accepted_at IS NULL AND revoked_at IS NULL "
           "AND expires_at > ?")
    params = [org_id, _now()]
    if exclude_pending_email:
        sql += " AND email != ?"
        params.append(exclude_pending_email)
    pending = db.execute(sql, params).fetchone()["n"]
    return members, pending


def _check_seats_for_invite(db, org_id, email):
    limit = _max_seats(db, org_id)
    if limit is None:
        return
    members, pending = _seat_count(db, org_id,
                                   exclude_pending_email=email)
    if members + pending + 1 > limit:
        raise TeamConflictError(
            f"Seat limit reached ({members + pending}/{limit} used); "
            "upgrade the plan to invite more members")


# ---------------------------------------------------------------------------
# invites
# ---------------------------------------------------------------------------

def create_invite(org_id, email, role, created_by, actor_role=None):
    """Create an invite. Returns the invite dict plus ``token`` — the raw
    ``bsi_`` token, shown exactly once (only its hash is stored).

    ``created_by`` is recorded verbatim (user id, email or key prefix).
    The actor's role comes from ``actor_role`` when given, else from
    looking ``created_by`` up as a user of the org; an unknown actor is
    refused, so API-key callers must pass ``actor_role`` explicitly.

    A pending invite for the same email in this org is revoked first.
    Raises TeamValidationError / TeamPermissionError /
    TeamNotFoundError / TeamConflictError.
    """
    init_team_tables()
    email_n = _auth.normalize_email(email)
    if not _auth.valid_email(email_n):
        raise TeamValidationError("A valid email is required")
    if role == "owner":
        raise TeamValidationError(
            "Owner cannot be invited; invite as admin and promote")
    if role not in _INVITABLE_ROLES:
        raise TeamValidationError(f"Unknown role: {role}")
    db = get_db()
    try:
        _require_org(db, org_id)
        actor = _resolve_actor_role(db, org_id, actor_role, created_by)
        if actor is None:
            raise TeamPermissionError(
                "Unknown actor; pass actor_role for API-key callers")
        if actor not in ("owner", "admin"):
            raise TeamPermissionError(
                f"Role {actor} cannot invite team members")
        if actor == "admin" and role == "admin":
            raise TeamPermissionError(
                "Admins can invite member/viewer only")
        taken = db.execute("SELECT id FROM users WHERE email=?",
                           (email_n,)).fetchone()
        if taken:
            raise TeamConflictError("Email already registered")
        _check_seats_for_invite(db, org_id, email_n)
        now = _now_dt()
        # Newest link wins: revoke any pending invite for this email.
        db.execute(
            "UPDATE team_invites SET revoked_at=? WHERE org_id=? "
            "AND email=? AND accepted_at IS NULL AND revoked_at IS NULL",
            (now.isoformat(), org_id, email_n))
        raw = INVITE_PREFIX + secrets.token_urlsafe(32)
        invite_id = "inv_" + uuid.uuid4().hex[:12]
        expires = now + timedelta(days=INVITE_DAYS)
        db.execute(
            """INSERT INTO team_invites
               (id, org_id, email, role, token_hash, created_by,
                created_at, expires_at, accepted_at, revoked_at)
               VALUES (?,?,?,?,?,?,?,?,NULL,NULL)""",
            (invite_id, org_id, email_n, role, _token_hash(raw),
             str(created_by or ""), now.isoformat(), expires.isoformat()))
        db.commit()
        row = db.execute("SELECT * FROM team_invites WHERE id=?",
                         (invite_id,)).fetchone()
        out = _invite_dict(row)
        out["token"] = raw
        return out
    finally:
        db.close()


def list_invites(org_id, include_inactive=False):
    """Invites for an org, newest first, without token hashes.

    By default only actionable (pending, unexpired) invites; pass
    ``include_inactive=True`` for accepted/revoked/expired too. Each
    item carries a computed ``status``.
    """
    init_team_tables()
    db = get_db()
    try:
        rows = db.execute(
            "SELECT * FROM team_invites WHERE org_id=? "
            "ORDER BY created_at DESC, id DESC", (org_id,)).fetchall()
        now = _now()
        out = [_invite_dict(r, now) for r in rows]
        if not include_inactive:
            out = [i for i in out if i["status"] == "pending"]
        return out
    finally:
        db.close()


def revoke_invite(org_id, invite_id, actor_role=None, actor_user_id=None):
    """Revoke a pending invite. Returns the updated invite dict.

    Idempotent for an already-revoked invite; an accepted invite is a
    conflict. When actor info is given it is enforced (owner/admin
    only, and an admin cannot revoke an admin-role invite); with no
    actor info the caller is trusted as internal — routes must pass it.
    """
    init_team_tables()
    db = get_db()
    try:
        row = db.execute(
            "SELECT * FROM team_invites WHERE id=? AND org_id=?",
            (invite_id, org_id)).fetchone()
        if not row:
            raise TeamNotFoundError(f"No such invite: {invite_id}")
        if actor_role or actor_user_id:
            actor = _resolve_actor_role(db, org_id, actor_role,
                                        actor_user_id)
            if actor not in ("owner", "admin"):
                raise TeamPermissionError(
                    "Only owner/admin can revoke invites")
            if actor == "admin" and row["role"] == "admin":
                raise TeamPermissionError(
                    "Admins cannot revoke admin invites")
        if row["accepted_at"]:
            raise TeamConflictError("Invite already accepted")
        if not row["revoked_at"]:
            db.execute(
                "UPDATE team_invites SET revoked_at=? WHERE id=? "
                "AND accepted_at IS NULL AND revoked_at IS NULL",
                (_now(), invite_id))
            db.commit()
            row = db.execute("SELECT * FROM team_invites WHERE id=?",
                             (invite_id,)).fetchone()
        return _invite_dict(row)
    finally:
        db.close()


def accept_invite(token, email, password):
    """Accept an invite: create the user in the invite's org/role.

    Returns ``{"user": {...}, "session_token": raw_bss_token,
    "invite_id": ...}``. The token is single-use: it is claimed
    atomically before the user is created, and un-claimed if user
    creation loses a race, so a failed accept never burns the invite
    (except a successful one, which is the point).

    Bad/expired/revoked/used tokens all raise TeamNotFoundError with
    the same message (no token oracle). Email mismatch and weak
    passwords raise TeamValidationError; an email registered in the
    meantime or a full seat limit raise TeamConflictError.
    """
    init_team_tables()
    if not isinstance(token, str) or not token.startswith(INVITE_PREFIX):
        raise TeamNotFoundError("Invalid or expired invite")
    email_n = _auth.normalize_email(email)
    db = get_db()
    try:
        row = db.execute(
            "SELECT * FROM team_invites WHERE token_hash=?",
            (_token_hash(token),)).fetchone()
        if not row or _invite_status(row) != "pending":
            raise TeamNotFoundError("Invalid or expired invite")
        if email_n != row["email"]:
            raise TeamValidationError(
                "Email does not match this invite")
        if not isinstance(password, str) or not (
                _auth.MIN_PASSWORD_LEN <= len(password)
                <= _auth.MAX_PASSWORD_LEN):
            raise TeamValidationError(
                f"Password must be {_auth.MIN_PASSWORD_LEN}-"
                f"{_auth.MAX_PASSWORD_LEN} chars")
        if db.execute("SELECT id FROM users WHERE email=?",
                      (email_n,)).fetchone():
            raise TeamConflictError("Email already registered")
        limit = _max_seats(db, row["org_id"])
        if limit is not None:
            members = db.execute(
                "SELECT COUNT(*) AS n FROM users WHERE org_id=?",
                (row["org_id"],)).fetchone()["n"]
            if members >= limit:
                raise TeamConflictError(
                    f"Seat limit reached ({members}/{limit}); "
                    "the org must upgrade its plan first")
        org_id, role, invite_id = row["org_id"], row["role"], row["id"]
        claimed_at = _now()
        cur = db.execute(
            "UPDATE team_invites SET accepted_at=? WHERE id=? "
            "AND accepted_at IS NULL AND revoked_at IS NULL "
            "AND expires_at > ?",
            (claimed_at, invite_id, claimed_at))
        db.commit()
        if cur.rowcount != 1:
            raise TeamNotFoundError("Invalid or expired invite")
    finally:
        db.close()
    # User creation on its own connection (auth.create_user) — done
    # after the claim commit so no write lock is held across it.
    try:
        user = _auth.create_user(org_id, email_n, password, role=role)
    except KeyError:
        _unclaim_invite(invite_id, claimed_at)
        raise TeamConflictError("Email already registered")
    except ValueError as exc:
        _unclaim_invite(invite_id, claimed_at)
        raise TeamValidationError(str(exc))
    session = _auth.create_session(user["id"], org_id)
    try:
        from audit import log_event
        log_event(org_id, "user:" + email_n, "user.registered", "user",
                  user["id"], {"email": email_n, "via": "team_invite",
                               "invite_id": invite_id, "role": role})
    except Exception:
        pass  # audit must never break acceptance
    return {"user": user, "session_token": session,
            "invite_id": invite_id}


def _unclaim_invite(invite_id, claimed_at):
    db = get_db()
    try:
        db.execute(
            "UPDATE team_invites SET accepted_at=NULL WHERE id=? "
            "AND accepted_at=?", (invite_id, claimed_at))
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# members
# ---------------------------------------------------------------------------

def list_members(org_id):
    """All users of the org (id/org_id/email/role/created_at only —
    never password hashes), oldest first."""
    init_team_tables()
    db = get_db()
    try:
        rows = db.execute(
            "SELECT id, org_id, email, role, created_at FROM users "
            "WHERE org_id=? ORDER BY created_at, id", (org_id,)).fetchall()
        return [_member_dict(r) for r in rows]
    finally:
        db.close()


def _load_member(db, org_id, user_id):
    row = db.execute(
        "SELECT id, org_id, email, role, created_at FROM users "
        "WHERE id=? AND org_id=?", (user_id, org_id)).fetchone()
    if not row:
        raise TeamNotFoundError(f"No such member: {user_id}")
    return row


def _check_actor_can_manage(db, org_id, target, actor_role, actor_user_id,
                            new_role=None):
    """Shared owner/admin rules for update_member_role/remove_member."""
    actor = _resolve_actor_role(db, org_id, actor_role, actor_user_id)
    if actor not in ("owner", "admin"):
        raise TeamPermissionError(
            "Only owner/admin can manage team members")
    if actor == "admin":
        if target["role"] in ("owner", "admin"):
            raise TeamPermissionError(
                "Admins cannot change or remove owner/admin members")
        if new_role is not None and new_role not in ("viewer", "member"):
            raise TeamPermissionError(
                "Admins can assign viewer/member only")
    return actor


def _owner_count(db, org_id):
    return db.execute(
        "SELECT COUNT(*) AS n FROM users WHERE org_id=? AND role='owner'",
        (org_id,)).fetchone()["n"]


def update_member_role(org_id, user_id, role, actor_role=None,
                       actor_user_id=None):
    """Change a member's role. Returns the updated member dict.

    Owner may assign any role (including owner, for succession); admin
    may only move viewer/member between viewer and member. Nobody may
    demote themselves, and the last owner cannot be demoted. Live
    sessions keep working: verify_session reads the role from the
    users table, so the new role applies immediately.
    """
    init_team_tables()
    if role not in ROLES:
        raise TeamValidationError(f"Unknown role: {role}")
    db = get_db()
    try:
        target = _load_member(db, org_id, user_id)
        _check_actor_can_manage(db, org_id, target, actor_role,
                                actor_user_id, new_role=role)
        if actor_user_id and actor_user_id == user_id and \
                _ROLE_RANK[role] < _ROLE_RANK[target["role"]]:
            raise TeamPermissionError("You cannot demote yourself")
        if target["role"] == "owner" and role != "owner" and \
                _owner_count(db, org_id) <= 1:
            raise TeamPermissionError(
                "Cannot demote the last owner of the org")
        db.execute("UPDATE users SET role=? WHERE id=? AND org_id=?",
                   (role, user_id, org_id))
        db.commit()
        return _member_dict(_load_member(db, org_id, user_id))
    finally:
        db.close()


def remove_member(org_id, user_id, actor_role=None, actor_user_id=None):
    """Remove a member: deletes the user, revokes all their sessions
    and password resets. Returns the removed member dict.

    Nobody may remove themselves; the last owner cannot be removed;
    admin cannot remove owner/admin members.
    """
    init_team_tables()
    db = get_db()
    try:
        target = _load_member(db, org_id, user_id)
        _check_actor_can_manage(db, org_id, target, actor_role,
                                actor_user_id)
        if actor_user_id and actor_user_id == user_id:
            raise TeamPermissionError("You cannot remove yourself")
        if target["role"] == "owner" and _owner_count(db, org_id) <= 1:
            raise TeamPermissionError(
                "Cannot remove the last owner of the org")
        removed = _member_dict(target)
        db.execute("UPDATE user_sessions SET revoked=1 WHERE user_id=?",
                   (user_id,))
        db.execute("DELETE FROM user_sessions WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM password_resets WHERE user_id=?",
                   (user_id,))
        db.execute("DELETE FROM users WHERE id=? AND org_id=?",
                   (user_id, org_id))
        db.commit()
        return removed
    finally:
        db.close()
