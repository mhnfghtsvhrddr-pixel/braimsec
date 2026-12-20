"""Tests for team invites + member management (api/team.py).

Service-layer only (no HTTP): invite lifecycle, permission rules
(owner/admin/member/viewer), last-owner and self lockout guards, seat
limits from billing plans, and session invalidation on removal.

Isolation: unique orgs/emails per test; an autouse fixture deletes
every row this module created (users, sessions, invites, audit,
subscriptions, orgs) so the shared test DB stays clean for other
modules. Env vars use setdefault — test_async_queue.py pins them for
the whole session when the full suite runs.
"""
import hashlib
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-team-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-team-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth as authmod  # noqa: E402
import team  # noqa: E402
from billing import create_org, ensure_owner_org, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
team.init_team_tables()

PASSWORD = "team-test-pass-123"
_tracked_orgs = []
_tracked_invite_ids = []


@pytest.fixture(autouse=True)
def _clean_team_state():
    yield
    db = get_db()
    try:
        if _tracked_invite_ids:
            q = ",".join("?" * len(_tracked_invite_ids))
            db.execute(f"DELETE FROM team_invites WHERE id IN ({q})",
                       tuple(_tracked_invite_ids))
            _tracked_invite_ids.clear()
        if _tracked_orgs:
            q = ",".join("?" * len(_tracked_orgs))
            orgs = tuple(_tracked_orgs)
            for table in ("user_sessions", "password_resets", "users",
                          "team_invites", "audit_log", "subscriptions",
                          "organizations"):
                db.execute(f"DELETE FROM {table} WHERE org_id IN ({q})"
                           if table != "organizations" else
                           f"DELETE FROM organizations WHERE id IN ({q})",
                           orgs)
            _tracked_orgs.clear()
        db.commit()
    finally:
        db.close()


def _email(tag="user"):
    return f"team-{tag}-{uuid.uuid4().hex[:10]}@example.com"


def _org_with_owner(plan="pro"):
    """Org on `plan` plus its owner user. Returns (org_id, owner)."""
    org_id = create_org("TeamTest-" + uuid.uuid4().hex[:8], plan=plan)
    _tracked_orgs.append(org_id)
    owner = authmod.create_user(org_id, _email("owner"), PASSWORD,
                                role="owner")
    return org_id, owner


def _add_user(org_id, role):
    return authmod.create_user(org_id, _email(role), PASSWORD, role=role)


def _invite(org_id, actor, role="member", email=None):
    inv = team.create_invite(org_id, email or _email("invitee"), role,
                             created_by=actor["id"],
                             actor_role=actor["role"])
    _tracked_invite_ids.append(inv["id"])
    return inv


# ---------------------------------------------------------------------------
# invite lifecycle
# ---------------------------------------------------------------------------

def test_create_and_accept_invite():
    org_id, owner = _org_with_owner()
    inv = _invite(org_id, owner, role="member")
    assert inv["token"].startswith("bsi_")
    assert inv["status"] == "pending"
    # Only the SHA-256 hash is stored, never the raw token.
    db = get_db()
    try:
        row = db.execute("SELECT token_hash FROM team_invites WHERE id=?",
                         (inv["id"],)).fetchone()
    finally:
        db.close()
    assert row["token_hash"] == hashlib.sha256(
        inv["token"].encode()).hexdigest()
    assert row["token_hash"] != inv["token"]
    # ~7 day expiry.
    delta = (datetime.fromisoformat(inv["expires_at"])
             - datetime.fromisoformat(inv["created_at"]))
    assert timedelta(days=6, hours=23) < delta <= timedelta(days=7)
    # Pending list hides hashes.
    pending = team.list_invites(org_id)
    assert [i["id"] for i in pending] == [inv["id"]]
    assert "token_hash" not in pending[0] and "token" not in pending[0]

    out = team.accept_invite(inv["token"], inv["email"].upper(), PASSWORD)
    assert out["user"]["org_id"] == org_id
    assert out["user"]["role"] == "member"
    assert out["user"]["email"] == inv["email"]
    assert out["session_token"].startswith("bss_")
    verified = authmod.verify_session(out["session_token"])
    assert verified["org_id"] == org_id
    assert verified["role"] == "member"
    assert verified["user_id"] == out["user"]["id"]
    # Single-use: the same token cannot be accepted twice.
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite(inv["token"], inv["email"], PASSWORD)
    assert team.list_invites(org_id) == []
    done = team.list_invites(org_id, include_inactive=True)
    assert done[0]["status"] == "accepted" and done[0]["accepted_at"]


def test_reinvite_revokes_previous_pending():
    org_id, owner = _org_with_owner()
    email = _email("again")
    first = _invite(org_id, owner, email=email)
    second = _invite(org_id, owner, email=email)
    assert first["id"] != second["id"]
    pending = team.list_invites(org_id)
    assert [i["id"] for i in pending] == [second["id"]]
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite(first["token"], email, PASSWORD)
    out = team.accept_invite(second["token"], email, PASSWORD)
    assert out["user"]["email"] == email


def test_accept_rejects_bad_token_email_and_password():
    org_id, owner = _org_with_owner()
    inv = _invite(org_id, owner)
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite("bsi_not-a-real-token", inv["email"], PASSWORD)
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite("not-a-token", inv["email"], PASSWORD)
    with pytest.raises(team.TeamValidationError):
        team.accept_invite(inv["token"], _email("other"), PASSWORD)
    with pytest.raises(team.TeamValidationError):
        team.accept_invite(inv["token"], inv["email"], "short")
    # Failed attempts do not burn the invite.
    out = team.accept_invite(inv["token"], inv["email"], PASSWORD)
    assert out["user"]["email"] == inv["email"]


def test_expired_invite_cannot_be_accepted():
    org_id, owner = _org_with_owner()
    inv = _invite(org_id, owner)
    db = get_db()
    try:
        past = (datetime.now(timezone.utc)
                - timedelta(days=1)).isoformat()
        db.execute("UPDATE team_invites SET expires_at=? WHERE id=?",
                   (past, inv["id"]))
        db.commit()
    finally:
        db.close()
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite(inv["token"], inv["email"], PASSWORD)
    assert team.list_invites(org_id) == []
    all_inv = team.list_invites(org_id, include_inactive=True)
    assert all_inv[0]["status"] == "expired"


def test_revoke_invite():
    org_id, owner = _org_with_owner(plan="team")
    admin = _add_user(org_id, "admin")
    member = _add_user(org_id, "member")
    inv = _invite(org_id, owner)
    with pytest.raises(team.TeamPermissionError):
        team.revoke_invite(org_id, inv["id"], actor_role="member",
                           actor_user_id=member["id"])
    revoked = team.revoke_invite(org_id, inv["id"], actor_role="admin",
                                 actor_user_id=admin["id"])
    assert revoked["status"] == "revoked" and revoked["revoked_at"]
    # Idempotent.
    again = team.revoke_invite(org_id, inv["id"], actor_role="owner",
                               actor_user_id=owner["id"])
    assert again["status"] == "revoked"
    with pytest.raises(team.TeamNotFoundError):
        team.accept_invite(inv["token"], inv["email"], PASSWORD)
    with pytest.raises(team.TeamNotFoundError):
        team.revoke_invite(org_id, "inv_missing", actor_role="owner")
    # Admin cannot revoke an admin-role invite; accepted is a conflict.
    admin_inv = _invite(org_id, owner, role="admin")
    with pytest.raises(team.TeamPermissionError):
        team.revoke_invite(org_id, admin_inv["id"], actor_role="admin",
                           actor_user_id=admin["id"])
    team.accept_invite(admin_inv["token"], admin_inv["email"], PASSWORD)
    with pytest.raises(team.TeamConflictError):
        team.revoke_invite(org_id, admin_inv["id"], actor_role="owner",
                           actor_user_id=owner["id"])


# ---------------------------------------------------------------------------
# invite permissions + conflicts
# ---------------------------------------------------------------------------

def test_invite_permission_rules():
    org_id, owner = _org_with_owner(plan="team")
    admin = _add_user(org_id, "admin")
    member = _add_user(org_id, "member")
    viewer = _add_user(org_id, "viewer")
    # Owner may invite admin; admin may invite member/viewer only.
    _invite(org_id, owner, role="admin")
    _invite(org_id, admin, role="member")
    _invite(org_id, admin, role="viewer")
    with pytest.raises(team.TeamPermissionError):
        _invite(org_id, admin, role="admin")
    for actor in (member, viewer):
        with pytest.raises(team.TeamPermissionError):
            _invite(org_id, actor, role="viewer")
    # Nobody invites an owner; unknown roles are validation errors.
    with pytest.raises(team.TeamValidationError):
        _invite(org_id, owner, role="owner")
    with pytest.raises(team.TeamValidationError):
        _invite(org_id, owner, role="superuser")
    with pytest.raises(team.TeamValidationError):
        team.create_invite(org_id, "not-an-email", "member",
                           created_by=owner["id"], actor_role="owner")
    # Actor role resolved from created_by user id when not passed.
    inv = team.create_invite(org_id, _email("resolved"), "viewer",
                             created_by=admin["id"])
    _tracked_invite_ids.append(inv["id"])
    # Unknown actor without an explicit role is refused.
    with pytest.raises(team.TeamPermissionError):
        team.create_invite(org_id, _email("ghost"), "viewer",
                           created_by="nobody")
    # Unknown org.
    with pytest.raises(team.TeamNotFoundError):
        team.create_invite("org_missing", _email("x"), "viewer",
                           created_by=owner["id"], actor_role="owner")


def test_invite_existing_email_conflicts_across_orgs():
    org_id, owner = _org_with_owner()
    other_org, other_owner = _org_with_owner()
    with pytest.raises(team.TeamConflictError):
        _invite(org_id, owner, email=other_owner["email"])
    with pytest.raises(team.TeamConflictError):
        _invite(org_id, owner, email=owner["email"])


# ---------------------------------------------------------------------------
# seat limits
# ---------------------------------------------------------------------------

def test_seat_limit_on_invite_and_reinvite():
    # free plan: max_seats=1, already taken by the owner.
    org_id, owner = _org_with_owner(plan="free")
    with pytest.raises(team.TeamConflictError):
        _invite(org_id, owner)
    # pro plan: max_seats=3 -> owner + 2 pending invites fill it.
    org_id, owner = _org_with_owner(plan="pro")
    a = _invite(org_id, owner)
    _invite(org_id, owner)
    with pytest.raises(team.TeamConflictError):
        _invite(org_id, owner)
    # Re-inviting a pending email replaces it, so it still fits.
    again = _invite(org_id, owner, email=a["email"])
    assert again["id"] != a["id"]


def test_seat_limit_on_accept_keeps_invite_pending():
    org_id, owner = _org_with_owner(plan="pro")  # 3 seats
    inv = _invite(org_id, owner)
    _add_user(org_id, "member")
    _add_user(org_id, "member")  # org now full: 3 members
    with pytest.raises(team.TeamConflictError):
        team.accept_invite(inv["token"], inv["email"], PASSWORD)
    # Invite survives for after a plan upgrade / member removal.
    assert [i["id"] for i in team.list_invites(org_id)] == [inv["id"]]


def test_owner_org_is_unlimited():
    ensure_owner_org()
    for _ in range(12):  # team plan would cap at 10
        inv = team.create_invite("owner", _email("own"), "member",
                                 created_by="owner", actor_role="owner")
        _tracked_invite_ids.append(inv["id"])


# ---------------------------------------------------------------------------
# members: list / role change / removal
# ---------------------------------------------------------------------------

def test_list_members_has_no_hashes():
    org_id, owner = _org_with_owner()
    member = _add_user(org_id, "member")
    members = team.list_members(org_id)
    assert {m["id"] for m in members} == {owner["id"], member["id"]}
    for m in members:
        assert set(m) == {"id", "org_id", "email", "role", "created_at"}


def test_update_member_role_rules():
    org_id, owner = _org_with_owner(plan="team")
    admin = _add_user(org_id, "admin")
    member = _add_user(org_id, "member")
    # Admin moves member <-> viewer.
    out = team.update_member_role(org_id, member["id"], "viewer",
                                  actor_role="admin",
                                  actor_user_id=admin["id"])
    assert out["role"] == "viewer"
    # Admin cannot assign admin/owner, nor touch admin/owner members.
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, member["id"], "admin",
                                actor_role="admin",
                                actor_user_id=admin["id"])
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, admin["id"], "member",
                                actor_role="admin",
                                actor_user_id=admin["id"])
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, owner["id"], "member",
                                actor_role="admin",
                                actor_user_id=admin["id"])
    # Member actor cannot manage anyone.
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, member["id"], "member",
                                actor_role="viewer",
                                actor_user_id=member["id"])
    # Owner promotes member -> admin -> owner (succession).
    team.update_member_role(org_id, member["id"], "admin",
                            actor_role="owner", actor_user_id=owner["id"])
    out = team.update_member_role(org_id, member["id"], "owner",
                                  actor_role="owner",
                                  actor_user_id=owner["id"])
    assert out["role"] == "owner"
    # Bad role / unknown member.
    with pytest.raises(team.TeamValidationError):
        team.update_member_role(org_id, member["id"], "root",
                                actor_role="owner",
                                actor_user_id=owner["id"])
    with pytest.raises(team.TeamNotFoundError):
        team.update_member_role(org_id, "user_missing", "member",
                                actor_role="owner",
                                actor_user_id=owner["id"])


def test_last_owner_and_self_demote_guards():
    org_id, owner = _org_with_owner()
    # Sole owner cannot be demoted, even by an owner API key.
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, owner["id"], "admin",
                                actor_role="owner")
    second = _add_user(org_id, "owner")
    # With two owners, demoting the other is fine...
    out = team.update_member_role(org_id, second["id"], "admin",
                                  actor_role="owner",
                                  actor_user_id=owner["id"])
    assert out["role"] == "admin"
    # ...but self-demotion is still refused (lockout prevention).
    team.update_member_role(org_id, second["id"], "owner",
                            actor_role="owner", actor_user_id=owner["id"])
    with pytest.raises(team.TeamPermissionError):
        team.update_member_role(org_id, owner["id"], "member",
                                actor_role="owner",
                                actor_user_id=owner["id"])


def test_remove_member_revokes_sessions():
    org_id, owner = _org_with_owner(plan="team")
    admin = _add_user(org_id, "admin")
    member = _add_user(org_id, "member")
    _user, session = authmod.login_account(member["email"], PASSWORD)
    assert authmod.verify_session(session)["user_id"] == member["id"]
    # Admin cannot remove admin/owner; member cannot remove anyone.
    with pytest.raises(team.TeamPermissionError):
        team.remove_member(org_id, admin["id"], actor_role="admin",
                           actor_user_id=admin["id"])
    with pytest.raises(team.TeamPermissionError):
        team.remove_member(org_id, owner["id"], actor_role="admin",
                           actor_user_id=admin["id"])
    with pytest.raises(team.TeamPermissionError):
        team.remove_member(org_id, admin["id"], actor_role="member",
                           actor_user_id=member["id"])
    # Admin removes a member: user gone, session dead.
    removed = team.remove_member(org_id, member["id"], actor_role="admin",
                                 actor_user_id=admin["id"])
    assert removed["id"] == member["id"]
    assert authmod.verify_session(session) is None
    assert member["id"] not in {m["id"]
                                 for m in team.list_members(org_id)}
    with pytest.raises(team.TeamNotFoundError):
        team.remove_member(org_id, member["id"], actor_role="owner",
                           actor_user_id=owner["id"])


def test_remove_self_and_last_owner_guards():
    org_id, owner = _org_with_owner()
    with pytest.raises(team.TeamPermissionError):
        team.remove_member(org_id, owner["id"], actor_role="owner",
                           actor_user_id=owner["id"])
    # Sole owner cannot be removed even by an owner API key.
    with pytest.raises(team.TeamPermissionError):
        team.remove_member(org_id, owner["id"], actor_role="owner")
    second = _add_user(org_id, "owner")
    removed = team.remove_member(org_id, second["id"], actor_role="owner",
                                 actor_user_id=owner["id"])
    assert removed["role"] == "owner"
