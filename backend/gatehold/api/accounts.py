"""Logging in, and managing who can."""

import secrets
from datetime import datetime, timedelta
from typing import Annotated, Any, NoReturn

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr

from gatehold.api.auth import (
    Admin,
    Person,
    Principal,
    Viewer,
    check_header,
    delete_cookie,
    set_cookie,
)
from gatehold.api.passkeys import Passkeys, RejectedError
from gatehold.store.accounts import Accounts, ConflictError, ThrottledError, normalize
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Role, User, now

log = structlog.get_logger(__name__)

auth = APIRouter(prefix="/auth")
users = APIRouter(prefix="/users")

RECENT = timedelta(minutes=15)


def _email(value: str) -> str:
    value = normalize(value)
    name, _, domain = value.rpartition("@")
    if not name or not domain or not value.isprintable() or any(c in value for c in " <>\"'"):
        raise ValueError("not an email address")
    return value


def _password(value: SecretStr) -> SecretStr:
    if len(value.get_secret_value()) < 12:
        raise ValueError("use at least 12 characters")
    return value


Email = Annotated[str, Field(max_length=254), AfterValidator(_email)]
Password = Annotated[SecretStr, Field(max_length=256)]
NewPassword = Annotated[Password, AfterValidator(_password)]
Credential = dict[str, Any]


def _accounts(request: Request) -> Accounts:
    accounts: Accounts = request.app.state.store.accounts
    return accounts


def _passkeys(request: Request) -> Passkeys:
    passkeys: Passkeys = request.app.state.passkeys
    return passkeys


Stored = Annotated[Accounts, Depends(_accounts)]
Keys = Annotated[Passkeys, Depends(_passkeys)]


class AuthState(BaseModel):
    setup_needed: bool
    passkeys_possible: bool


class Me(BaseModel):
    id: str | None
    email: str | None
    role: Role
    has_password: bool = False


class Setup(BaseModel):
    token: SecretStr
    """The administrator token, which proves access to the server."""
    email: Email
    password: NewPassword


class Login(BaseModel):
    email: Annotated[str, Field(max_length=254)]
    password: Password


class Acceptance(BaseModel):
    code: Annotated[SecretStr, Field(max_length=100)]
    password: NewPassword


class PasswordChange(BaseModel):
    current_password: Password | None = None
    """Required if there is one."""
    new_password: NewPassword


class NewPasskey(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=100)]
    credential: Credential


class PasskeyLogin(BaseModel):
    credential: Credential


class PasskeyView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    created_at: datetime
    used_at: datetime | None


class UserView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: Role
    active: bool
    created_at: datetime
    invite_expires: datetime | None
    """Set while an invitation is waiting to be accepted."""


class NewUser(BaseModel):
    email: Email
    role: Role


class UserChange(BaseModel):
    role: Role | None = None
    active: bool | None = None


class Invited(BaseModel):
    user: UserView
    invite_code: str
    """Shown only here. Whoever has it can set the account's password."""


def _conflict(error: ConflictError) -> NoReturn:
    raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


def _throttled() -> NoReturn:
    raise HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts. Wait a few minutes."
    ) from None


def _enter(request: Request, response: Response, accounts: Accounts, user: User, method: str) -> Me:
    try:
        token = accounts.log_in(user, method)
    except ConflictError as error:
        _conflict(error)
    set_cookie(request, response, token)
    return _me(user)


def _me(user: User) -> Me:
    return Me(
        id=user.id, email=user.email, role=user.role, has_password=user.password_hash is not None
    )


def _check_recent(principal: Principal) -> None:
    """So that a computer left unlocked is not enough to keep access for good."""
    if principal.login is None or principal.login.created_at < now() - RECENT:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Log in again first.")


# --- Logging in. These are the only endpoints for which nobody has to be logged in.


@auth.get("/state")
def state(accounts: Stored, passkeys: Keys) -> AuthState:
    return AuthState(setup_needed=not accounts.exist(), passkeys_possible=passkeys.possible)


@auth.post("/setup", dependencies=[Depends(check_header)])
def set_up(setup: Setup, accounts: Stored, request: Request, response: Response) -> Me:
    """Create the first administrator."""
    given = setup.token.get_secret_value().strip().encode()
    if not secrets.compare_digest(given, request.app.state.admin_token.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This is not the administrator token.")
    try:
        user = accounts.set_up(setup.email, setup.password.get_secret_value())
    except ConflictError as error:
        _conflict(error)
    except ThrottledError:
        _throttled()
    return _enter(request, response, accounts, user, "setup")


@auth.post("/login", dependencies=[Depends(check_header)])
def log_in(login: Login, accounts: Stored, request: Request, response: Response) -> Me:
    try:
        user = accounts.check_password(login.email, login.password.get_secret_value())
    except ThrottledError:
        log.warning("login_throttled")
        _throttled()
    if user is None:
        # Without the address, in which people sometimes type their password.
        log.warning("login_failed", method="password")
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "The address or the password is not right."
        )
    return _enter(request, response, accounts, user, "password")


@auth.post("/accept-invite", dependencies=[Depends(check_header)])
def accept_invite(
    acceptance: Acceptance, accounts: Stored, request: Request, response: Response
) -> Me:
    """Set a password with the code from an administrator."""
    try:
        user = accounts.accept(
            acceptance.code.get_secret_value().strip(), acceptance.password.get_secret_value()
        )
    except ThrottledError:
        _throttled()
    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "This invitation is not valid, or not any more."
        )
    return _enter(request, response, accounts, user, "invite")


@auth.post("/passkey-login/options", dependencies=[Depends(check_header)])
def passkey_login_options(passkeys: Keys) -> dict[str, Any]:
    """For ``navigator.credentials.get``."""
    try:
        return passkeys.login_options()
    except ConflictError as error:
        _conflict(error)


@auth.post("/passkey-login", dependencies=[Depends(check_header)])
def passkey_login(
    login: PasskeyLogin, accounts: Stored, passkeys: Keys, request: Request, response: Response
) -> Me:
    try:
        user = passkeys.log_in(login.credential)
    except ConflictError as error:
        _conflict(error)
    except RejectedError:
        log.warning("login_failed", method="passkey")
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "This passkey was not accepted."
        ) from None
    return _enter(request, response, accounts, user, "passkey")


# --- One's own account


@auth.get("/me")
def me(principal: Viewer) -> Me:
    if principal.user is None:
        return Me(id=None, email=None, role=principal.role)
    return _me(principal.user)


@auth.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def log_out(principal: Person, accounts: Stored, response: Response) -> None:
    if principal.login:
        accounts.log_out(principal.login)
    delete_cookie(response)


@auth.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(change: PasswordChange, principal: Person, accounts: Stored) -> None:
    """Also logs out everywhere else."""
    user, login = principal.user, principal.login
    assert user and login  # noqa: S101 (a person has both)
    try:
        if user.password_hash is None:
            _check_recent(principal)
        else:
            current = change.current_password
            if not current or not accounts.check_password(user.email, current.get_secret_value()):
                raise HTTPException(status.HTTP_403_FORBIDDEN, "The current password is not right.")
        accounts.set_password(user, change.new_password.get_secret_value(), keep=login.token_hash)
    except ThrottledError:
        _throttled()


@auth.get("/passkeys")
def list_passkeys(principal: Person, accounts: Stored) -> list[PasskeyView]:
    assert principal.user  # noqa: S101
    return [PasskeyView.model_validate(key) for key in accounts.passkeys(principal.user.id)]


@auth.post("/passkeys/options")
def passkey_options(principal: Person, passkeys: Keys) -> dict[str, Any]:
    """For ``navigator.credentials.create``."""
    assert principal.user  # noqa: S101
    _check_recent(principal)
    try:
        return passkeys.registration_options(principal.user)
    except ConflictError as error:
        _conflict(error)


@auth.post("/passkeys", status_code=status.HTTP_201_CREATED)
def add_passkey(new: NewPasskey, principal: Person, passkeys: Keys) -> PasskeyView:
    assert principal.user  # noqa: S101
    _check_recent(principal)
    try:
        return PasskeyView.model_validate(
            passkeys.register(principal.user, new.name, new.credential)
        )
    except ConflictError as error:
        _conflict(error)
    except RejectedError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "This passkey was not accepted."
        ) from None


@auth.delete("/passkeys/{passkey_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_passkey(passkey_id: str, principal: Person, accounts: Stored) -> None:
    assert principal.user  # noqa: S101
    _check_recent(principal)
    try:
        accounts.delete_passkey(principal.user, passkey_id)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ConflictError as error:
        _conflict(error)


# --- Other people's


@users.get("")
def list_users(_: Admin, accounts: Stored) -> list[UserView]:
    return [UserView.model_validate(user) for user in accounts.everyone()]


@users.post("", status_code=status.HTTP_201_CREATED)
def create_user(new: NewUser, principal: Admin, accounts: Stored) -> Invited:
    """Invite someone. Give them the code over a channel that you trust."""
    try:
        user, code = accounts.create(new.email, new.role, actor=principal.actor)
    except ConflictError as error:
        _conflict(error)
    return Invited(user=UserView.model_validate(user), invite_code=code)


@users.patch("/{user_id}")
def update_user(user_id: str, change: UserChange, principal: Admin, accounts: Stored) -> UserView:
    """Change someone's role, or switch the account off or on. Takes effect at once."""
    try:
        user = accounts.update(
            user_id, role=change.role, active=change.active, actor=principal.actor
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ConflictError as error:
        _conflict(error)
    return UserView.model_validate(user)


@users.post("/{user_id}/invite")
def invite_again(user_id: str, principal: Admin, accounts: Stored) -> Invited:
    """For someone who lost access. Once accepted, earlier passwords, passkeys and logins of the
    account stop working."""
    try:
        user, code = accounts.invite(user_id, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ConflictError as error:
        _conflict(error)
    return Invited(user=UserView.model_validate(user), invite_code=code)
