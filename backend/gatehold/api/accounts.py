"""Logging in, and managing who can."""

import contextlib
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Annotated, Any, NoReturn

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr

from gatehold import totp
from gatehold.api.auth import (
    ADMIN_TOKEN,
    Admin,
    Person,
    Principal,
    SetupToken,
    StepUp,
    Viewer,
    check_header,
    delete_cookie,
    is_stepped_up,
    problem,
    set_cookie,
)
from gatehold.api.passkeys import Passkeys, RejectedError
from gatehold.config import Settings
from gatehold.look import Look
from gatehold.store.accounts import (
    Accounts,
    ConflictError,
    LockedError,
    ThrottledError,
    normalize,
)
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import LoginSession, Role, User, now
from gatehold.store.store import Store
from gatehold.store.vault import NoKeyError, WrongKeyError

log = structlog.get_logger(__name__)

auth = APIRouter(prefix="/auth")
users = APIRouter(prefix="/users")
look = APIRouter(prefix="/look")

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
Code = Annotated[SecretStr, Field(max_length=40)]
Credential = dict[str, Any]


def _accounts(request: Request) -> Accounts:
    accounts: Accounts = request.app.state.store.accounts
    return accounts


def _passkeys(request: Request) -> Passkeys:
    passkeys: Passkeys = request.app.state.passkeys
    return passkeys


Stored = Annotated[Accounts, Depends(_accounts)]
Keys = Annotated[Passkeys, Depends(_passkeys)]


def _address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class AuthState(BaseModel):
    setup_needed: bool
    passkeys_possible: bool


class Me(BaseModel):
    id: str | None
    email: str | None
    role: Role
    has_password: bool = False
    second_factor: bool = False
    """A passkey or an authenticator app. Accounts with a password can do nothing else without."""
    totp: bool = False
    """Whether an authenticator app is set up."""
    stepped_up_until: datetime | None = None
    """Until then, changes that need step-up go through without asking."""
    recovery_codes_left: int = 0


class Setup(BaseModel):
    token: SecretStr
    """From the setup link in the server's log."""
    email: Email
    password: NewPassword
    time_zone: Annotated[str, Field(max_length=64)] | None = None
    """Of the browser, for the time of the daily report."""


class SetupLink(BaseModel):
    url: str
    expires_in_minutes: int


class Login(BaseModel):
    email: Annotated[str, Field(max_length=254)]
    password: Password
    code: Code | None = None
    """From the authenticator app, or a recovery code. Needed once the account has a second
    factor."""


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


class CodeGiven(BaseModel):
    code: Code


class PasskeyView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    created_at: datetime
    used_at: datetime | None


class AddedPasskey(PasskeyView):
    recovery_codes: list[str] = []
    """Only with the first second factor, and shown only here."""


class TotpStart(BaseModel):
    secret: str
    """For typing into the app, where the QR code cannot be read."""
    uri: str
    """For the QR code."""


class RecoveryCodes(BaseModel):
    recovery_codes: list[str]
    """Each works once, instead of a second factor. Shown only here."""


class UserView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: Role
    active: bool
    created_at: datetime
    invite_expires: datetime | None
    """Set while an invitation is waiting to be accepted."""
    locked_until: datetime | None = None
    """After too many wrong passwords or codes."""


class NewUser(BaseModel):
    email: Email
    role: Role


class UserChange(BaseModel):
    role: Role | None = None
    active: bool | None = None


class Invited(BaseModel):
    user: UserView
    invite_code: str
    """Shown only here. Whoever has it can set the account's password. Works for 24 hours."""


def _conflict(error: ConflictError) -> NoReturn:
    raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


def _throttled() -> NoReturn:
    raise HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts. Wait a few minutes."
    ) from None


def _no_key() -> NoReturn:
    raise HTTPException(
        status.HTTP_409_CONFLICT,
        "Gatehold cannot keep the authenticator's secret: this computer has no keyring, and "
        "GATEHOLD_ENCRYPTION_KEY is not set. Use a passkey instead.",
    ) from None


def _enter(
    request: Request,
    response: Response,
    accounts: Accounts,
    user: User,
    method: str,
    *,
    stepped_up: bool = False,
) -> Me:
    try:
        token = accounts.log_in(user, method, stepped_up=stepped_up)
    except ConflictError as error:
        _conflict(error)
    set_cookie(request, response, token)
    login = LoginSession(
        token_hash="", user_id=user.id, stepped_up_at=now() if stepped_up else None
    )
    return _me(request, accounts, user, login)


def _me(request: Request, accounts: Accounts, user: User, login: LoginSession | None) -> Me:
    settings: Settings = request.app.state.settings
    until = None
    if login is not None and login.stepped_up_at is not None and is_stepped_up(request, login):
        until = login.stepped_up_at + timedelta(minutes=settings.step_up_minutes)
    return Me(
        id=user.id,
        email=user.email,
        role=user.role,
        has_password=user.password_hash is not None,
        second_factor=accounts.has_second_factor(user),
        totp=user.totp_confirmed_at is not None,
        stepped_up_until=until,
        recovery_codes_left=accounts.recovery_codes_left(user),
    )


def _confirmed(request: Request, principal: Principal, accounts: Accounts) -> None:
    """For changes to how one logs in. Before the first second factor, a recent login is enough:
    there is nothing else to prove it with."""
    login, user = principal.login, principal.user
    assert login and user  # noqa: S101 (a person has both)
    if is_stepped_up(request, login):
        return
    if not accounts.has_second_factor(user) and login.created_at > now() - RECENT:
        return
    if accounts.has_second_factor(user):
        raise problem(status.HTTP_403_FORBIDDEN, "Confirm that it is you first.", "step_up")
    raise HTTPException(status.HTTP_403_FORBIDDEN, "Log in again first.")


# --- Logging in. These are the only endpoints for which nobody has to be logged in.


@auth.get("/state")
def state(accounts: Stored, passkeys: Keys) -> AuthState:
    return AuthState(setup_needed=not accounts.exist(), passkeys_possible=passkeys.possible)


@auth.post("/setup-token")
def new_setup_link(principal: Admin, accounts: Stored, request: Request) -> SetupLink:
    """A new setup link, for when the one in the log has expired. Only with the administrator
    token, and only before setup."""
    if principal.actor != ADMIN_TOKEN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only with the administrator token.")
    if accounts.exist():
        raise HTTPException(status.HTTP_409_CONFLICT, "Gatehold is already set up.")
    return setup_link(request)


def setup_link(request: Request) -> SetupLink:
    settings: Settings = request.app.state.settings
    setup: SetupToken = request.app.state.setup_token
    # After "#", so that the token is never sent to any server, nor kept in a log.
    return SetupLink(
        url=f"{settings.console_origin}/setup#token={setup.new()}", expires_in_minutes=30
    )


@auth.post("/setup", dependencies=[Depends(check_header)])
def set_up(setup: Setup, accounts: Stored, request: Request, response: Response) -> Me:
    """Create the first administrator, who then adds a passkey or an authenticator app."""
    tokens: SetupToken = request.app.state.setup_token
    if not tokens.check(setup.token.get_secret_value().strip()):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "This setup link is not valid, or not any more. It works once, for 30 minutes.",
        )
    try:
        user = accounts.set_up(setup.email, setup.password.get_secret_value())
    except ConflictError as error:
        _conflict(error)
    except ThrottledError:
        _throttled()
    tokens.used()
    if setup.time_zone:
        store: Store = request.app.state.store
        with contextlib.suppress(ValueError):  # an unknown one: it can be chosen later
            plan = replace(store.options.daily_report, time_zone=setup.time_zone)
            store.options.set_daily_report(plan, actor=user.email)
    return _enter(request, response, accounts, user, "setup")


def _second_factor(user: User, passkey: bool) -> HTTPException:
    """Asks for what the person has set up, and not for anything else."""
    if passkey and user.totp_confirmed_at:
        message, needs = "Enter the code from your app, or use your passkey.", "passkey_or_code"
    elif passkey:
        message, needs = "Confirm with your passkey.", "passkey"
    elif user.totp_confirmed_at:
        message, needs = "Enter the code from your authenticator app.", "code"
    else:
        message = "Passkeys do not work at this address. Enter one of your recovery codes."
        needs = "recovery_code"
    return problem(status.HTTP_401_UNAUTHORIZED, message, needs)


@auth.post("/login", dependencies=[Depends(check_header)])
def log_in(
    login: Login, accounts: Stored, passkeys: Keys, request: Request, response: Response
) -> Me:
    address = _address(request)
    try:
        user = accounts.check_password(login.email, login.password.get_secret_value(), address)
        if user is None:
            # Without the address, in which people sometimes type their password.
            log.warning("login_failed", method="password")
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "The address or the password is not right."
            )
        if not accounts.has_second_factor(user):
            accounts.succeeded(user, address)
            return _enter(request, response, accounts, user, "password")
        if login.code is None:
            # The password was right. Codes are counted when they are tried.
            accounts.not_a_failure(address)
            raise _second_factor(user, passkeys.possible and bool(accounts.passkeys(user.id)))
        if not accounts.check_code(user, login.code.get_secret_value(), address):
            log.warning("login_failed", method="code")
            raise problem(status.HTTP_401_UNAUTHORIZED, "This code is not right.", "code")
    except (ThrottledError, LockedError):
        log.warning("login_throttled")
        _throttled()
    except WrongKeyError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Gatehold cannot read authenticator secrets: its encryption key changed. Use a "
            "passkey or a recovery code.",
        ) from None
    accounts.succeeded(user, address)
    return _enter(request, response, accounts, user, "password and code", stepped_up=True)


@auth.post("/accept-invite", dependencies=[Depends(check_header)])
def accept_invite(
    acceptance: Acceptance, accounts: Stored, request: Request, response: Response
) -> Me:
    """Set a password with the code from an administrator. A second factor comes next."""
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
    return _enter(request, response, accounts, user, "passkey", stepped_up=True)


# --- One's own account


@auth.get("/me")
def me(principal: Viewer, accounts: Stored, request: Request) -> Me:
    if principal.user is None:
        return Me(id=None, email=None, role=principal.role)
    return _me(request, accounts, principal.user, principal.login)


@auth.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def log_out(principal: Person, accounts: Stored, response: Response) -> None:
    if principal.login:
        accounts.log_out(principal.login)
    delete_cookie(response)


@auth.post("/logout-everywhere", status_code=status.HTTP_204_NO_CONTENT)
def log_out_everywhere(principal: Person, accounts: Stored, response: Response) -> None:
    """Ends every login of this account, this one included."""
    assert principal.user  # noqa: S101
    accounts.log_out_everywhere(principal.user)
    delete_cookie(response)


@auth.post("/step-up", status_code=status.HTTP_204_NO_CONTENT)
def step_up(given: CodeGiven, principal: Person, accounts: Stored, request: Request) -> None:
    """Prove again who one is, with a code from the authenticator app."""
    user, login = principal.user, principal.login
    assert user and login  # noqa: S101
    if user.totp_confirmed_at is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "You have no authenticator app. Use your passkey."
        )
    address = _address(request)
    try:
        accounts.begin_code(user, address)
        right = accounts.check_code(user, given.code.get_secret_value(), address, recovery=False)
    except (ThrottledError, LockedError):
        _throttled()
    except WrongKeyError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Gatehold cannot read your authenticator's secret."
        ) from None
    if not right:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This code is not right.")
    accounts.succeeded(user, address)
    accounts.step_up(login)


@auth.post("/step-up/options")
def step_up_options(principal: Person, passkeys: Keys) -> dict[str, Any]:
    """For ``navigator.credentials.get``, to prove again who one is with a passkey."""
    assert principal.user  # noqa: S101
    try:
        return passkeys.login_options(principal.user)
    except ConflictError as error:
        _conflict(error)


@auth.post("/step-up/passkey", status_code=status.HTTP_204_NO_CONTENT)
def step_up_passkey(
    login: PasskeyLogin, principal: Person, accounts: Stored, passkeys: Keys
) -> None:
    assert principal.user and principal.login  # noqa: S101
    try:
        passkeys.log_in(login.credential, principal.user)
    except ConflictError as error:
        _conflict(error)
    except RejectedError:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This passkey was not accepted.") from None
    accounts.step_up(principal.login)


@auth.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    change: PasswordChange, principal: Person, accounts: Stored, request: Request
) -> None:
    """Also logs out everywhere else."""
    user, login = principal.user, principal.login
    assert user and login  # noqa: S101 (a person has both)
    try:
        if user.password_hash is None:
            _confirmed(request, principal, accounts)
        else:
            current = change.current_password
            right = current and accounts.check_password(
                user.email, current.get_secret_value(), _address(request)
            )
            if not right:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "The current password is not right.")
        accounts.set_password(user, change.new_password.get_secret_value(), keep=login.token_hash)
    except (ThrottledError, LockedError):
        _throttled()


@auth.post("/totp")
def start_totp(principal: Person, accounts: Stored, request: Request) -> TotpStart:
    """Set up an authenticator app. It counts once a code from it was entered."""
    assert principal.user  # noqa: S101
    _confirmed(request, principal, accounts)
    try:
        secret = accounts.start_totp(principal.user)
    except ConflictError as error:
        _conflict(error)
    except NoKeyError:
        _no_key()
    return TotpStart(secret=secret, uri=totp.uri(secret, principal.user.email))


@auth.post("/totp/confirm")
def confirm_totp(given: CodeGiven, principal: Person, accounts: Stored) -> RecoveryCodes:
    """Returns recovery codes if this is the first second factor."""
    assert principal.user and principal.login  # noqa: S101
    try:
        codes = accounts.confirm_totp(principal.user, given.code.get_secret_value())
    except ConflictError as error:
        _conflict(error)
    except WrongKeyError:
        _no_key()
    if codes is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This code is not right.")
    accounts.step_up(principal.login)
    return RecoveryCodes(recovery_codes=codes)


@auth.delete("/totp", status_code=status.HTTP_204_NO_CONTENT, dependencies=[StepUp])
def remove_totp(principal: Person, accounts: Stored) -> None:
    assert principal.user  # noqa: S101
    try:
        accounts.remove_totp(principal.user)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ConflictError as error:
        _conflict(error)


@auth.post("/recovery-codes", dependencies=[StepUp])
def new_recovery_codes(principal: Person, accounts: Stored) -> RecoveryCodes:
    """Replaces the earlier ones."""
    assert principal.user  # noqa: S101
    if not accounts.has_second_factor(principal.user):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Add a passkey or an authenticator app first."
        )
    return RecoveryCodes(recovery_codes=accounts.new_recovery_codes(principal.user))


@auth.get("/passkeys")
def list_passkeys(principal: Person, accounts: Stored) -> list[PasskeyView]:
    assert principal.user  # noqa: S101
    return [PasskeyView.model_validate(key) for key in accounts.passkeys(principal.user.id)]


@auth.post("/passkeys/options")
def passkey_options(
    principal: Person, accounts: Stored, passkeys: Keys, request: Request
) -> dict[str, Any]:
    """For ``navigator.credentials.create``."""
    assert principal.user  # noqa: S101
    _confirmed(request, principal, accounts)
    try:
        return passkeys.registration_options(principal.user)
    except ConflictError as error:
        _conflict(error)


@auth.post("/passkeys", status_code=status.HTTP_201_CREATED)
def add_passkey(
    new: NewPasskey, principal: Person, accounts: Stored, passkeys: Keys, request: Request
) -> AddedPasskey:
    """Returns recovery codes if this is the first second factor."""
    assert principal.user and principal.login  # noqa: S101
    _confirmed(request, principal, accounts)
    try:
        added = passkeys.register(principal.user, new.name, new.credential)
    except ConflictError as error:
        _conflict(error)
    except RejectedError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "This passkey was not accepted."
        ) from None
    codes = accounts.first_recovery_codes(principal.user)
    accounts.step_up(principal.login)
    return AddedPasskey.model_validate(
        {**PasskeyView.model_validate(added).model_dump(), "recovery_codes": codes}
    )


@auth.delete("/passkeys/{passkey_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_passkey(passkey_id: str, principal: Person, accounts: Stored, request: Request) -> None:
    assert principal.user  # noqa: S101
    _confirmed(request, principal, accounts)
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


@users.post("", status_code=status.HTTP_201_CREATED, dependencies=[StepUp])
def create_user(new: NewUser, principal: Admin, accounts: Stored) -> Invited:
    """Invite someone. Give them the code over a channel that you trust."""
    try:
        user, code = accounts.create(new.email, new.role, actor=principal.actor)
    except ConflictError as error:
        _conflict(error)
    return Invited(user=UserView.model_validate(user), invite_code=code)


@users.patch("/{user_id}", dependencies=[StepUp])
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


@users.post("/{user_id}/invite", dependencies=[StepUp])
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


class LookView(BaseModel):
    mine: Look | None
    """What this person chose. Missing if they chose nothing."""
    default: Look


def _look(request: Request, principal: Principal) -> LookView:
    store: Store = request.app.state.store
    user = store.accounts.get(principal.user.id) if principal.user else None
    return LookView(mine=Look.loads(user.look) if user else None, default=store.options.look)


@look.get("")
def get_look(principal: Viewer, request: Request) -> LookView:
    """How the console looks for whoever asks."""
    return _look(request, principal)


@look.put("")
def set_look(wanted: Look, principal: Person, accounts: Stored, request: Request) -> LookView:
    assert principal.user  # noqa: S101
    accounts.set_look(principal.user.id, wanted)
    return _look(request, principal)


@look.delete("")
def forget_look(principal: Person, accounts: Stored, request: Request) -> LookView:
    """Back to the look that everyone gets."""
    assert principal.user  # noqa: S101
    accounts.set_look(principal.user.id, None)
    return _look(request, principal)


@look.put("/default")
def set_default_look(wanted: Look, principal: Admin, request: Request) -> LookView:
    """For everyone who chose nothing else."""
    store: Store = request.app.state.store
    store.options.set_look(wanted, actor=principal.actor)
    return _look(request, principal)
