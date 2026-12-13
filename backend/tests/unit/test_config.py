import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from gatehold.config import Settings


def test_defaults_are_loopback_only() -> None:
    settings = Settings()
    assert settings.host == "127.0.0.1"
    assert settings.data_dir == Path("~/.gatehold/data").expanduser().resolve()


def test_precedence_is_argument_then_environment_then_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.toml"
    config.write_text('port = 1001\nlog_level = "error"\n')
    monkeypatch.setenv("GATEHOLD_CONFIG", str(config))
    assert Settings().port == 1001
    monkeypatch.setenv("GATEHOLD_PORT", "1002")
    assert Settings().port == 1002
    assert Settings(port=1003).port == 1003
    assert Settings().log_level == "error"


def test_missing_explicit_config_file_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEHOLD_CONFIG", "/nonexistent.toml")
    with pytest.raises(FileNotFoundError):
        Settings()


def test_misspelled_key_in_config_file_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.toml"
    config.write_text('tls_crt = "cert.pem"\n')
    monkeypatch.setenv("GATEHOLD_CONFIG", str(config))
    with pytest.raises(ValidationError, match="tls_crt"):
        Settings()


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "gatehold.internal"])  # noqa: S104
def test_public_bind_is_never_without_tls_by_accident(host: str) -> None:
    settings = Settings(host=host)
    assert settings.self_signed
    assert settings.local_url.startswith("https://")
    assert Settings(host=host, allow_insecure_bind=True).tls_cert is None
    own = Settings(host=host, tls_cert=Path("cert.pem"), tls_key=Path("key.pem"))
    assert not own.self_signed


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1"])
def test_loopback_bind_needs_no_tls(host: str) -> None:
    assert Settings(host=host).tls_cert is None


def test_tls_settings_come_in_pairs() -> None:
    with pytest.raises(ValidationError, match="together"):
        Settings(tls_cert=Path("cert.pem"))


def test_ingest_token_is_created_once_and_private(settings: Settings) -> None:
    token = settings.load_ingest_token()
    assert len(token) >= 32
    assert settings.load_ingest_token() == token
    assert stat.S_IMODE((settings.data_dir / "ingest.token").stat().st_mode) == 0o600


def test_blank_ingest_token_counts_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEHOLD_INGEST_TOKEN", "")
    assert Settings().ingest_token is None
