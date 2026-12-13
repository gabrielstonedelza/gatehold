import ssl
import stat
from datetime import timedelta
from pathlib import Path

import httpx2
import pytest

from gatehold import certificate
from gatehold.certificate import ensure_certificate
from gatehold.config import Settings
from tests.unit.receivers import Certificate, http_receiver


def test_clients_can_trust_it_and_only_it(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, host="0.0.0.0")  # noqa: S104
    settings.ssl_context()  # before the server has ever started
    assert settings.tls_cert
    assert settings.tls_key
    ensure_certificate(settings.tls_cert, settings.tls_key, [settings.host, "gatehold.internal"])
    assert stat.S_IMODE(settings.tls_key.stat().st_mode) == 0o600

    both = tmp_path / "both.pem"
    both.write_bytes(settings.tls_key.read_bytes() + settings.tls_cert.read_bytes())
    with http_receiver(Certificate(both, "")) as server:
        wrapper = Settings(data_dir=tmp_path / "other", server_certificate=settings.tls_cert)
        for trusting in (settings, wrapper):
            assert httpx2.post(server.url, content=b"", verify=trusting.ssl_context()).is_success
        with pytest.raises(httpx2.ConnectError):
            httpx2.post(server.url, content=b"", verify=ssl.create_default_context())


def test_it_is_kept_until_it_no_longer_fits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = tmp_path / "server.crt", tmp_path / "server.key"
    first = ensure_certificate(*files, ["0.0.0.0", "a.internal", "192.168.1.5"])  # noqa: S104
    assert ensure_certificate(*files, ["192.168.1.5", "a.internal"]) == first
    second = ensure_certificate(*files, ["b.internal"])
    assert second != first
    monkeypatch.setattr(certificate, "RENEW", timedelta(days=398))
    third = ensure_certificate(*files, ["b.internal"])
    assert third != second
    files[0].write_text("nonsense")
    assert ensure_certificate(*files, ["b.internal"]) != third
