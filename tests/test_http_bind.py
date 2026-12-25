from types import SimpleNamespace

import pytest

from ecnu_sso_passkey import PasskeyKeystore, SSOClient, locked_keystore
from ecnu_sso_passkey import selenium_bind as module
from ecnu_sso_passkey._cli import main

from .helpers import make_sample_keystore
from .test_selenium_bind import FakeSession


@pytest.mark.parametrize(
    "case", ["success", "different", "redirect", "existing", "busy"]
)
def test_http_enrollment(monkeypatch, tmp_path, case):
    source = tmp_path / "original.keystore"
    target = tmp_path / "new.keystore"
    key = make_sample_keystore()
    key.dump(source)
    session = FakeSession(target)

    def account(url, **kwargs):
        assert not kwargs["allow_redirects"]
        username = "another-account" if case == "different" else key.username
        return SimpleNamespace(
            status_code=302 if case == "redirect" else 200,
            text=f'<span id="ps-username">{username}</span>',
        )

    def login(client):
        client.keystore.sign_count += 1

    session.get = account
    monkeypatch.setattr(module.requests, "Session", lambda: session)
    monkeypatch.setattr(SSOClient, "login", login)
    monkeypatch.setattr(module, "_load_selenium", lambda: pytest.fail("browser opened"))
    args = [
        "bind",
        "--from-keystore",
        str(source),
        "--keystore",
        str(target),
        "--device-name",
        "HEADLESS",
    ]
    if case == "existing":
        target.write_bytes(b"original")
    if case == "busy":
        with locked_keystore(source):
            assert main(args) == 1
    else:
        assert main(args) == (0 if case == "success" else 1)
    saved = PasskeyKeystore.load(source)
    assert saved.sign_count == key.sign_count + int(case not in ("existing", "busy"))
    if case == "success":
        new = PasskeyKeystore.load(target)
        assert new.device_name == "HEADLESS"
        assert new.username == key.username
        assert new.credential_id != key.credential_id
    else:
        assert not session.calls
        if case == "existing":
            assert target.read_bytes() == b"original"
        else:
            assert not target.exists()
