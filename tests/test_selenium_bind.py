import json

import pytest
import requests

from ecnu_sso_passkey import PasskeyKeystore, SeleniumBinder, SSOConfig, SSORequestError
from ecnu_sso_passkey import selenium_bind as module

from .helpers import sample_creation_options


class FakeResponse:
    status_code = 200

    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


class FakeSession:
    def __init__(self, target, trusted=True):
        self.headers = {}
        self.cookies = requests.cookies.RequestsCookieJar()
        self.target = target
        self.trusted = trusted
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if url.endswith("/register"):
            return FakeResponse(
                {
                    "success": True,
                    "request": {
                        "requestId": "r1",
                        "publicKeyCredentialCreationOptions": sample_creation_options(),
                    },
                    "actions": {"finish": "/webauthn/register/finish"},
                }
            )
        # The private key must already be on disk when registration is submitted.
        saved = PasskeyKeystore.load(self.target)
        assert saved.credential_id == json.loads(kwargs["data"])["credential"]["id"]
        return FakeResponse(
            {
                "success": self.trusted,
                "registration": {},
                "attestationTrusted": self.trusted,
            }
            if not self.trusted
            else {
                "success": True,
                "registration": {"credential": "ok"},
                "attestationTrusted": True,
            }
        )

    def close(self):
        pass


class FakeDriver:
    current_url = "https://sso.ecnu.edu.cn/account"
    page_source = (
        '<span id="ps-username">2025114514</span>'
        '<span id="ps-displayname">Test User</span>'
    )
    closed = False

    def get(self, url):
        self.current_url = url

    def get_cookies(self):
        return [
            {
                "name": "CASTGC",
                "value": "test",
                "domain": "sso.ecnu.edu.cn",
                "path": "/",
            }
        ]

    def quit(self):
        self.closed = True


class FakeWait:
    def __init__(self, driver, timeout):
        self.driver = driver

    def until(self, condition):
        result = condition(self.driver)
        assert result
        return result


def test_interactive_login_without_keystore(monkeypatch):
    from ecnu_sso_passkey._cli import main

    driver = FakeDriver()
    monkeypatch.setattr(module, "_load_selenium", lambda: {"WebDriverWait": FakeWait})
    monkeypatch.setattr(module, "_create_driver", lambda selenium, browser: driver)
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert main(["login", "--mode", "interactive"]) == 0
    assert driver.closed
    assert main(["login", "--mode", "interactive", "--keystore", "key"]) == 1
    assert main(["login"]) == 1


@pytest.mark.parametrize("trusted", [True, False])
def test_registration_saves_key_before_submission(monkeypatch, tmp_path, trusted):
    target = tmp_path / "test.keystore"
    driver = FakeDriver()
    session = FakeSession(target, trusted)
    monkeypatch.setattr(module, "_load_selenium", lambda: {"WebDriverWait": FakeWait})
    monkeypatch.setattr(module.requests, "Session", lambda: session)
    binder = SeleniumBinder(config=SSOConfig(), driver_factory=lambda: driver)
    if trusted:
        result = binder.bind(target, device_name="TEST")
        assert result.device_name == "TEST"
    else:
        with pytest.raises(SSORequestError):
            binder.bind(target, device_name="TEST")
    assert target.exists()
    assert driver.closed
    assert session.cookies.get("CASTGC", domain="sso.ecnu.edu.cn", path="/") == "test"
    assert session.calls[0][2]["data"]["requireResidentKey"] == "false"


def test_binding_never_overwrites_existing_keystore(tmp_path):
    target = tmp_path / "existing.keystore"
    target.write_bytes(b"existing")
    with pytest.raises(module.SeleniumBindingError, match="already exists"):
        SeleniumBinder().bind(target)
    assert target.read_bytes() == b"existing"


def test_create_driver_ignores_stale_driver_in_path(monkeypatch, tmp_path):
    stale = tmp_path / "stale"
    safe = tmp_path / "safe"
    stale.mkdir()
    safe.mkdir()
    (stale / "chromedriver").touch()
    observed = {}

    class FakeWebDriver:
        @staticmethod
        def Chrome():
            observed["path"] = module.os.environ["PATH"]
            return object()

    monkeypatch.setenv("PATH", module.os.pathsep.join([str(stale), str(safe)]))
    module._create_driver({"webdriver": FakeWebDriver}, "chrome")
    assert observed["path"] == str(safe)


@pytest.mark.parametrize("suffix", ["?service=test", "/#manage"])
def test_account_url_accepts_query_and_fragment(suffix):
    driver = FakeDriver()
    driver.current_url = "https://sso.ecnu.edu.cn/account" + suffix
    assert (
        module._wait_for_account(driver, SSOConfig(), FakeWait(driver, 1))
        == "2025114514"
    )


def test_personal_center_returns_to_account_once():
    driver = FakeDriver()
    driver.current_url = "https://sso-self.ecnu.edu.cn/cas-success/safe-center/index"

    class LandingWait:
        def until(self, condition):
            assert condition(driver) is False
            assert driver.current_url == "https://sso.ecnu.edu.cn/account"
            return condition(driver)

    assert module._wait_for_account(driver, SSOConfig(), LandingWait()) == "2025114514"


def test_account_marker_on_unrelated_origin_is_not_accepted():
    driver = FakeDriver()
    driver.current_url = "https://other.example/account"

    class UnrelatedWait:
        def until(self, condition):
            assert condition(driver) is False
            return False

    assert module._wait_for_account(driver, SSOConfig(), UnrelatedWait()) is False
