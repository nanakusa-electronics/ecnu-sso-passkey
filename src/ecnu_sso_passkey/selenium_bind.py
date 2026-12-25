"""ECNU registration with an authenticated browser or an existing passkey."""

import contextlib
import json
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Optional
from urllib.parse import urlsplit

import requests

from ._sso_api import PageMetadata, expect_mapping, finish_url, require_success
from ._webauthn import create_registration_response
from .config import SSOConfig
from .errors import SeleniumBindingError, SSORequestError
from .keystore import PasskeyKeystore

LOGGER = logging.getLogger(__name__)

if TYPE_CHECKING:
    from selenium.webdriver.remote.webdriver import WebDriver


class _Registration:
    def _register(self, session, target, page, username, device_name):
        account_url = self.config.base_url + "/account"
        stage = "preparing registration"
        try:
            name = device_name or "ECNU-PASSKEY"
            stage = "requesting registration options"
            LOGGER.info("Authenticated; requesting passkey registration options.")
            data = _get_json(
                session,
                "POST",
                self.config.base_url + "/webauthn/register",
                data={
                    "username": username,
                    "displayName": page.text("ps-displayname") or username,
                    "credentialNickname": name,
                    "requireResidentKey": "false",
                    "sessionToken": "null",
                },
                headers={
                    "X-CSRF-TOKEN": "csrfToken",
                    "Origin": self.config.origin,
                    "Referer": account_url,
                },
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
                allow_redirects=False,
            )
            require_success(data, "start registration")
            request = expect_mapping(data.get("request"), "registration request")
            options = expect_mapping(
                request.get("publicKeyCredentialCreationOptions"),
                "registration options",
            )
            request_id = request.get("requestId")
            if not isinstance(request_id, str) or not request_id:
                raise SeleniumBindingError("Missing registration request ID")
            finish = finish_url(self.config.base_url, data.get("actions"))
            stage = "checking authenticator requirements and generating the key"
            credential, metadata = create_registration_response(
                options, self.config.origin
            )
            keystore = PasskeyKeystore(
                username=username,
                device_name=name,
                base_url=self.config.base_url,
                **metadata,
            )
            # Save before submission, so a lost response never loses a bound private key.
            # Exclusive creation prevents overwriting an existing credential.
            stage = "saving the private key"
            keystore.dump_new(target)
            stage = "submitting passkey registration"
            LOGGER.info("Private key saved; submitting passkey registration.")
            result = _get_json(
                session,
                "POST",
                finish,
                data=json.dumps(
                    {
                        "requestId": request_id,
                        "credential": credential,
                        "sessionToken": request.get("sessionToken")
                        or data.get("sessionToken"),
                    }
                ),
                headers={
                    "X-CSRF-TOKEN": "csrfToken",
                    "Content-Type": "text/plain;charset=UTF-8",
                    "Origin": self.config.origin,
                    "Referer": account_url,
                },
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
                allow_redirects=False,
            )
            require_success(result, "finish registration")
            if (
                not result.get("registration")
                or result.get("attestationTrusted") is not True
            ):
                raise SeleniumBindingError(
                    "ECNU did not confirm a trusted registration"
                )
            return keystore
        except (SSORequestError, SeleniumBindingError):
            if target.exists():
                LOGGER.warning(
                    "The private key was saved, but registration is unconfirmed. "
                    "Keep it and check the ECNU passkey list before retrying."
                )
            raise
        except Exception as exc:
            raise SeleniumBindingError(
                f"ECNU binding failed while {stage} ({type(exc).__name__})"
            ) from exc


class SeleniumBinder(_Registration):
    def __init__(self, config=None, browser="chrome", timeout=600, driver_factory=None):
        self.config = config or SSOConfig()
        self.browser = browser.lower()
        self.timeout = timeout
        self.driver_factory = driver_factory

    def bind(self, keystore_path, device_name=None):
        target = Path(keystore_path)
        if target.exists():
            raise SeleniumBindingError("Keystore already exists; choose a new file")
        # Verify the destination before creating any remote credential.
        target.parent.mkdir(parents=True, exist_ok=True)
        selenium = _load_selenium()
        driver = (
            self.driver_factory()
            if self.driver_factory
            else _create_driver(
                selenium,
                self.browser,
            )
        )
        session = requests.Session()
        session.headers.update({"User-Agent": self.config.user_agent})
        stage = "waiting for the ECNU account page"
        try:
            account_url = self.config.base_url + "/account"
            LOGGER.info(
                "Complete ECNU login in the browser to bind a software passkey."
            )
            driver.get(account_url)

            username = _wait_for_account(
                driver, self.config, selenium["WebDriverWait"](driver, self.timeout)
            )
            page = PageMetadata(driver.page_source)
            _sync_cookies_to_session(driver, session, self.config)
            return self._register(session, target, page, username, device_name)
        except (SSORequestError, SeleniumBindingError):
            raise
        except Exception as exc:
            raise SeleniumBindingError(
                f"ECNU binding failed while {stage} ({type(exc).__name__})"
            ) from exc
        finally:
            session.close()
            try:
                driver.quit()
            except Exception:
                LOGGER.debug("Could not close the binding browser.")


class HttpBinder(_Registration):
    """Register another passkey after authenticating with the source key."""

    def __init__(self, client):
        self.client = client
        self.config = client.config

    def bind(self, keystore_path, device_name=None):
        target = Path(keystore_path)
        if target.exists():
            raise SSORequestError("Keystore already exists; choose a new file")
        target.parent.mkdir(parents=True, exist_ok=True)
        self.client.login()
        try:
            response = self.client.session.get(
                self.config.base_url + "/account",
                allow_redirects=False,
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
            )
        except requests.RequestException as exc:
            raise SSORequestError("Account verification failed") from exc
        if response.status_code != 200:
            raise SSORequestError("Account access requires interactive login")
        page = PageMetadata(response.text)
        username = page.text("ps-username")
        if not username or username != self.client.keystore.username:
            raise SSORequestError("Authenticated account does not match source key")
        return self._register(self.client.session, target, page, username, device_name)


def _wait_for_account(driver, config, wait):
    origin = urlsplit(config.base_url)
    returned_to_account = False

    def authenticated(browser):
        nonlocal returned_to_account
        current = urlsplit(browser.current_url)
        # ECNU may land on its separate personal-center host after login.
        # Navigate once, preserving the existing authenticated browser session.
        if (
            not returned_to_account
            and config.base_url == "https://sso.ecnu.edu.cn"
            and current.scheme == "https"
            and current.netloc == "sso-self.ecnu.edu.cn"
            and (
                current.path == "/cas-success"
                or current.path.startswith("/cas-success/")
            )
        ):
            returned_to_account = True
            LOGGER.info("Personal center detected; opening ECNU passkey management.")
            browser.get(config.base_url + "/account")
            return False
        if (current.scheme, current.netloc) != (
            origin.scheme,
            origin.netloc,
        ) or current.path.rstrip("/") != "/account":
            return False
        return PageMetadata(browser.page_source).text("ps-username")

    return wait.until(authenticated)


def open_interactive_browser(browser="chrome", timeout=600):
    """Return the authenticated browser; its caller owns driver.quit()."""
    config = SSOConfig()
    selenium = _load_selenium()
    driver = _create_driver(selenium, browser.lower())
    try:
        driver.get(config.base_url + "/account")
        _wait_for_account(driver, config, selenium["WebDriverWait"](driver, timeout))
        return driver
    except BaseException as exc:
        with contextlib.suppress(Exception):
            driver.quit()
        if not isinstance(exc, Exception):
            raise
        raise SeleniumBindingError("网页登录未完成，窗口已关闭或等待超时") from None


def open_logged_in_browser(session, config, browser="chrome", timeout=30):
    selenium = _load_selenium()
    driver = _create_driver(selenium, browser.lower())
    try:
        driver.get(config.base_url + "/account")
        for cookie in session.cookies:
            host = urlsplit(config.base_url).hostname
            domain = cookie.domain.lstrip(".")
            if not domain or not (host == domain or host.endswith("." + domain)):
                continue
            payload = {
                "name": cookie.name,
                "value": cookie.value,
                "path": cookie.path or "/",
                "secure": cookie.secure,
            }
            if cookie.domain_specified:
                payload["domain"] = cookie.domain
            if cookie.expires is not None:
                payload["expiry"] = cookie.expires
            driver.add_cookie(payload)
        driver.get(config.base_url + "/account")
        selenium["WebDriverWait"](driver, timeout).until(
            lambda d: PageMetadata(d.page_source).text("ps-username")
        )
        return driver
    except Exception:
        driver.quit()
        raise SeleniumBindingError("Could not open an authenticated ECNU browser")


def _load_selenium() -> Dict[str, Any]:
    try:
        from selenium import webdriver
        from selenium.webdriver.support.wait import WebDriverWait
    except ImportError as exc:
        raise SeleniumBindingError(
            "Selenium support is not installed. Install with "
            "`pip install 'ecnu-sso-passkey[selenium]'`.",
        ) from exc
    return {
        "webdriver": webdriver,
        "WebDriverWait": WebDriverWait,
    }


def _create_driver(selenium: Dict[str, Any], browser: str) -> "WebDriver":
    webdriver = selenium["webdriver"]
    if browser == "chrome":
        return _create_managed_driver(
            browser,
            constructor=lambda: webdriver.Chrome(),
        )
    if browser == "edge":
        return _create_managed_driver(
            browser,
            constructor=lambda: webdriver.Edge(),
        )
    if browser == "firefox":
        return _create_managed_driver(
            browser,
            constructor=lambda: webdriver.Firefox(),
        )
    raise SeleniumBindingError(
        "Unsupported browser '{0}'. Expected chrome, edge or firefox.".format(
            browser,
        ),
    )


def _create_managed_driver(
    browser: str,
    constructor: Callable[[], "WebDriver"],
) -> "WebDriver":
    sanitized_path, ignored_dirs = _build_sanitized_path(browser)
    if ignored_dirs:
        LOGGER.info(
            "Ignoring driver binaries in PATH so Selenium Manager can select "
            "a compatible %s driver: %s",
            browser,
            ", ".join(ignored_dirs),
        )

    try:
        with _temporary_path(sanitized_path):
            return constructor()
    except Exception as exc:
        raise SeleniumBindingError(
            "Failed to start the {0} browser driver automatically. "
            "If you use a custom driver, pass a custom driver_factory; "
            "otherwise remove stale driver binaries from PATH and retry. "
            "Original error: {1}".format(browser, exc),
        ) from exc


def _build_sanitized_path(
    browser: str, path_value: Optional[str] = None
) -> tuple[str, list[str]]:
    raw_path = path_value if path_value is not None else os.environ.get("PATH", "")
    parts = raw_path.split(os.pathsep) if raw_path else []
    driver_names = _driver_binary_names(browser)
    ignored_dirs = []
    kept_dirs = []

    for part in parts:
        if not part:
            continue
        directory = Path(part)
        if any((directory / name).is_file() for name in driver_names):
            ignored_dirs.append(part)
            continue
        kept_dirs.append(part)

    return os.pathsep.join(kept_dirs), ignored_dirs


def _driver_binary_names(browser: str) -> tuple[str, ...]:
    if browser == "chrome":
        return ("chromedriver", "chromedriver.exe")
    if browser == "edge":
        return ("msedgedriver", "msedgedriver.exe")
    if browser == "firefox":
        return ("geckodriver", "geckodriver.exe")
    return tuple()


@contextlib.contextmanager
def _temporary_path(path_value: str):
    original = os.environ.get("PATH")
    os.environ["PATH"] = path_value
    try:
        yield
    finally:
        if original is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = original


def _sync_cookies_to_session(driver, session, config):
    host = urlsplit(config.base_url).hostname
    for cookie in driver.get_cookies():
        domain = cookie.get("domain", host)
        if not (host == domain.lstrip(".") or host.endswith("." + domain.lstrip("."))):
            continue
        session.cookies.set(
            cookie["name"],
            cookie["value"],
            domain=domain,
            path=cookie.get("path", "/"),
            secure=cookie.get("secure", True),
            expires=cookie.get("expiry"),
        )


def _get_json(session, method, url, **kwargs):
    try:
        response = session.request(method, url, **kwargs)
        if not 200 <= response.status_code < 300:
            raise SSORequestError(
                "ECNU registration request failed with HTTP {}".format(
                    response.status_code,
                )
            )
        return expect_mapping(response.json(), "registration response")
    except requests.RequestException as exc:
        raise SSORequestError("ECNU registration request failed") from exc
    except ValueError as exc:
        raise SSORequestError("ECNU registration returned invalid JSON") from exc
