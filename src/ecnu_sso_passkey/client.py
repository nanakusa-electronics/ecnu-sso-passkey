"""HTTP client for ECNU's WebAuthn and CAS login flow."""

import json
from typing import Optional
from urllib.parse import urlsplit

import requests

from ._sso_api import (
    account_username,
    execution_value,
    expect_mapping,
    finish_url,
    require_success,
)
from ._transport_crypto import RequestEnvelope, public_key_from_script
from ._webauthn import create_authentication_response
from .config import SSOConfig
from .errors import SSORequestError
from .keystore import PasskeyKeystore


class SSOClient:
    def __init__(
        self,
        keystore: PasskeyKeystore,
        config: Optional[SSOConfig] = None,
        session: Optional[requests.Session] = None,
    ):
        self.keystore = keystore
        self.config = config or SSOConfig(base_url=keystore.base_url)
        if self.config.base_url != keystore.base_url:
            raise SSORequestError(
                "A credential cannot be moved to a different SSO origin"
            )
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", self.config.user_agent)

    def _url(self, path):
        return self.config.base_url + path

    def is_logged_in(self):
        response = self._request("GET", self._url("/account"), allow_redirects=False)
        if response.status_code in (301, 302, 303, 307, 308, 401, 403):
            return False
        self._raise_for_status(response, "check session")
        return account_username(response.text) == self.keystore.username

    def login(self):
        page = self._request("GET", self._url("/login"))
        self._raise_for_status(page, "fetch login page")
        execution = execution_value(page.text)
        script = self._request(
            "GET", self._url("/public/webauthJs/webauthn.js?v=2.0.1")
        )
        self._raise_for_status(script, "fetch WebAuthn transport key")
        envelope = RequestEnvelope(public_key_from_script(script.text))
        start = self._request(
            "POST",
            self._url("/webauthn/authenticate"),
            data=envelope.encrypt({"username": self.keystore.username}),
            headers={
                "Content-Type": "application/json",
                "X-CSRF-TOKEN": "csrfToken",
                "hasCrypto": "true",
                "privateKey": envelope.wrapped_key,
                "Origin": self.config.origin,
                "Referer": self._url("/login"),
            },
            allow_redirects=False,
        )
        self._raise_for_status(start, "start authentication")
        data = require_success(envelope.decode(start.text), "start authentication")
        request = expect_mapping(data.get("request"), "authentication request")
        options = expect_mapping(
            request.get("publicKeyCredentialRequestOptions"),
            "authentication options",
        )
        if options.get("rpId") != self.keystore.rp_id:
            raise SSORequestError(
                "Authentication RP ID does not match the stored credential"
            )
        request_id = request.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            raise SSORequestError("Missing authentication request ID")
        finish = finish_url(self.config.base_url, data.get("actions"))
        credential, sign_count = create_authentication_response(
            request_options=options,
            origin=self.config.origin,
            credential_id_b64=self.keystore.credential_id,
            alg=self.keystore.alg,
            private_key_pem=self.keystore.private_key_pem,
            sign_count=self.keystore.sign_count,
            user_handle_b64=self.keystore.user_id,
        )
        # Reserve the counter before sending: the server may accept a request
        # even when its response is lost. The CLI persists it in finally.
        self.keystore.sign_count = sign_count
        response = self._request(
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
                "Referer": self._url("/login"),
            },
            allow_redirects=False,
        )
        self._raise_for_status(response, "finish authentication")
        result = require_success(self._response_json(response), "finish authentication")
        token = result.get("sessionToken")
        if not result.get("registrations") or not isinstance(token, str) or not token:
            raise SSORequestError("Authentication did not return a login token")
        response = self._request(
            "POST",
            self._url("/login"),
            data={
                "username": self.keystore.username,
                "token": token,
                "_eventId": "validateWebAuthn",
                "execution": execution,
                "geolocation": "",
            },
            headers={"Origin": self.config.origin, "Referer": self._url("/login")},
            allow_redirects=True,
        )
        self._raise_for_status(response, "complete CAS login")
        if not self.is_logged_in():
            raise SSORequestError("ECNU did not establish the expected account session")

    def logout(self):
        response = self._request("GET", self._url("/logout"))
        self._raise_for_status(response, "logout")
        if self.is_logged_in():
            raise SSORequestError("ECNU session remains active after logout")

    def ensure_logged_in(self):
        if not self.is_logged_in():
            self.login()

    def get_service(self, service_url, allow_redirects=True, **kwargs):
        """Visit an application's CAS entry URL using the authenticated session."""
        if urlsplit(service_url).scheme != "https":
            raise SSORequestError("Service URL must use HTTPS")
        self.ensure_logged_in()
        response = self._request(
            "GET", service_url, allow_redirects=allow_redirects, **kwargs
        )
        if not (not allow_redirects and 300 <= response.status_code < 400):
            self._raise_for_status(response, "service GET")
        return response

    def _request(self, method, url, **kwargs):
        kwargs.setdefault("timeout", self.config.timeout)
        kwargs.setdefault("verify", self.config.verify_tls)
        try:
            return self.session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            # Exception strings can include redirect URLs containing CAS tickets.
            raise SSORequestError("ECNU HTTP request failed") from exc

    @staticmethod
    def _raise_for_status(response, action):
        if not 200 <= response.status_code < 300:
            raise SSORequestError(
                "{} failed with HTTP {}".format(action, response.status_code)
            )

    @staticmethod
    def _response_json(response):
        try:
            return expect_mapping(response.json(), "ECNU response")
        except ValueError as exc:
            raise SSORequestError("ECNU returned invalid JSON") from exc
