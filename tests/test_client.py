import base64
import json

import pytest
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ecnu_sso_passkey import SSOClient, SSOConfig, SSORequestError

from .helpers import make_sample_keystore, sample_request_options

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SCRIPT = (
    PRIVATE_KEY.public_key()
    .public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    .decode()
)


class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = json.dumps(json_data) if json_data is not None else text
        self._json_data = json_data

    def json(self):
        return json.loads(self.text)


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}
        self.cookies = requests.cookies.RequestsCookieJar()

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        item = self.responses.pop(0)
        return item(**kwargs) if callable(item) else item


def login_responses(keystore, options=None, finish=None):
    return [
        FakeResponse(text='<div id="login-page-flowkey">e1s1</div>'),
        FakeResponse(text=SCRIPT),
        FakeResponse(
            json_data={
                "success": True,
                "request": {
                    "requestId": "req-1",
                    "publicKeyCredentialRequestOptions": options
                    or sample_request_options(
                        keystore.credential_id,
                    ),
                },
                "actions": {"finish": "/webauthn/authenticate/finish"},
            }
        ),
        FakeResponse(
            json_data=finish
            or {
                "success": True,
                "registrations": [{"id": keystore.credential_id}],
                "sessionToken": "test-login-token",
            }
        ),
        FakeResponse(text="redirected"),
        FakeResponse(text='<div id="ps-username">{}</div>'.format(keystore.username)),
    ]


def test_login_encrypts_challenge_signs_assertion_and_completes_cas():
    keystore = make_sample_keystore()
    session = FakeSession(login_responses(keystore))
    SSOClient(keystore, session=session).login()

    assert keystore.sign_count == 1
    start = session.calls[2]["kwargs"]
    key = base64.b64decode(
        PRIVATE_KEY.decrypt(
            base64.b64decode(start["headers"]["privateKey"]),
            padding.PKCS1v15(),
        )
    )
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(base64.b64decode(start["data"])) + decryptor.finalize()
    assert json.loads(padded[: -padded[-1]]) == {"username": keystore.username}
    assert start["allow_redirects"] is False

    payload = json.loads(session.calls[3]["kwargs"]["data"])
    response = payload["credential"]["response"]

    def decode(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    auth_data = decode(response["authenticatorData"])
    client_data = decode(response["clientDataJSON"])
    assert json.loads(client_data)["origin"] == "https://sso.ecnu.edu.cn"
    digest = hashes.Hash(hashes.SHA256())
    digest.update(client_data)
    public_key = serialization.load_pem_private_key(
        keystore.private_key_pem.encode(),
        password=None,
    ).public_key()
    public_key.verify(
        decode(response["signature"]),
        auth_data + digest.finalize(),
        ec.ECDSA(hashes.SHA256()),
    )
    assert session.calls[4]["kwargs"]["data"] == {
        "username": keystore.username,
        "token": "test-login-token",
        "_eventId": "validateWebAuthn",
        "execution": "e1s1",
        "geolocation": "",
    }


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(status_code=302),
        FakeResponse(text="<html>Login</html>"),
        FakeResponse(text='<div id="ps-username">another-user</div>'),
    ],
)
def test_session_check_does_not_accept_login_page_or_wrong_user(response):
    assert not SSOClient(
        make_sample_keystore(), session=FakeSession([response])
    ).is_logged_in()


@pytest.mark.parametrize("mutation", ["uv", "rp", "credential", "finish-origin"])
def test_reject_incompatible_authentication_before_sending_signature(mutation):
    keystore = make_sample_keystore()
    options = sample_request_options(keystore.credential_id)
    if mutation == "uv":
        options["userVerification"] = "required"
    elif mutation == "rp":
        options["rpId"] = "ecnu.edu.cn"
    elif mutation == "credential":
        options["allowCredentials"][0]["id"] = "wrong"
    responses = login_responses(keystore, options=options)
    if mutation == "finish-origin":
        body = responses[2].json()
        body["actions"]["finish"] = "https://other.example/finish"
        responses[2] = FakeResponse(json_data=body)
    session = FakeSession(responses)
    with pytest.raises(SSORequestError):
        SSOClient(keystore, session=session).login()
    assert len(session.calls) == 3
    assert keystore.sign_count == 0


@pytest.mark.parametrize(
    "finish",
    [
        {"success": False, "sessionToken": "secret"},
        {"success": True, "registrations": [{}]},
        {"success": True, "sessionToken": "secret"},
    ],
)
def test_no_cas_submission_when_authentication_is_incomplete(finish):
    keystore = make_sample_keystore()
    session = FakeSession(login_responses(keystore, finish=finish))
    with pytest.raises(SSORequestError) as caught:
        SSOClient(keystore, session=session).login()
    assert "secret" not in str(caught.value)
    assert len(session.calls) == 4
    assert keystore.sign_count == 1


def test_get_service_reuses_session():
    keystore = make_sample_keystore()
    session = FakeSession(
        [
            FakeResponse(
                text='<div id="ps-username">{}</div>'.format(keystore.username)
            ),
            FakeResponse(text="service-ok"),
        ]
    )
    assert (
        SSOClient(keystore, session=session)
        .get_service(
            "https://service.example/login",
        )
        .text
        == "service-ok"
    )


def test_origin_override_rejected():
    with pytest.raises(SSORequestError):
        SSOClient(
            make_sample_keystore(), config=SSOConfig(base_url="https://other.example")
        )
