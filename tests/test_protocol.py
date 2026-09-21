import json

import pytest

from ecnu_sso_passkey import SSOConfig, SSORequestError
from ecnu_sso_passkey._sso_api import execution_value, finish_url
from ecnu_sso_passkey._transport_crypto import RequestEnvelope, public_key_from_script
from ecnu_sso_passkey._webauthn import create_registration_response

from .helpers import sample_creation_options
from .test_client import PRIVATE_KEY, SCRIPT


def test_transport_decodes_encrypted_and_plain_responses():
    envelope = RequestEnvelope(PRIVATE_KEY.public_key())
    data = {"success": True, "request": {"challenge": "test"}}
    assert envelope.decode(envelope.encrypt(data)) == data
    assert envelope.decode(json.dumps(data)) == data
    assert envelope.decode(json.dumps(envelope.encrypt(data))) == data
    assert public_key_from_script("const RSA_KEY = " + SCRIPT).key_size == 2048


@pytest.mark.parametrize("body", ["<html>Error</html>", "null", "[]", "abc", '""'])
def test_invalid_transport_response_fails(body):
    with pytest.raises(SSORequestError):
        RequestEnvelope(PRIVATE_KEY.public_key()).decode(body)


def test_flowkey_supports_html_entities_and_attribute_order():
    assert (
        execution_value("<div class='x' id='login-page-flowkey'> e1&amp;s2 </div>")
        == "e1&s2"
    )
    assert execution_value("<input value='e2' name='execution'>") == "e2"
    with pytest.raises(SSORequestError):
        execution_value(
            "<div id='riskSystemSwitch'>USTC</div><input name='execution' value='e1'>"
        )


@pytest.mark.parametrize(
    "url",
    [
        "http://sso.ecnu.edu.cn",
        "https://user:password@sso.ecnu.edu.cn",
        "https://sso.ecnu.edu.cn/login",
        "https://sso.ecnu.edu.cn?key=value",
    ],
)
def test_config_requires_https_origin(url):
    with pytest.raises(ValueError):
        SSOConfig(base_url=url)


def test_finish_url_accepts_only_same_origin():
    assert finish_url("https://sso.ecnu.edu.cn", {"finish": "webauthn/finish"}) == (
        "https://sso.ecnu.edu.cn/webauthn/finish"
    )
    with pytest.raises(SSORequestError):
        finish_url("https://sso.ecnu.edu.cn", {"finish": "//other.example/finish"})


@pytest.mark.parametrize(
    "selection",
    [
        {"userVerification": "required"},
        {"residentKey": "required"},
        {"requireResidentKey": True},
    ],
)
def test_unsupported_registration_requirements_are_rejected(selection):
    options = sample_creation_options()
    options["authenticatorSelection"] = selection
    with pytest.raises(SSORequestError):
        create_registration_response(options, "https://sso.ecnu.edu.cn")
