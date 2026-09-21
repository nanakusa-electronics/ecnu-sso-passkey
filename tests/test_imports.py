from ecnu_sso_passkey import (
    ECNUPasskeyError,
    KeystoreError,
    PasskeyKeystore,
    SeleniumBinder,
    SeleniumBindingError,
    SSOClient,
    SSOConfig,
    SSORequestError,
)


def test_public_imports() -> None:
    assert SSOClient is not None
    assert SSOConfig is not None
    assert SSORequestError is not None
    assert KeystoreError is not None
    assert PasskeyKeystore is not None
    assert SeleniumBinder is not None
    assert SeleniumBindingError is not None
    assert ECNUPasskeyError is not None
