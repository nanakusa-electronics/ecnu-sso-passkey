"""Public package interface for ECNU SSO passkey support."""

from ._locked import locked_keystore
from .client import SSOClient
from .config import SSOConfig
from .errors import (
    ECNUPasskeyError,
    KeystoreError,
    SeleniumBindingError,
    SSORequestError,
)
from .keystore import PasskeyKeystore
from .selenium_bind import HttpBinder, SeleniumBinder

__all__ = [
    "SSOClient",
    "SSOConfig",
    "SSORequestError",
    "KeystoreError",
    "PasskeyKeystore",
    "locked_keystore",
    "HttpBinder",
    "SeleniumBinder",
    "SeleniumBindingError",
    "ECNUPasskeyError",
]

__version__ = "0.1.0"
