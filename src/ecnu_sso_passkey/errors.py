"""Public exception types."""


class ECNUPasskeyError(Exception):
    """Base exception for the package."""


class KeystoreError(ECNUPasskeyError):
    """Raised when keystore serialization or validation fails."""


class SSORequestError(ECNUPasskeyError):
    """Raised when ECNU SSO requests or protocol handling fails."""


class SeleniumBindingError(ECNUPasskeyError):
    """Raised when Selenium-based binding or smoke tests fail."""
