"""Serialize updates across atomic keystore replacements."""

import os
from contextlib import contextmanager
from pathlib import Path

from .errors import KeystoreError
from .keystore import PasskeyKeystore


@contextmanager
def locked_keystore(path):
    """Load one credential exclusively and persist even a failed assertion."""
    target = Path(path).resolve(strict=True)
    with target.with_name(target.name + ".lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise KeystoreError("Keystore unavailable or already in use") from exc
        key = PasskeyKeystore.load(target)
        count = key.sign_count
        try:
            yield key
        finally:
            if key.sign_count != count:
                key.dump(target)
