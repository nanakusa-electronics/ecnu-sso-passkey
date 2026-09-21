import json
import os

import pytest

from ecnu_sso_passkey import KeystoreError, PasskeyKeystore

from .helpers import make_sample_keystore


def test_binary_round_trip(tmp_path) -> None:
    keystore = make_sample_keystore()
    path = tmp_path / "sample.keystore"

    keystore.dump(path)
    restored = PasskeyKeystore.load(path)

    assert restored.to_dict() == keystore.to_dict()


def test_custom_serializer_round_trip(tmp_path) -> None:
    keystore = make_sample_keystore()
    path = tmp_path / "sample.json"

    keystore.dump(
        path,
        serializer=lambda payload: json.dumps(payload, sort_keys=True).encode("utf-8"),
    )
    restored = PasskeyKeystore.load(
        path,
        unserializer=lambda blob: json.loads(blob.decode("utf-8")),
    )

    assert restored.username == keystore.username
    assert restored.private_key_pem == keystore.private_key_pem


def test_redacted_dict_hides_private_key() -> None:
    keystore = make_sample_keystore()

    redacted = keystore.to_dict(redact_private_key=True)

    assert redacted["private_key_pem"] == "<redacted>"
    assert redacted["credential_id"] == keystore.credential_id


def test_atomic_update_preserves_key_when_replace_fails(monkeypatch, tmp_path):
    target = tmp_path / "key.keystore"
    keystore = make_sample_keystore()
    keystore.dump(target)
    original = target.read_bytes()
    keystore.sign_count += 1

    def fail(*args):
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(KeystoreError):
        keystore.dump(target)
    assert target.read_bytes() == original
    assert list(tmp_path.iterdir()) == [target]


def test_exclusive_save_cannot_replace_key(tmp_path):
    target = tmp_path / "key.keystore"
    keystore = make_sample_keystore()
    keystore.dump_new(target)
    original = target.read_bytes()
    with pytest.raises(KeystoreError):
        make_sample_keystore().dump_new(target)
    assert target.read_bytes() == original
