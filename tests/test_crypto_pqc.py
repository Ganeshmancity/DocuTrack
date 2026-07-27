import base64
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server import crypto


class TestSHA256:
    def test_determinism(self):
        data = b"hello world"
        assert crypto.sha256_bytes(data) == crypto.sha256_bytes(data)

    def test_output_length(self):
        digest = crypto.sha256_bytes(b"some data")
        # SHA256 hex digest is 64 chars (32 bytes)
        assert len(digest) == 64
        # valid hex
        int(digest, 16)

    def test_different_inputs_different_outputs(self):
        assert crypto.sha256_bytes(b"a") != crypto.sha256_bytes(b"b")


class TestMLDSAKeypairGeneration:
    def test_generate_keypair_returns_private_and_public(self):
        private_key, public_key = crypto.generate_rsa_keypair()
        assert private_key is not None
        assert public_key is not None
        # public key derived from private key must match
        assert private_key.public_key().public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM,
            format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo,
        ) == public_key.public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM,
            format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo,
        )


class TestMLDSASignVerifyRoundTrip:
    @pytest.fixture
    def keypair(self):
        return crypto.generate_rsa_keypair()

    def test_sign_then_verify_succeeds(self, keypair):
        private_key, public_key = keypair
        message = b"important document contents"
        signature = crypto.rsa_sign_pss(private_key, message)
        assert crypto.rsa_verify_pss(public_key, message, signature) is True

    def test_verify_fails_on_tampered_message(self, keypair):
        private_key, public_key = keypair
        message = b"important document contents"
        signature = crypto.rsa_sign_pss(private_key, message)
        tampered = b"important document CONTENTS"
        assert crypto.rsa_verify_pss(public_key, tampered, signature) is False

    def test_verify_fails_on_tampered_signature(self, keypair):
        private_key, public_key = keypair
        message = b"important document contents"
        signature = bytearray(crypto.rsa_sign_pss(private_key, message))
        signature[0] ^= 0xFF
        assert crypto.rsa_verify_pss(public_key, message, bytes(signature)) is False

    def test_verify_fails_with_wrong_public_key(self, keypair):
        private_key, _ = keypair
        _, other_public_key = crypto.generate_rsa_keypair()
        message = b"important document contents"
        signature = crypto.rsa_sign_pss(private_key, message)
        assert crypto.rsa_verify_pss(other_public_key, message, signature) is False

    def test_signatures_are_non_deterministic_or_valid_each_time(self, keypair):
        # ML-DSA signatures may include randomness; just confirm both verify
        private_key, public_key = keypair
        message = b"repeat message"
        sig1 = crypto.rsa_sign_pss(private_key, message)
        sig2 = crypto.rsa_sign_pss(private_key, message)
        assert crypto.rsa_verify_pss(public_key, message, sig1) is True
        assert crypto.rsa_verify_pss(public_key, message, sig2) is True


class TestAES256GCM:
    def test_encrypt_decrypt_round_trip(self):
        key = os.urandom(32)
        iv = os.urandom(12)
        plaintext = b"secret payload"
        aad = b"header-aad"
        ct, tag = crypto.aes256gcm_encrypt(key, iv, plaintext, aad)
        recovered = crypto.aes256gcm_decrypt(key, iv, ct, tag, aad)
        assert recovered == plaintext

    def test_decrypt_fails_with_wrong_aad(self):
        key = os.urandom(32)
        iv = os.urandom(12)
        plaintext = b"secret payload"
        ct, tag = crypto.aes256gcm_encrypt(key, iv, plaintext, b"aad1")
        with pytest.raises(Exception):
            crypto.aes256gcm_decrypt(key, iv, ct, tag, b"aad2")

    def test_decrypt_fails_with_wrong_key(self):
        key = os.urandom(32)
        wrong_key = os.urandom(32)
        iv = os.urandom(12)
        plaintext = b"secret payload"
        aad = b"aad"
        ct, tag = crypto.aes256gcm_encrypt(key, iv, plaintext, aad)
        with pytest.raises(Exception):
            crypto.aes256gcm_decrypt(wrong_key, iv, ct, tag, aad)


class TestCanonicalizeHeader:
    def test_deterministic_ordering(self):
        h1 = {"b": 1, "a": 2}
        h2 = {"a": 2, "b": 1}
        assert crypto.canonicalize_header(h1) == crypto.canonicalize_header(h2)

    def test_output_is_bytes(self):
        result = crypto.canonicalize_header({"x": 1})
        assert isinstance(result, bytes)


class TestBase64Helpers:
    def test_round_trip(self):
        data = os.urandom(32)
        encoded = crypto.b64e(data)
        assert crypto.b64d(encoded) == data


class TestKeyWrapping:
    def test_wrap_unwrap_round_trip(self, monkeypatch):
        monkeypatch.delenv("MASTER_KEY", raising=False)
        key = os.urandom(32)
        wrapped = crypto.wrap_key(key)
        assert isinstance(wrapped, str)
        unwrapped = crypto.unwrap_key(wrapped)
        assert unwrapped == key

    def test_wrap_produces_versioned_prefix(self, monkeypatch):
        monkeypatch.delenv("MASTER_KEY", raising=False)
        key = os.urandom(32)
        wrapped = crypto.wrap_key(key)
        raw = base64.b64decode(wrapped)
        assert raw.startswith(crypto._WRAP_PREFIX)

    def test_unwrap_legacy_plain_base64(self, monkeypatch):
        monkeypatch.delenv("MASTER_KEY", raising=False)
        key = os.urandom(32)
        legacy_stored = base64.b64encode(key).decode("utf-8")
        assert crypto.unwrap_key(legacy_stored) == key

    def test_wrap_with_custom_master_key(self, monkeypatch):
        monkeypatch.setenv("MASTER_KEY", base64.b64encode(os.urandom(32)).decode("utf-8"))
        key = os.urandom(32)
        wrapped = crypto.wrap_key(key)
        unwrapped = crypto.unwrap_key(wrapped)
        assert unwrapped == key
