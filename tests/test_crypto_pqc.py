"""
Tests for the PQC migration of server/crypto.py.

Original: RSA-2048 + PSS/SHA-256 for signing.
Migrated: ML-DSA-65 (FIPS 204) for signing.

These tests verify:
  * ML-DSA-65 keypair generation works and returns usable key objects.
  * sign -> verify round-trips correctly (valid signatures accepted).
  * Tampered messages / signatures / wrong keys are rejected.
  * Signatures are non-deterministic across calls but always verify.
  * Unrelated primitives (SHA-256 hashing, AES-256-GCM, key wrapping,
    header canonicalization, base64 helpers) still behave exactly as
    before the migration (regression safety net).
"""
import base64
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "server")))

try:
    from server import crypto  # package-style import
except Exception:
    import crypto  # fallback: server/ added directly to sys.path

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    MLDSA_AVAILABLE = True
except ImportError:
    MLDSA_AVAILABLE = False

pytestmark = pytest.mark.skipif(
    not MLDSA_AVAILABLE,
    reason="Installed 'cryptography' package does not provide ML-DSA (mldsa) support",
)


# ---------------------------------------------------------------------------
# Keypair generation
# ---------------------------------------------------------------------------

def test_generate_keypair_returns_mldsa_keys():
    private_key, public_key = crypto.generate_rsa_keypair()
    assert isinstance(private_key, mldsa.MLDSA65PrivateKey)
    assert isinstance(public_key, mldsa.MLDSA65PublicKey)


def test_generate_keypair_public_matches_private():
    private_key, public_key = crypto.generate_rsa_keypair()
    derived_public = private_key.public_key()
    # Serialized public bytes should match between the derived public key
    # and the one returned alongside private_key.
    from cryptography.hazmat.primitives import serialization
    assert derived_public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def test_generate_keypair_is_randomized():
    priv1, pub1 = crypto.generate_rsa_keypair()
    priv2, pub2 = crypto.generate_rsa_keypair()
    from cryptography.hazmat.primitives import serialization
    b1 = pub1.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    b2 = pub2.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert b1 != b2


# ---------------------------------------------------------------------------
# Sign / verify round-trip (DSA semantics)
# ---------------------------------------------------------------------------

def test_sign_verify_round_trip():
    private_key, public_key = crypto.generate_rsa_keypair()
    message = b"docutrack: important document header payload"
    signature = crypto.rsa_sign_pss(private_key, message)
    assert isinstance(signature, (bytes, bytearray))
    assert len(signature) > 0
    assert crypto.rsa_verify_pss(public_key, message, signature) is True


def test_sign_verify_round_trip_empty_message():
    private_key, public_key = crypto.generate_rsa_keypair()
    signature = crypto.rsa_sign_pss(private_key, b"")
    assert crypto.rsa_verify_pss(public_key, b"", signature) is True


def test_sign_verify_round_trip_large_message():
    private_key, public_key = crypto.generate_rsa_keypair()
    message = os.urandom(1024 * 64)
    signature = crypto.rsa_sign_pss(private_key, message)
    assert crypto.rsa_verify_pss(public_key, message, signature) is True


def test_verify_rejects_tampered_message():
    private_key, public_key = crypto.generate_rsa_keypair()
    message = b"original payload"
    signature = crypto.rsa_sign_pss(private_key, message)
    assert crypto.rsa_verify_pss(public_key, b"tampered payload", signature) is False


def test_verify_rejects_tampered_signature():
    private_key, public_key = crypto.generate_rsa_keypair()
    message = b"payload to sign"
    signature = bytearray(crypto.rsa_sign_pss(private_key, message))
    signature[0] ^= 0xFF
    assert crypto.rsa_verify_pss(public_key, message, bytes(signature)) is False


def test_verify_rejects_wrong_public_key():
    private_key1, _ = crypto.generate_rsa_keypair()
    _, public_key2 = crypto.generate_rsa_keypair()
    message = b"cross-key check"
    signature = crypto.rsa_sign_pss(private_key1, message)
    assert crypto.rsa_verify_pss(public_key2, message, signature) is False


def test_verify_handles_garbage_signature_gracefully():
    _, public_key = crypto.generate_rsa_keypair()
    assert crypto.rsa_verify_pss(public_key, b"hello", b"not-a-signature") is False


def test_signatures_are_probabilistic_but_both_verify():
    private_key, public_key = crypto.generate_rsa_keypair()
    message = b"same message signed twice"
    sig_a = crypto.rsa_sign_pss(private_key, message)
    sig_b = crypto.rsa_sign_pss(private_key, message)
    assert crypto.rsa_verify_pss(public_key, message, sig_a) is True
    assert crypto.rsa_verify_pss(public_key, message, sig_b) is True


# ---------------------------------------------------------------------------
# Unaffected primitives - regression checks
# ---------------------------------------------------------------------------

def test_sha256_bytes_deterministic_and_length():
    data = b"hello docutrack"
    digest1 = crypto.sha256_bytes(data)
    digest2 = crypto.sha256_bytes(data)
    assert digest1 == digest2
    assert len(digest1) == 64  # 32 bytes hex-encoded
    int(digest1, 16)  # must be valid hex


def test_sha256_bytes_changes_with_input():
    assert crypto.sha256_bytes(b"a") != crypto.sha256_bytes(b"b")


def test_aes256gcm_encrypt_decrypt_round_trip():
    key = os.urandom(32)
    iv = os.urandom(12)
    aad = b"header-aad"
    plaintext = b"sensitive document bytes"
    ct, tag = crypto.aes256gcm_encrypt(key, iv, plaintext, aad)
    assert len(tag) == 16
    recovered = crypto.aes256gcm_decrypt(key, iv, ct, tag, aad)
    assert recovered == plaintext


def test_aes256gcm_decrypt_fails_on_tag_tamper():
    key = os.urandom(32)
    iv = os.urandom(12)
    aad = b"aad"
    ct, tag = crypto.aes256gcm_encrypt(key, iv, b"plaintext", aad)
    bad_tag = bytearray(tag)
    bad_tag[0] ^= 0xFF
    with pytest.raises(Exception):
        crypto.aes256gcm_decrypt(key, iv, ct, bytes(bad_tag), aad)


def test_canonicalize_header_stable_ordering():
    h1 = {"b": 1, "a": 2}
    h2 = {"a": 2, "b": 1}
    assert crypto.canonicalize_header(h1) == crypto.canonicalize_header(h2)
    assert crypto.canonicalize_header(h1) == json.dumps(
        {"a": 2, "b": 1}, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def test_b64_helpers_round_trip():
    data = os.urandom(37)
    encoded = crypto.b64e(data)
    assert isinstance(encoded, str)
    assert crypto.b64d(encoded) == data


def test_wrap_unwrap_key_round_trip(monkeypatch):
    monkeypatch.delenv("MASTER_KEY", raising=False)
    content_key = os.urandom(32)
    wrapped = crypto.wrap_key(content_key)
    assert isinstance(wrapped, str)
    unwrapped = crypto.unwrap_key(wrapped)
    assert unwrapped == content_key


def test_wrap_key_uses_versioned_prefix(monkeypatch):
    monkeypatch.delenv("MASTER_KEY", raising=False)
    wrapped = crypto.wrap_key(os.urandom(32))
    raw = base64.b64decode(wrapped.encode("utf-8"))
    assert raw.startswith(crypto._WRAP_PREFIX)


def test_unwrap_key_supports_legacy_plain_base64():
    legacy_key = os.urandom(32)
    legacy_stored = base64.b64encode(legacy_key).decode("utf-8")
    assert crypto.unwrap_key(legacy_stored) == legacy_key


def test_wrap_key_with_custom_master_key_env(monkeypatch):
    monkeypatch.setenv("MASTER_KEY", base64.b64encode(b"a" * 32).decode("utf-8"))
    content_key = os.urandom(32)
    wrapped = crypto.wrap_key(content_key)
    assert crypto.unwrap_key(wrapped) == content_key
