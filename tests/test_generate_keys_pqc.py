"""
Tests for the PQC migration of server/generate_keys.py.

Original: generates an RSA-3072 keypair and writes PEM files.
Migrated: generates an ML-DSA-65 (FIPS 204) keypair and writes PEM files
using the same PKCS8 / SubjectPublicKeyInfo encodings.

Because the module is a top-level script (executes on import), we run it
as a subprocess against a private copy placed inside a temporary directory
so that KEY_DIR resolves to an isolated, disposable location and we never
touch the real server/keys directory.
"""
import base64
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives import serialization
    MLDSA_AVAILABLE = True
except ImportError:
    MLDSA_AVAILABLE = False

pytestmark = pytest.mark.skipif(
    not MLDSA_AVAILABLE,
    reason="Installed 'cryptography' package does not provide ML-DSA (mldsa) support",
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ORIGINAL_SCRIPT = REPO_ROOT / "server" / "generate_keys.py"


def _run_generate_keys(tmp_path: Path):
    """Copy generate_keys.py into an isolated tmp dir and execute it there
    so that KEY_DIR (relative to __file__) is fully sandboxed."""
    script_copy = tmp_path / "generate_keys.py"
    shutil.copy(ORIGINAL_SCRIPT, script_copy)
    result = subprocess.run(
        [sys.executable, str(script_copy)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result, tmp_path / "keys"


def test_generate_keys_creates_pem_files(tmp_path):
    result, key_dir = _run_generate_keys(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "ML-DSA-65" in result.stdout

    priv_path = key_dir / "server_private.pem"
    pub_path = key_dir / "server_public.pem"
    assert priv_path.exists()
    assert pub_path.exists()


def test_generate_keys_pem_files_are_valid_mldsa_keys(tmp_path):
    result, key_dir = _run_generate_keys(tmp_path)
    assert result.returncode == 0, result.stderr

    priv_pem = (key_dir / "server_private.pem").read_bytes()
    pub_pem = (key_dir / "server_public.pem").read_bytes()

    assert b"BEGIN PRIVATE KEY" in priv_pem
    assert b"BEGIN PUBLIC KEY" in pub_pem

    private_key = serialization.load_pem_private_key(priv_pem, password=None)
    public_key = serialization.load_pem_public_key(pub_pem)

    assert isinstance(private_key, mldsa.MLDSA65PrivateKey)
    assert isinstance(public_key, mldsa.MLDSA65PublicKey)


def test_generate_keys_produced_keys_can_sign_and_verify(tmp_path):
    result, key_dir = _run_generate_keys(tmp_path)
    assert result.returncode == 0, result.stderr

    priv_pem = (key_dir / "server_private.pem").read_bytes()
    pub_pem = (key_dir / "server_public.pem").read_bytes()

    private_key = serialization.load_pem_private_key(priv_pem, password=None)
    public_key = serialization.load_pem_public_key(pub_pem)

    message = b"generate_keys.py produced a working ML-DSA-65 keypair"
    signature = private_key.sign(message)
    # Should not raise for a valid signature.
    public_key.verify(signature, message)

    with pytest.raises(Exception):
        public_key.verify(signature, b"tampered message")


def test_generate_keys_is_idempotent_and_does_not_overwrite(tmp_path):
    result1, key_dir = _run_generate_keys(tmp_path)
    assert result1.returncode == 0, result1.stderr

    priv_before = (key_dir / "server_private.pem").read_bytes()
    pub_before = (key_dir / "server_public.pem").read_bytes()

    # Re-run the same script copy directly against the now-populated dir.
    script_copy = tmp_path / "generate_keys.py"
    result2 = subprocess.run(
        [sys.executable, str(script_copy)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result2.returncode == 0, result2.stderr
    assert "already exist" in result2.stdout

    priv_after = (key_dir / "server_private.pem").read_bytes()
    pub_after = (key_dir / "server_public.pem").read_bytes()

    assert priv_before == priv_after
    assert pub_before == pub_after


def test_generate_keys_two_runs_in_different_dirs_produce_different_keys(tmp_path):
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()

    _, key_dir_a = _run_generate_keys(dir_a)
    _, key_dir_b = _run_generate_keys(dir_b)

    pub_a = (key_dir_a / "server_public.pem").read_bytes()
    pub_b = (key_dir_b / "server_public.pem").read_bytes()

    assert pub_a != pub_b
