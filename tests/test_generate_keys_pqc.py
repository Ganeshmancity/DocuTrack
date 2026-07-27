import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa


ORIGINAL_SCRIPT = Path(__file__).resolve().parents[1] / "server" / "generate_keys.py"


def _run_script_in_dir(work_dir: Path) -> subprocess.CompletedProcess:
    """Copy generate_keys.py into an isolated directory (so KEY_DIR resolves
    relative to that copy) and execute it as a subprocess."""
    script_copy = work_dir / "generate_keys.py"
    shutil.copyfile(ORIGINAL_SCRIPT, script_copy)
    result = subprocess.run(
        [sys.executable, str(script_copy)],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result


class TestGenerateKeysScript:
    def test_generates_mldsa_keypair_files(self, tmp_path):
        result = _run_script_in_dir(tmp_path)
        assert result.returncode == 0, result.stderr

        priv_path = tmp_path / "keys" / "server_private.pem"
        pub_path = tmp_path / "keys" / "server_public.pem"
        assert priv_path.exists()
        assert pub_path.exists()

        assert "ML-DSA-65" in result.stdout or "Created" in result.stdout

    def test_generated_private_key_loads_as_mldsa65(self, tmp_path):
        result = _run_script_in_dir(tmp_path)
        assert result.returncode == 0, result.stderr

        priv_path = tmp_path / "keys" / "server_private.pem"
        priv_pem = priv_path.read_bytes()
        private_key = serialization.load_pem_private_key(priv_pem, password=None)
        assert isinstance(private_key, mldsa.MLDSA65PrivateKey)

    def test_generated_public_key_loads_as_mldsa65(self, tmp_path):
        result = _run_script_in_dir(tmp_path)
        assert result.returncode == 0, result.stderr

        pub_path = tmp_path / "keys" / "server_public.pem"
        pub_pem = pub_path.read_bytes()
        public_key = serialization.load_pem_public_key(pub_pem)
        assert isinstance(public_key, mldsa.MLDSA65PublicKey)

    def test_generated_keypair_sign_verify_roundtrip(self, tmp_path):
        result = _run_script_in_dir(tmp_path)
        assert result.returncode == 0, result.stderr

        priv_path = tmp_path / "keys" / "server_private.pem"
        pub_path = tmp_path / "keys" / "server_public.pem"

        private_key = serialization.load_pem_private_key(
            priv_path.read_bytes(), password=None
        )
        public_key = serialization.load_pem_public_key(pub_path.read_bytes())

        message = b"generated key end-to-end signing test"
        signature = private_key.sign(message)
        # Should not raise
        public_key.verify(signature, message)

        with pytest.raises(Exception):
            public_key.verify(signature, b"tampered message")

    def test_script_skips_regeneration_if_keys_exist(self, tmp_path):
        first = _run_script_in_dir(tmp_path)
        assert first.returncode == 0, first.stderr

        priv_path = tmp_path / "keys" / "server_private.pem"
        original_bytes = priv_path.read_bytes()

        # Run again in the same directory; script should detect existing keys
        # and exit early without overwriting them.
        script_copy = tmp_path / "generate_keys.py"
        second = subprocess.run(
            [sys.executable, str(script_copy)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert second.returncode == 0, second.stderr
        assert "already exist" in second.stdout.lower()
        assert priv_path.read_bytes() == original_bytes
