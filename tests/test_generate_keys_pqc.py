import shutil
import sys
import importlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa


@pytest.fixture
def clean_keys_dir():
    keys_dir = Path(__file__).resolve().parent.parent / "server" / "keys"
    backup_dir = None
    if keys_dir.exists():
        backup_dir = keys_dir.parent / "keys_test_backup"
        if backup_dir.exists():
            shutil.rmtree(backup_dir)
        shutil.move(str(keys_dir), str(backup_dir))
    yield keys_dir
    if keys_dir.exists():
        shutil.rmtree(keys_dir)
    if backup_dir and backup_dir.exists():
        shutil.move(str(backup_dir), str(keys_dir))


def _run_generate_keys_script():
    if "server.generate_keys" in sys.modules:
        del sys.modules["server.generate_keys"]
    try:
        importlib.import_module("server.generate_keys")
    except SystemExit:
        pass


class TestGenerateMLDSAKeys:
    def test_creates_private_and_public_key_files(self, clean_keys_dir):
        _run_generate_keys_script()
        priv_path = clean_keys_dir / "server_private.pem"
        pub_path = clean_keys_dir / "server_public.pem"
        assert priv_path.exists()
        assert pub_path.exists()

    def test_private_key_loads_as_mldsa65(self, clean_keys_dir):
        _run_generate_keys_script()
        priv_path = clean_keys_dir / "server_private.pem"
        priv_pem = priv_path.read_bytes()
        private_key = serialization.load_pem_private_key(priv_pem, password=None)
        assert isinstance(private_key, mldsa.MLDSA65PrivateKey)

    def test_public_key_loads_as_mldsa65(self, clean_keys_dir):
        _run_generate_keys_script()
        pub_path = clean_keys_dir / "server_public.pem"
        pub_pem = pub_path.read_bytes()
        public_key = serialization.load_pem_public_key(pub_pem)
        assert isinstance(public_key, mldsa.MLDSA65PublicKey)

    def test_generated_keypair_sign_verify_round_trip(self, clean_keys_dir):
        _run_generate_keys_script()
        priv_path = clean_keys_dir / "server_private.pem"
        pub_path = clean_keys_dir / "server_public.pem"

        private_key = serialization.load_pem_private_key(
            priv_path.read_bytes(), password=None
        )
        public_key = serialization.load_pem_public_key(pub_path.read_bytes())

        message = b"test message for key verification"
        signature = private_key.sign(message)
        # should not raise
        public_key.verify(signature, message)

    def test_does_not_overwrite_existing_keys(self, clean_keys_dir):
        clean_keys_dir.mkdir(parents=True, exist_ok=True)
        priv_path = clean_keys_dir / "server_private.pem"
        marker_content = b"existing-key-marker"
        priv_path.write_bytes(marker_content)

        _run_generate_keys_script()

        assert priv_path.read_bytes() == marker_content
