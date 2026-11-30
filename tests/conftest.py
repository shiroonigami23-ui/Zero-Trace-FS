import os

import pytest

from ztfs import init_vault

FAST = {"kdf": "fast"}


@pytest.fixture
def vault(tmp_path):
    path = str(tmp_path / "vault.bin")
    init_vault(path, 4)
    return path
