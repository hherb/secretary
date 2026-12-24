"""Session-wide fixtures for the PyO3 binding's pytest suite.

#977: every bridge call without an explicit `state_dir` (the opens' §10
rollback check, repair and its preview) reads this process's sync-state dir.
Left unset that is the developer's real default, where a baseline for
golden_vault_001's vault_uuid would fail every golden-vault open as a
rollback. Pin it to a private temp dir before any test runs.
"""

import pytest

import secretary_ffi_py


@pytest.fixture(scope="session", autouse=True)
def platform_state_dir(tmp_path_factory):
    path = tmp_path_factory.mktemp("sync-state")
    secretary_ffi_py.set_platform_state_dir(str(path))
    return path
