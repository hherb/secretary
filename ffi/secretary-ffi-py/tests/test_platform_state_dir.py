"""#977: the suite's sync-state dir is pinned by conftest, not the real default.

The bridge fixes the dir on the first set OR the first read, so the
same-path set below succeeding proves conftest's set ran before any open
resolved the default.
"""

import pytest

import secretary_ffi_py


def test_the_pinned_dir_is_fixed_and_setting_it_again_is_a_no_op(platform_state_dir):
    secretary_ffi_py.set_platform_state_dir(str(platform_state_dir))


def test_a_different_dir_is_refused(platform_state_dir, tmp_path):
    with pytest.raises(secretary_ffi_py.VaultSyncFailed):
        secretary_ffi_py.set_platform_state_dir(str(tmp_path))


def test_a_relative_dir_is_refused():
    with pytest.raises(secretary_ffi_py.VaultSyncFailed):
        secretary_ffi_py.set_platform_state_dir("sync-state")
