"""#187 pytest suite — sync_status / sync_vault / sync_commit_decisions.

Each test uses its own tempdir state_dir + a writable copy of
golden_vault_001 so the read-only on-disk fixtures are never touched.
The ConflictsPending round-trip (test_conflict_round_trip) is added in a
later step once the divergence fixture exists.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import secretary_ffi_py
from secretary_ffi_py import (
    VaultSyncDecisionsIncomplete,
    VaultSyncFailed,
    VetoDecisionDto,
    sync_commit_decisions,
    sync_status,
    sync_vault,
)

VAULT_001_PASSWORD = b"correct horse battery staple"
NOW_MS = 1_715_000_000_000
# The merging device a sync merge ticks on the vector clocks (#744).
DEVICE_UUID = bytes([0x5E] * 16)


def _golden_vault_path(n: int) -> Path:
    return (
        Path(__file__).resolve().parents[3]
        / "core"
        / "tests"
        / "data"
        / f"golden_vault_{n:03d}"
    )


def _fresh_writable_vault(tmp_path: Path) -> Path:
    dst = tmp_path / "vault001"
    shutil.copytree(_golden_vault_path(1), dst)
    return dst


def test_sync_status_empty_state_dir_reports_no_state(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    status = sync_status(str(state_dir), bytes([9] * 16))
    assert status.has_state is False
    assert status.device_clocks == []
    assert status.last_state_write_ms is None


def test_sync_status_wrong_length_vault_uuid_raises_value_error(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    with pytest.raises(ValueError):
        sync_status(str(state_dir), bytes([0] * 15))


def test_sync_vault_fresh_state_applies_automatically(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    vault = _fresh_writable_vault(tmp_path)
    outcome = sync_vault(str(state_dir), str(vault), VAULT_001_PASSWORD, DEVICE_UUID, NOW_MS)
    assert outcome.kind == "AppliedAutomatically"
    # state was persisted -> a second pass over the now-current vault is NothingToDo
    again = sync_vault(str(state_dir), str(vault), VAULT_001_PASSWORD, DEVICE_UUID, NOW_MS)
    assert again.kind == "NothingToDo"


def test_sync_vault_wrong_length_device_uuid_raises_value_error(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    vault = _fresh_writable_vault(tmp_path)
    with pytest.raises(ValueError):
        sync_vault(str(state_dir), str(vault), VAULT_001_PASSWORD, bytes(15), NOW_MS)


def test_sync_commit_decisions_bad_manifest_hash_raises_sync_failed(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    vault = _fresh_writable_vault(tmp_path)
    with pytest.raises(VaultSyncFailed):
        sync_commit_decisions(
            str(state_dir), str(vault), VAULT_001_PASSWORD, [], bytes(5), DEVICE_UUID, NOW_MS
        )


def _fixture_root() -> Path:
    return (
        Path(__file__).resolve().parents[3]
        / "core"
        / "tests"
        / "data"
        / "sync_conflict_fixture"
    )


def _stage_conflict(tmp_path: Path) -> tuple[Path, Path]:
    """Copy the committed divergence fixture into writable tempdirs.

    Returns (state_dir, vault_folder) ready for sync_vault.
    """
    root = _fixture_root()
    state_dir = tmp_path / "state"
    vault = tmp_path / "vault"
    shutil.copytree(root / "state", state_dir)
    shutil.copytree(root / "vault", vault)
    return state_dir, vault


def test_conflict_round_trip_keep_local(tmp_path: Path) -> None:
    state_dir, vault = _stage_conflict(tmp_path)

    pending = sync_vault(str(state_dir), str(vault), VAULT_001_PASSWORD, DEVICE_UUID, NOW_MS)
    assert pending.kind == "ConflictsPending"
    assert len(pending.vetoes) >= 1
    # Tombstone divergence yields no field collision (see #192).
    assert pending.collisions == []
    assert pending.manifest_hash is not None and len(pending.manifest_hash) == 32

    decisions = [VetoDecisionDto(v.record_uuid_hex, True) for v in pending.vetoes]
    committed = sync_commit_decisions(
        str(state_dir),
        str(vault),
        VAULT_001_PASSWORD,
        decisions,
        bytes(pending.manifest_hash),
        DEVICE_UUID,
        NOW_MS,
    )
    assert committed.kind == "MergedClean"


def test_commit_decisions_incomplete_raises(tmp_path: Path) -> None:
    state_dir, vault = _stage_conflict(tmp_path)
    pending = sync_vault(str(state_dir), str(vault), VAULT_001_PASSWORD, DEVICE_UUID, NOW_MS)
    assert pending.kind == "ConflictsPending"
    # Empty decisions cannot cover a non-empty veto set -> typed error.
    with pytest.raises(VaultSyncDecisionsIncomplete):
        sync_commit_decisions(
            str(state_dir),
            str(vault),
            VAULT_001_PASSWORD,
            [],
            bytes(pending.manifest_hash),
            DEVICE_UUID,
            NOW_MS,
        )


def test_session_sync_surface_is_exported() -> None:
    """#101: the stale-write refusal and the three session-sync functions."""
    assert issubclass(secretary_ffi_py.VaultChangedOnDisk, Exception)
    assert secretary_ffi_py.VaultChangedOnDisk is not VaultSyncFailed
    for name in (
        "sync_vault_with_session",
        "sync_commit_decisions_with_session",
        "refresh_manifest",
    ):
        assert callable(getattr(secretary_ffi_py, name)), name


def _save(identity, manifest, block_uuid: bytes, name: str, now_ms: int) -> None:
    inp = secretary_ffi_py.BlockInput(block_uuid=block_uuid, block_name=name, records=[])
    secretary_ffi_py.save_block(identity, manifest, inp, DEVICE_UUID, now_ms)


@pytest.mark.parametrize("recover", ["refresh_manifest", "sync_vault_with_session"])
def test_stale_handle_write_raises_changed_on_disk_until_refreshed(
    tmp_path: Path, recover: str
) -> None:
    """#101/#742: a second handle's write after another handle wrote raises
    `VaultChangedOnDisk` through pyo3, and adopting the disk lets it write."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    vault = _fresh_writable_vault(tmp_path)
    a = secretary_ffi_py.open_vault_with_password(str(vault), VAULT_001_PASSWORD)
    b = secretary_ffi_py.open_vault_with_password(str(vault), VAULT_001_PASSWORD)
    with a as va, b as vb:
        with va.identity as ia, va.manifest as ma, vb.identity as ib, vb.manifest as mb:
            _save(ia, ma, bytes([0xA1] * 16), "from-a", NOW_MS)
            with pytest.raises(secretary_ffi_py.VaultChangedOnDisk):
                _save(ib, mb, bytes([0xB2] * 16), "from-b", NOW_MS + 1)

            if recover == "refresh_manifest":
                secretary_ffi_py.refresh_manifest(str(state_dir), ib, mb)
            else:
                secretary_ffi_py.sync_vault_with_session(
                    str(state_dir), ib, mb, DEVICE_UUID, NOW_MS + 2
                )
            _save(ib, mb, bytes([0xB2] * 16), "from-b", NOW_MS + 3)

            # Now handle A is the stale one: B's write reverted nothing of A's.
            with pytest.raises(secretary_ffi_py.VaultChangedOnDisk):
                _save(ia, ma, bytes([0xA1] * 16), "from-a-again", NOW_MS + 4)
    with secretary_ffi_py.open_vault_with_password(str(vault), VAULT_001_PASSWORD) as fresh:
        with fresh.manifest as m:
            names = {s.block_name for s in m.block_summaries()}
    assert {"from-a", "from-b"} <= names
