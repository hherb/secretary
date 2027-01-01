import { describe, it, expect } from 'vitest';
import { APP_ERROR_CODES, userMessageFor, type AppError } from '../src/lib/errors';

const SYNC_CODES = [
  'sync_in_progress',
  'sync_evidence_stale',
  'sync_block_copy_unavailable',
  'sync_state_vault_mismatch',
  'sync_state_corrupt',
  'sync_failed'
] as const;

describe('errors.ts — D.1.14 sync variants', () => {
  it('registers every sync code in APP_ERROR_CODES', () => {
    for (const code of SYNC_CODES) {
      expect(APP_ERROR_CODES).toContain(code);
    }
  });

  it('userMessageFor returns a non-empty title + actionHint for each sync code', () => {
    for (const code of SYNC_CODES) {
      const msg = userMessageFor({ code } as AppError);
      expect(msg.title.length).toBeGreaterThan(0);
      expect(msg.actionHint).toBeTruthy();
      expect(msg.actionHint!.length).toBeGreaterThan(0);
      // must not fall through to the unknown-code fallback
      expect(msg.title).not.toBe('Unknown error');
    }
  });

  it('sync_failed has the real user copy (not the terse Rust placeholder)', () => {
    const msg = userMessageFor({ code: 'sync_failed' } as AppError);
    expect(msg.title).toBe("Sync didn't complete");
    expect(msg.actionHint).toMatch(/try again/i);
  });

  // #753: nothing rebuilds the record, so the copy must name the reset instead.
  it.each(['sync_state_corrupt', 'sync_state_vault_mismatch'] as const)(
    '%s names the password unlock that resets the record',
    (code) => {
      const msg = userMessageFor({ code });
      expect(msg.actionHint).toMatch(/unlock it with your master password/);
      expect(msg.actionHint).not.toMatch(/rebuilt/);
    }
  );

  // #755: a running `secretary-sync` daemon holds the per-vault lock for its whole
  // lifetime, so "wait for it to finish" alone never resolves that case.
  it('sync_in_progress names the sync daemon as a possible lock holder', () => {
    const msg = userMessageFor({ code: 'sync_in_progress' } as AppError);
    expect(msg.actionHint).toMatch(/secretary-sync/);
  });

  it('maps sync_decisions_incomplete to a retry message', () => {
    const msg = userMessageFor({ code: 'sync_decisions_incomplete' });
    expect(msg.title).toMatch(/couldn.t apply/i);
    expect(msg.actionHint).toBeDefined();
  });
});
