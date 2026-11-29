# Review findings: internal/lockfile (wave 1)
1. HIGH/MED Save on Windows: 0600 mode is ignored by NTFS; file inherits parent ACL. Fix: lockfile is integrity data, not secret - document this; optionally verify after write. Keep it simple (no Win32 API).
2. MEDIUM HashFile: no regular-file check; on Windows "NUL" hashes as empty, CON/pipes/FIFO can hang. Fix: reject empty path, filepath.Clean, Stat, require Mode().IsRegular().
3. MEDIUM Verify/FormatDiff use "" for absent tool, colliding with empty digests accepted by Load. Fix: Load rejects empty tool names/digests.
4. MEDIUM Load accepts entries with empty name or entry.Name != map key; Verify(want, ServerEntry{}) on empty entry returns no drift. Fix: validate in Load/Save; add `func VerifyLock(want, got *Lock) []Drift` reporting missing/extra servers.
5. LOW Save: no f.Sync() before rename; rename fails over read-only target on Windows. Fix: Sync, clear read-only before replace.
Missing tests: HashFile on dir/empty/NUL; Verify missing/extra server, extra-only tools, nil vs empty maps; Canonicalize "-0", "-1e21", "-1e-7", UTF-16 boundary ordering (\ud7ff < \ud800\udc00 < \ue000).
