# Repository instructions

- Reuse the canonical repository. Create persistent linked worktrees under the approved engineering workspace root using native Git worktree commands. Use temporary directories for disposable scratch data.
- Before retiring a completed worktree, verify that valuable source is recoverable, required evidence is retained in the approved evidence store, and active dependencies are clear.
- Coordinate shared Git-store changes with other agents and operators. Preserve unique source, credentials and operational state unless their deletion is explicitly authorized.
- For tests that mutate state, set a timeout, clean up the test-owned process tree and verify restoration against a recorded baseline.
- Keep personal machine paths, credentials and private infrastructure details out of publishable files.
- Obtain explicit human approval for merges, production changes and destructive operations.
