## Summary

<!-- Describe what this PR changes and why. Link related issues with "Fixes #123". -->

## Checklist

- [ ] Code adheres to ZDB architectural invariants (zero `@cImport` in `core/`, deterministic simulation compatibility where applicable)
- [ ] Zig files formatted with `zig fmt` (`zig fmt --check build.zig build.zig.zon core server ffi bench tests`)
- [ ] Tests added or updated for the changed behavior
- [ ] Docs updated and regenerated (`node scripts/build_docs.mjs && node scripts/build_docs.mjs --check`) if user-facing behavior or specs changed
- [ ] No secrets, tokens, or credentials committed

## Verification

<!-- List the test/build commands you ran and their results. -->
```bash
# e.g.:
# zig build test
# node --test cli/zdb.test.mjs
# node scripts/build_docs.mjs --check
```
