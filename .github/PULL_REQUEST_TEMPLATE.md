## Summary

<!-- Describe what this PR changes and why. -->

## Related Issues

<!-- e.g. Fixes #123 -->

## Verification Checklist

- [ ] `cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli` passes
- [ ] `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked` (or `--locked --tests` cross-check) passes
- [ ] All UI JS files pass `node --check` and `python3 apps/desktop/tests/check_i18n.py` (symmetric `zh-CN`/`en-US`, 0 unlocalized strings)
- [ ] `python3 apps/desktop/tests/ui_regression.py` passes
- [ ] No GPL/AGPL crates added and `Cargo.lock` remains valid (`--locked`)
- [ ] Documentation (`README.md`, `README.en.md`, `docs/architecture.md`) updated if user-facing behavior changed
