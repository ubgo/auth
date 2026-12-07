<!-- Thanks for contributing to auth! -->

## What & why

<!-- What does this change and why? Link the issue it closes. -->
Closes #

## Type of change

- [ ] Bug fix
- [ ] Security fix (tagged **[security]** in CHANGELOG.md)
- [ ] New feature or plugin
- [ ] Refactor / internal
- [ ] Docs

## Checklist

- [ ] The test workflow (`task ci REF=<branch>`, test.yml) is green on the branch head: `task check` and the integration suite on SQLite, Postgres and MySQL.
- [ ] New logic has a test that fails without it. Database error paths are covered with `sweepFaults`.
- [ ] Every comparison of a secret is constant-time, and every error path is enumeration-safe in message and timing.
- [ ] No new third-party dependency in the core module; a package that needs one is its own module.
- [ ] Every new closed-set value is a named constant; every new export has a doc comment saying why it exists and what stays true.
- [ ] No suppressed diagnostics: no `//nolint`, no skipped test, no loosened assertion.
- [ ] README, example READMEs and CHANGELOG.md updated for anything user-facing.

## Security review

<!-- For a new plugin, option, route or hook: answer each item of docs/extending/12-security-checklist.md with the test that proves it (and how you broke the code to see that test fail), or say in one line why it does not apply. -->

- [ ] Session freshness
- [ ] Impersonation
- [ ] Rate limits on every path
- [ ] CSRF and origin
- [ ] SSRF
- [ ] Open redirect
- [ ] No second pool connection inside the library's transaction
- [ ] Secure defaults, with a documented way back
- [ ] Timing and enumeration
- [ ] Secrets in logs
