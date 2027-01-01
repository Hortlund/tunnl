# Contributing to tunnl

Start with the [local relay](docs/development.md#run-locally). Use a disposable token, a test domain and a harmless local app. Use [private reporting](SECURITY.md) for security issues. Never send tokens, raw HTTP captures, account details, unredacted screenshots or deployment files.

## Proposing a change

Look for an existing issue before opening a bug or feature request. Describe the affected client and relay versions, operating system, transport and expected outcome. Discuss protocol, compatibility and storage changes before implementation. Keep the public client, relay and management features usable without a paid service.

## Pull requests

1. Create a focused branch from current main. Add regression tests and update user documentation. Keep migrations append-only and exercise the old database and rollback path.
2. Run `gofmt` on changed Go files, `go mod tidy -diff`, `make test-race lint`, `node --test internal/admin/telemetry_test.mjs` and `python3 -m unittest discover -s scripts -p 'test_*.py'`. Run `make smoke` for deployment changes. Use `make docs` to preview documentation.
3. Use a lowercase Conventional Commit title such as `fix(client): reconnect after network changes`. Explain the problem, user-visible changes, compatibility impact and test evidence. Include mobile and desktop screenshots for visual changes with synthetic data.
4. Address review feedback and wait for required checks. Maintainers squash-merge reviewed changes and delete merged branches.

By contributing you agree to license the contribution under the [project license](LICENSE).
