# Dev tooling

> Part of Tessera, licensed under Apache-2.0.

One task runner holds every command a developer needs, so nobody has to remember ad hoc shell commands, and nothing in the toolchain can contact a real target.

## Task runner

Use [Task](https://taskfile.dev) (go-task) with a single `Taskfile.yml` at the repo root. Every public task has a one-line `desc`, so `task --list` documents it.

**Tasks to create:**

| Task | What it does | Notes |
| --- | --- | --- |
| `setup` | Install Go and frontend dependencies, create `.env` from `.env.example` if missing | Never prints key values |
| `build` | Build the frontend and embed it, then build the Go binary | |
| `test` | Run all tests | Synthetic fixtures only; no network |
| `lint` | `golangci-lint`, `go vet`, and the custom rule that no package outside `transport` makes outbound calls | |
| `format` | Auto-format Go and TypeScript | |
| `check-secrets` | Run [gitleaks](https://github.com/gitleaks/gitleaks) over the full git history and uncommitted changes, then the project's own key patterns | Fails on any finding; never prints values. CI also runs gitleaks on every push in a separate Secret scan workflow |
| `check-licences` | List dependency licences and fail on any not compatible with Apache-2.0 | |
| `check-data` | Fail if scan data, databases, logs, reports or captures are tracked by git | |
| `check-scope` | Static check that the scope chokepoint is intact: no outbound network import outside `transport` | Core safety invariant |
| `run` | Start the platform locally against a local database | |
| `seed-demo` | Load synthetic demo assets and findings for the dashboard | Reserved example values only, never real data |

**Tasks that must never exist:** anything that runs a scan against a host given on the command line without a warrant; anything that sends an exploit or payload; anything that prints secrets or the `.env` file; anything that publishes scan results anywhere.

## Continuous integration

Run on every pull request and push to main: `test`, `lint`, `check-secrets`, `check-licences`, `check-data` and `check-scope`. In the GitHub repository settings, turn on secret scanning with push protection and Dependabot alerts.

## Optional read-only MCP server (later phase)

After the dashboard, an optional local MCP server may expose read-only questions ("what is my current posture?", "which findings are critical?") to an assistant. Off by default, local stdio only, never exposed to the network, read-only, and never able to start a scan, change a warrant or reveal keys. Every call is logged.
