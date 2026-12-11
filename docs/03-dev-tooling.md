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
| `check-scope` | Static check that the scope chokepoint is intact: nothing outside `transport` can reach a network, start a program or run native code | Core safety invariant. See below |
| `run` | Start the platform locally against a local database | |
| `seed-demo` | Load synthetic demo assets and findings for the dashboard | Reserved example values only, never real data |

**Tasks that must never exist:** anything that runs a scan against a host given on the command line without a warrant; anything that sends an exploit or payload; anything that prints secrets or the `.env` file; anything that publishes scan results anywhere.

## What `check-scope` refuses

`check-scope` reads the source of every Go file that is not a test, including the build tools under `tools/` and any Go code under `frontend/`, since all of it is compiled with the module and can be imported from anywhere. Test files are skipped: they are not part of the binary and never reach a real network. `node_modules`, `vendor` and frontend build output are skipped too, and importing one of our own packages from there is refused.

**Outside `internal/transport`:**

- Importing `net` or `net/http`. `internal/api` and `cmd/tessera` may, to serve, but even they may not use anything that dials or looks a name up: clients, dialers, resolvers, `net.Resolve*Addr`, connections built from a file descriptor, and packet listeners (`ListenUDP`, `ListenPacket` and friends), because a packet socket can send to any address.
- Dialing with `crypto/tls` (`Dial`, `DialWithDialer`, `Dialer`, `Client`). Naming what a handshake returned, such as `tls.ConnectionState` and the version constants, is fine.
- Using `syscall` for anything but signals.
- Other clients: `net/smtp`, `net/rpc`, `net/textproto`, `log/syslog` and the like.
- Importing a package from outside the standard library and this module, until it has been reviewed and listed in `reviewedThirdParty` in `tools/checkscope`. A review reads what the package does and confirms it cannot open a connection, start a program or load native code. The list starts empty, and an entry is added in its own commit with the reason.
- A dot import (`import . "net/http"`) of any of the above, because it hides which names are used.

**Anywhere, `internal/transport` included:** `os/exec`, `os.StartProcess`, `syscall.Exec`, `plugin` and `net/http/cgi` (another program's traffic would not pass the transport), `import "C"` and native source files such as `.c`, `.h` and `.s`, `//go:linkname` and `//go:cgo_` directives, and symlinks, which can hide code from the check.

The linter mirrors this: `net/http` is denied outside `internal/transport`, `internal/api` and `cmd/tessera`, and `net/http/httputil` (its reverse proxy dials on its own) is denied outside `internal/transport`.

Only the `internal/transport` package itself is exempt from the first list. A package below it, or any other directory, is checked like the rest, because the tests that guard `transport` read only that one directory. If the check refuses something you need, the answer is to do it through `transport`, not to widen the check.

## Continuous integration

Run on every pull request and push to main: `test`, `lint`, `check-secrets`, `check-licences`, `check-data` and `check-scope`. In the GitHub repository settings, turn on secret scanning with push protection and Dependabot alerts.

## Optional read-only MCP server (later phase)

After the dashboard, an optional local MCP server may expose read-only questions ("what is my current posture?", "which findings are critical?") to an assistant. Off by default, local stdio only, never exposed to the network, read-only, and never able to start a scan, change a warrant or reveal keys. Every call is logged.
