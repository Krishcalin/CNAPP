# overwatchctl — the platform CLI

`overwatchctl` is a thin command line over your MonitorCloud hub's API (AccuKnox parity P10.2).
Every verb is one hub route, or a page set of them, and the hub's own RBAC decides what each
caller may do: the CLI adds no permission, no auth scheme and no egress.

```sh
python3 -m engine.cnapp_ctl --hub-url https://overwatch.example.internal accounts list
python3 engine/cnapp_ctl.py findings export --org --format sarif -o findings.sarif
```

The module is standalone (stdlib only, no `engine.` import), so the one file runs by path on a
machine that has nothing else of MonitorCloud. There is no packaging in this repository to give
it a console script; alias `overwatchctl` to either form above.

## Connecting

| Setting | Flag | Environment | Config file key |
|---|---|---|---|
| hub URL (the console's URL; **no default host**) | `--hub-url` | `OW_HUB_URL` | `hub_url` |
| workspace (`X-Workspace-Id`) | `--workspace` | `OW_WORKSPACE` | `workspace` |
| private CA | `--ca-file` | `OW_HUB_CA_FILE` | `ca_file` |
| token (idp mode) | `--token-file` | `OW_TOKEN`, `OW_TOKEN_FILE` | `token_file` |
| header and scheme for the token | `--auth-header`, `--auth-scheme` | `OW_AUTH_HEADER`, `OW_AUTH_SCHEME` | `auth_header`, `auth_scheme` |
| client certificate (mTLS proxy) | `--client-cert`, `--client-key` | `OW_CLIENT_CERT`, `OW_CLIENT_KEY` | `client_cert`, `client_key` |
| local sign-in session | `--session-file` | `OW_SESSION`, `OW_SESSION_FILE` | `session_file` |
| timeouts and size cap | `--timeout` (per socket operation, 30 s), `--max-time` (per request, 600 s), `--max-response-mb` (256) | | `timeout`, `max_time`, `max_response_mb` |

A flag beats the environment, which beats the config file (`--config`, `OW_CONFIG`, or
`~/.config/overwatch/overwatchctl.json`). The config file is JSON and **never holds a
credential**: a `token`, `password` or `session` key is refused, and so is any key the table
does not name. A token or key file readable by group or other is refused on POSIX.

HTTPS only, TLS always verified, **no redirect followed** (a redirect could carry the
credential to another host), and an answer over the size cap is refused whole rather than
parsed in part.

## Credentials (docs/DECISIONS.md, D26)

The hub mints no API token. The CLI presents what your deployment already accepts:

* **`CNAPP_AUTH_MODE=idp`**: the token your identity proxy validates, sent as
  `Authorization: Bearer <token>`. `--auth-header` and `--auth-scheme` change the header and
  the scheme (`--auth-scheme ''` sends the bare token). A client certificate covers an mTLS
  proxy. This is the same credential the overwatch-scan runner uses for the `ingest` tier.
* **`CNAPP_AUTH_MODE=local`**: `overwatchctl login --username alice` asks for the password
  (and the authenticator code when enrolled), or reads them from stdin with
  `--password-stdin` (line 1 the password, line 2 the code). The session is written to a
  0600 file bound to that hub's URL, and that file's session is never sent to another hub.
  `logout` ends it on the hub and deletes the file. A session copied into `OW_SESSION`
  carries no such binding and goes to whichever hub is configured. A single-sign-on account
  has no password sign-in, and a session lasts at most a week: there is no unattended
  credential in local mode until D26 is decided.

A token is never taken from the command line, and nothing the CLI prints carries one: every
line goes through one scrubber (which also knows each secret's JSON-escaped form), argparse
never abbreviates an option (`--token X` is not `--token-file X`) and never echoes a value
it rejects, and a missing file's name is not shown (it may be a token pasted in the wrong
place).

## Verbs

| Verb | Route | Role the hub requires |
|---|---|---|
| `whoami` | `GET /api/me/visibility` | auditor |
| `login`, `logout` | `POST /api/auth/login`, `/api/auth/logout` | (local mode) |
| `accounts list [--status S] [--health H]`, `accounts get ID` | `GET /api/accounts[/{id}]` | auditor |
| `scopes list [--provider P]`, `scopes get UID` | `GET /api/scopes[/{uid}]` | auditor |
| `scan trigger --account ID... \| --all` | `POST /api/scans`, then `GET /api/scans/{job}` per job | analyst |
| `scan trigger --scope UID` (another cloud) | `POST /api/scopes/{uid}/scans` | admin |
| `scan status JOB [--scope UID]` | `GET /api/scans/{job}`, `GET /api/scopes/{uid}/scans` | auditor |
| `findings export --account ID \| --scope UID \| --org` | `GET /api/scopes/{uid}/findings` or `/catalog`, `GET /api/scopes` | auditor |
| `sbom subjects \| snapshots \| diff \| export --account ID` | `GET /api/accounts/{id}/sbom/...`, `/components` | auditor |
| `policies list`, `policies get ID` | `GET /api/policies` | auditor |
| `rules list \| get \| apply --kind controls\|correlation\|workflow\|frameworks` | the kind's list / get / create / update routes | auditor to read, admin to apply |
| `ingest --account ID FILE` | `POST /api/accounts/{id}/ingest` | ingest |
| `gate --account ID FILE` | `POST /api/accounts/{id}/ingest/gate` | ingest |

`scan trigger` and `scan status` take `--wait` (with `--wait-timeout` and `--poll-interval`).
A wait that runs out is exit 2, never a pass. The hub answers 202 to `POST /scans` even when
it skips an account it will not scan (not active, another workspace, outside your groups);
the CLI names every skipped account and exits 2.

`rules apply -f FILE` creates each object without an `id` and updates each one with an
`id`; an `id` the hub does not hold is a 404, never a silent create. The output of
`rules get` can be edited and applied back. An update MERGES (the hub changes the fields
sent and keeps the rest), so a field deleted from the file is not deleted on the hub.
Objects are sent in order and the first refusal stops the run: refused before anything was
applied, the exit is the refusal's own (3, 4, 5); refused part-way, it is 2, and stdout
lists what was applied with the ids it was given, so add those ids to the file before
running it again. `--dry-run` prints what would be sent and sends nothing. Policies are
configured on the hub (`CNAPP_POLICIES`) and have no write route.

### `findings export`

* `--view issues` (default): one row per FAIL or WARN resource, from the scan's own results.
  `--view catalog`: one row per check, with its write-up and remediation; the catalog lists
  at most 25 affected resources per check, and each row declares `affected_total` and
  `affected_truncated`.
* `--format json | csv | sarif`, `-o FILE` (default stdout). A file is written atomically
  (a temporary file, then a rename) with mode 0600: findings are sensitive, so loosen it
  deliberately if a pipeline step running as another user must read it. JSON carries a
  header with the count, the coverage (scopes read, never scanned, covered by an ancestor's
  scan, excluded, failed) and whether the answer was restricted to your visibility groups.
  SARIF carries the same header in `runs[0].properties.overwatch`, and
  `executionSuccessful: false` when the export is incomplete. CSV prefixes a cell a
  spreadsheet would read as a formula with `'` and replaces control characters (an escape
  sequence, a carriage return, a bidirectional override) with `?`.
* `--org` pages through every active, in-scope scope, and names on stderr every scope it
  leaves out and why. Left out by design: not yet onboarded (`pending`), switched off
  (`disabled`), outside the scan's scope (`discovered`, `excluded`, `gone`). Left out AND
  incomplete: a scope the cloud refused the hub's role on (`denied`). A scope with no scan
  of its own is covered when an ancestor was scanned (a project inside a scanned
  organisation); otherwise it is a gap, and an empty result there is never presented as
  clean. A row the hub serves that is not a finding object is counted as a gap, never
  dropped quietly.
* A failed page means no file is written, because a file that silently lacks a page reads as
  complete. `--partial-ok` writes it with the gap declared; the exit is still 2.
* `--fail-on SEVERITY` counts FAIL results at or above the floor, as the scanners do, and
  always judges every RESULT: with `--view catalog` the CLI reads the issues route as well,
  because a catalog entry's `status` is the first result's for its check (a check that
  emits a WARN and then a FAIL reads WARN there).

### Caps the hub does not declare

Three routes return at most a fixed number of rows without saying whether more exist:
`/sbom/snapshots` (200), `/components` (5000) and `/scopes/{uid}/scans` (50). When an
answer comes back at that number the CLI says it may be truncated and exits 2; `sbom export`
writes nothing unless `--partial-ok` is given. The numbers are read from the hub's own
defaults by `tests/test_ctl.py`, so they cannot drift.

### Visibility groups (P0.4)

When the hub marks an answer `X-OverWatch-Visibility: restricted`, the CLI prints a notice
that the result is a subset of the workspace, and an export records it.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | a FAIL at or above `--fail-on` (`findings export`), or the hub's gate blocked (`gate`) |
| 2 | **incomplete** (D5): a 5xx or 429, a timeout, a TLS or connection failure, a redirect (refused), an answer over the size cap or not JSON, a failed page, a list at an undeclared cap, a scope never scanned or refused (`denied`), a row that is not a finding, a scan job that errored or outlived `--wait-timeout`, an upload the hub recorded as incomplete, a gate the hub could not verify, a `rules apply` that stopped part-way |
| 3 | the hub refused the credential or the role (401 / 403) |
| 4 | usage: bad arguments or configuration, refused before anything was sent, or a request the hub refused as malformed (400 / 409 / 413 / 422) |
| 5 | not found (404): absent, or outside what you may see; the hub does not say which |

A FAIL at or above `--fail-on` in what **was** read is 1 even when the read was incomplete:
the missing part can only add findings, so the block is already decided. Otherwise anything
incomplete is 2, and 0 is a complete read with nothing at or above the floor.
