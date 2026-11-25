# overwatchctl — the platform CLI

`overwatchctl` is a small command line for your MonitorCloud hub's API (AccuKnox parity P10.2).
Every verb is one hub route, or a set of them read page by page. The hub's own RBAC decides
what each caller may do. The CLI adds no permission, no auth scheme and no egress.

```sh
python3 -m engine.cnapp_ctl --hub-url https://overwatch.example.internal accounts list
python3 engine/cnapp_ctl.py findings export --org --format sarif -o findings.sarif
```

The module stands alone (stdlib only, no `engine.` import). So the one file runs by path on a
machine that has nothing else of MonitorCloud. This repository has no packaging that gives it
a console script. Alias `overwatchctl` to either form above.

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

A flag takes priority over the environment. The environment takes priority over the config
file (`--config`, `OW_CONFIG`, or `~/.config/overwatch/overwatchctl.json`). The config file is
JSON and **never holds a credential**. A `token`, `password` or `session` key is refused, and
so is any key the table does not name. On POSIX, a token or key file that group or other can
read is refused.

The CLI uses HTTPS only and always verifies TLS. It follows **no redirect**, because a
redirect could carry the credential to another host. An answer over the size cap is refused
whole. It is not parsed in part.

## Credentials (docs/DECISIONS.md, D26)

The hub issues no API token. The CLI sends what your deployment already accepts:

* **`CNAPP_AUTH_MODE=idp`**: the token your identity proxy validates, sent as
  `Authorization: Bearer <token>`. `--auth-header` and `--auth-scheme` change the header and
  the scheme (`--auth-scheme ''` sends the token alone). For an mTLS proxy, use a client
  certificate. This is the same credential the overwatch-scan runner uses for the `ingest`
  tier.
* **`CNAPP_AUTH_MODE=local`**: `overwatchctl login --username alice` asks for the password
  (and the authenticator code when enrolled), or reads them from stdin with
  `--password-stdin` (line 1 the password, line 2 the code). The session is written to a
  0600 file that is tied to that hub's URL. The session in that file is never sent to
  another hub. `logout` ends it on the hub and deletes the file. A session copied into
  `OW_SESSION` is not tied to a hub and goes to whichever hub is configured. A
  single-sign-on account has no password sign-in, and a session lasts at most a week. So
  local mode has no unattended credential until D26 is decided.

A token is never taken from the command line, and nothing the CLI prints contains one:

* Every line goes through one scrubber. The scrubber also knows each secret's JSON-escaped
  form.
* argparse never abbreviates an option (`--token X` is not `--token-file X`) and never prints
  back a value it rejects.
* The name of a missing file is not shown, because it may be a token pasted in the wrong
  place.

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
A wait that reaches its time limit is exit 2, never a pass. The hub answers 202 to
`POST /scans` even when it skips an account it will not scan (not active, another workspace,
outside your groups). The CLI names every skipped account and exits 2.

`rules apply -f FILE` creates each object that has no `id` and updates each one that has an
`id`. An `id` the hub does not hold is a 404. No object is created in its place.
The output of `rules get` can be edited and applied back. An update MERGES: the hub changes
the fields sent and keeps the rest. So a field deleted from the file is not deleted on the
hub. Objects are sent in order, and the first refusal stops the run. If the run is refused
before anything was applied, the exit code is the refusal's own (3, 4, 5). If it is refused
part-way, the exit code is 2, and stdout lists what was applied with the ids it was given.
Add those ids to the file before you run it again. `--dry-run` prints what would be sent
and sends nothing. Policies are configured on the hub (`CNAPP_POLICIES`) and have no write
route.

### `findings export`

* `--view issues` (default): one row per FAIL or WARN resource, from the scan's own results.
  `--view catalog`: one row per check, with its write-up and remediation. The catalog lists
  at most 25 affected resources per check, and each row declares `affected_total` and
  `affected_truncated`.
* `--format json | csv | sarif`, `-o FILE` (default stdout). A file is written atomically
  (a temporary file, then a rename) with mode 0600. Findings are sensitive. If a pipeline
  step that runs as another user must read the file, change the mode yourself, on purpose.
  JSON carries a header with the count, the coverage (scopes read, never scanned, covered
  by an ancestor's scan, excluded, failed) and whether the answer was restricted to your
  visibility groups. SARIF carries the same header in `runs[0].properties.overwatch`, and
  `executionSuccessful: false` when the export is incomplete. In CSV, a cell that a
  spreadsheet would read as a formula gets the prefix `'`. Control characters (an escape
  sequence, a carriage return, a bidirectional override) are replaced with `?`.
* `--org` reads, page by page, every active scope that is in scope. On stderr it names
  every scope it leaves out and says why. Left out by design: not yet onboarded
  (`pending`), switched off (`disabled`), outside the scan's scope (`discovered`,
  `excluded`, `gone`). Left out AND incomplete: a scope where the cloud refused the hub's
  role (`denied`). A scope with no scan of its own is covered when an ancestor was scanned
  (a project inside a scanned organisation). Otherwise it is a gap, and an empty result
  there is never shown as clean. A row from the hub that is not a finding object is counted
  as a gap. It is never dropped without a report.
* If a page fails, no file is written. A file that lacks a page, with nothing to say so,
  looks complete. `--partial-ok` writes the file with the gap declared. The exit is still 2.
* `--fail-on SEVERITY` counts FAIL results at or above the minimum severity, as the scanners
  do. It always judges every RESULT. With `--view catalog` the CLI reads the issues route as
  well. The reason is that a catalog entry's `status` is the status of the first result for
  its check. A check that emits a WARN and then a FAIL shows WARN there.

### Caps the hub does not declare

Three routes return at most a fixed number of rows without saying whether more exist:
`/sbom/snapshots` (200), `/components` (5000) and `/scopes/{uid}/scans` (50). When an
answer has exactly that number of rows, the CLI says it may be cut short and exits 2.
`sbom export` writes nothing unless `--partial-ok` is given. `tests/test_ctl.py` reads the
numbers from the hub's own defaults, so the CLI's numbers cannot differ from the hub's.

### Visibility groups (P0.4)

When the hub marks an answer `X-OverWatch-Visibility: restricted`, the CLI prints a notice
that the result is a subset of the workspace, and an export records it.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | a FAIL at or above `--fail-on` (`findings export`), or the hub's gate blocked (`gate`) |
| 2 | **incomplete** (D5): a 5xx or 429, a timeout, a TLS or connection failure, a redirect (refused), an answer over the size cap or not JSON, a failed page, a list at an undeclared cap, a scope never scanned or refused (`denied`), a row that is not a finding, a scan job that errored or ran longer than `--wait-timeout`, an upload the hub recorded as incomplete, a gate the hub could not verify, a `rules apply` that stopped part-way |
| 3 | the hub refused the credential or the role (401 / 403) |
| 4 | usage: bad arguments or configuration, refused before anything was sent, or a request the hub refused as malformed (400 / 409 / 413 / 422) |
| 5 | not found (404): absent, or outside what you may see; the hub does not say which |

A FAIL at or above `--fail-on` in what **was** read is 1 even when the read was incomplete.
The missing part can only add findings, so the block is already decided. Otherwise anything
incomplete is 2. And 0 is a complete read with nothing at or above the minimum severity.
