# MonitorCloud scan: Jenkins shared library

`vars/overwatchScan.groovy` is a global step. It runs the shared docker-run script, carried
as the library resource `resources/io/overwatch/ci/overwatch-docker-run.sh`, which is a
byte-for-byte copy of `deploy/ci/common/overwatch-docker-run.sh`. The agent needs a docker
CLI and daemon.

## Install

Add a Global Pipeline Library under *Manage Jenkins > System*:

* **Name:** `overwatch-ci`.
* **Retrieval:** Modern SCM, pointing at the MonitorCloud repository.
* **Library path:** `deploy/ci/jenkins`.

Load it at a commit, not a branch. The pipeline auditor's JK-02 reports an unversioned
library.

```groovy
@Library('overwatch-ci@<commit sha>') _

pipeline {
  agent { label 'docker' }
  stages {
    stage('MonitorCloud') {
      steps {
        overwatchScan(
          runnerImage: 'registry.example.internal/overwatch-scan@sha256:<64 hex>',
          hubUrl: 'https://overwatch.example.internal',
          accountId: '123456789012',
          tokenCredentialsId: 'overwatch-ingest-token',   // Secret text
          saltCredentialsId: 'overwatch-secret-salt',     // Secret text, optional
          failOn: 'HIGH')
      }
    }
  }
}
```

## The secret

`tokenCredentialsId` names a **Secret text** credential. The step binds it with
`withCredentials`, so Jenkins masks it in the log. It reaches the container by name only
(`docker run -e OW_TOKEN`). It is never interpolated into a Groovy string and never put on
a command line.

## What it guarantees

* `runnerImage` must be pinned by digest. A tag stops the build with `error()` before
  anything runs.
* An unknown setting stops the build, so a misspelt key fails rather than being ignored.
* Every value travels through `withEnv`, and the `sh` script is a single-quoted Groovy
  string. No value is spliced into shell source.
* Exit codes are not masked. `0` returns `0`. `1` (findings at or above `failOn`) and `2`
  (INCOMPLETE, never a pass) fail the build with `error()`. Nothing catches the error,
  marks the build UNSTABLE or continues. To let findings through, pass `failOn: 'none'`.
  Do not catch the exit-1 error: a run that found something and also failed to deliver
  exits 1 (D5: a breach takes precedence), so catching 1 would pass it.

Settings: `runnerImage`, `path`, `hubUrl`, `accountId`, `tokenCredentialsId`,
`saltCredentialsId`, `workspaceId`, `targetResource`, `hubCaFile`, `failOn`, `offline`,
`trivyDbRepository`, `trivyCacheDir`, `image`, `imageArchive`, `engines`, `skipEngines`,
`opengrepRules`, `out`. They are described in `vars/overwatchScan.txt`.

## Assumed, not observed

No Jenkins controller has run this library. The test suite does the following:

* extracts the `withEnv` list, the credential bindings and the `sh` script from the Groovy
  source;
* evaluates them for a set of inputs;
* runs the script under `sh -xe`, as Jenkins' `sh` step does.

Not observed: that `libraryResource`, `pwd(tmp: true)` and `writeFile` behave as written
on your Jenkins version.
