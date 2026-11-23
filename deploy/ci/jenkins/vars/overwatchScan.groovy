// overwatchScan: the MonitorCloud scan step for Jenkins pipelines (AccuKnox parity P1.2).
//
//   @Library('overwatch-ci@<commit sha>') _
//   overwatchScan(
//       runnerImage: 'registry.example.internal/overwatch-scan@sha256:<64 hex>',
//       hubUrl: 'https://overwatch.example.internal',
//       accountId: '123456789012',
//       tokenCredentialsId: 'overwatch-ingest-token',     // a "Secret text" credential
//       failOn: 'HIGH')
//
// It runs resources/io/overwatch/ci/overwatch-docker-run.sh, the script every host-docker
// wrapper shares (tests/test_ci_wrappers.py holds this copy to deploy/ci/common byte for
// byte). The agent needs a docker CLI and daemon.
//
//   * The runner image must be pinned by digest; a tag is refused before anything runs.
//   * The token is bound with withCredentials and reaches the container by NAME
//     (docker run -e OW_TOKEN). It is never interpolated into a Groovy string and never
//     on a command line.
//   * Every other value travels through withEnv and is expanded by the shell from the
//     environment; the sh step's script is a single-quoted Groovy string, so no value is
//     ever spliced into shell source (no Groovy-interpolation injection).
//   * Exit codes are not masked: 0 returns 0; 1 (findings at or above failOn) and
//     2 (INCOMPLETE, never a pass) fail the build with error(). Nothing here catches,
//     marks the build UNSTABLE, or continues. Wrap the call yourself if you mean to.

def call(Map config = [:]) {
    List known = ['runnerImage', 'path', 'hubUrl', 'accountId', 'tokenCredentialsId',
                  'saltCredentialsId', 'workspaceId', 'targetResource', 'hubCaFile', 'failOn',
                  'offline', 'trivyDbRepository', 'trivyCacheDir', 'image', 'imageArchive',
                  'engines', 'skipEngines', 'opengrepRules', 'out']
    for (String key in config.keySet()) {
        if (!known.contains(key)) {
            error("overwatchScan: unknown setting '${key}' (known: ${known.join(', ')})")
        }
    }
    String runnerImage = (config.runnerImage ?: '').toString()
    if (!(runnerImage ==~ /[A-Za-z0-9][^\s@]*@sha256:[0-9a-f]{64}/)) {
        error('overwatchScan: runnerImage must be pinned by digest ' +
              '(registry/overwatch-scan@sha256:<64 hex>); a tag can move')
    }
    if (config.hubUrl && !config.tokenCredentialsId) {
        error('overwatchScan: hubUrl needs tokenCredentialsId, a Secret text credential ' +
              'holding the ingest token')
    }

    String dir = pwd(tmp: true)
    String launcher = "${dir}/overwatch-docker-run.sh"
    writeFile(file: launcher, text: libraryResource('io/overwatch/ci/overwatch-docker-run.sh'))

    List envs = [
        "OW_DOCKER_RUN=${launcher}",
        "OW_RUNNER_IMAGE=${runnerImage}",
        "OW_SRC=${config.path ?: '.'}",
        "OW_HUB_URL=${config.hubUrl ?: ''}",
        "OW_ACCOUNT=${config.accountId ?: ''}",
        "OW_WORKSPACE=${config.workspaceId ?: ''}",
        "OW_TARGET_RESOURCE=${config.targetResource ?: ''}",
        "OW_HUB_CA_FILE=${config.hubCaFile ?: ''}",
        "OW_FAIL_ON=${config.failOn ?: 'none'}",
        "OW_OFFLINE=${config.offline == null ? 'false' : config.offline}",
        "OW_TRIVY_DB_REPOSITORY=${config.trivyDbRepository ?: ''}",
        "OW_TRIVY_CACHE_DIR=${config.trivyCacheDir ?: ''}",
        "OW_IMAGE=${config.image ?: ''}",
        "OW_IMAGE_ARCHIVE=${config.imageArchive ?: ''}",
        "OW_ENGINES=${config.engines ?: ''}",
        "OW_SKIP_ENGINES=${config.skipEngines ?: ''}",
        "OW_OPENGREP_RULES=${config.opengrepRules ?: ''}",
        "OW_OUT=${config.out ?: ''}",
    ]
    List creds = []
    if (config.tokenCredentialsId) {
        creds.add(string(credentialsId: config.tokenCredentialsId, variable: 'OW_TOKEN'))
    }
    if (config.saltCredentialsId) {
        creds.add(string(credentialsId: config.saltCredentialsId, variable: 'OW_SECRET_SALT'))
    }

    int rc = 0
    withEnv(envs) {
        withCredentials(creds) {
            rc = sh(script: 'sh "$OW_DOCKER_RUN"', returnStatus: true, label: 'MonitorCloud scan')
        }
    }
    if (rc == 0) {
        return 0
    }
    if (rc == 1) {
        error("overwatchScan: exit 1, findings at or above failOn")
    }
    if (rc == 2) {
        error("overwatchScan: exit 2, INCOMPLETE: an engine or a delivery did not complete, " +
              "which is never a pass")
    }
    error("overwatchScan: exit ${rc}")
}
