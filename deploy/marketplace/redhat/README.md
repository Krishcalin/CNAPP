# Red Hat OpenShift — certified image and Helm chart

MonitorCloud is certified for OpenShift as two components: a **container image** built on Red
Hat's Universal Base Image, and the **Helm chart** `deploy/helm/overwatch-hub`. There is no
Operator. Red Hat lists products managed by Operators or by Helm charts, and a chart is the
simpler choice for a product that has no CRDs.

## What this does

- `Dockerfile.ubi` builds the same hub as the repository's `Dockerfile`, on
  `registry.access.redhat.com/ubi9/python-312`, with the same pinned wheels installed
  `--no-index` from the offline wheelhouse. The build makes no network call except the pull
  of the base image, so it can be built air-gapped in the same way.
- The chart runs under OpenShift's `restricted-v2` SCC with no change: non-root, no privilege
  escalation, every capability dropped, `RuntimeDefault` seccomp, a read-only root
  filesystem, and no `runAsUser` or `fsGroup` on OpenShift (the SCC assigns them). Everything
  the image writes is owned by group 0 and writable by that group. Red Hat's image guidelines
  require this for an arbitrary UID.

## What this does not do

- **It bills nothing, and has no metering code path.** Red Hat Marketplace closed on
  1 April 2025, and Red Hat provides no usage-metering API for third-party software. A
  certified product is listed in the Red Hat Ecosystem Catalog. The sale is the vendor's own
  contract (the annual committed SKU). An OpenShift install sets no marketplace value, so
  the worker sends no usage anywhere.
- It does not certify the AWS/Azure/Google marketplace paths. If a buyer runs the chart on
  OpenShift *and* sets a marketplace value, that is their configuration. It is outside this
  certification.

## Certifying

```bash
# 1. the image (after scripts/build_offline_bundle.sh)
docker build -f deploy/marketplace/redhat/Dockerfile.ubi -t <registry>/overwatch-hub:4.1.0-ubi9 .
docker push <registry>/overwatch-hub:4.1.0-ubi9
preflight check container <registry>/overwatch-hub:4.1.0-ubi9 \
  --submit --pyxis-api-token=<token> --certification-component-id=<id>

# 2. the chart, pointed at the certified image
#    (chart-testing installs it on the cluster your kubeconfig names)
chart-verifier verify deploy/helm/overwatch-hub \
  --chart-set image.repository=<registry>/overwatch-hub,image.tag=4.1.0-ubi9
```

This was run here with chart-verifier 1.16.1 and every check that needs neither a cluster nor
a certified image (`-x chart-testing,images-are-certified`). All mandatory checks PASS.
`signature-is-valid` is SKIPPED, because the chart is unsigned. The verifier accepts that.

Then submit the chart, with its verifier report, as a pull request to
`openshift-helm-charts/charts` under `charts/partners/<org>/overwatch-hub/` (the `OWNERS` file
there is created through Red Hat Partner Connect).

## Requirements checked against Red Hat's documentation (2026-11)

| Requirement | Answered by |
|---|---|
| `is-helm-v3`: Chart.yaml `apiVersion: v2` | `Chart.yaml` |
| `has-kubeversion` | `kubeVersion: ">=1.27.0-0"` |
| `required-annotations-present`: `charts.openshift.io/name` | `Chart.yaml` annotations (plus provider, supportURL, archs) |
| `contains-values` and `contains-values-schema` | `values.yaml`, `values.schema.json` |
| `contains-test` / `chart-testing`: a test in `templates/tests` | `templates/tests/test-connection.yaml` (`helm.sh/hook: test`) |
| `has-readme`, `has-notes` | `README.md`, `templates/NOTES.txt` |
| `not-contains-crds`, `not-contain-csi-objects` | no CRDs; the Google `Application` CR renders only where its CRD exists |
| `helm-lint` | `helm lint --strict` passes |
| `images-are-certified` | every container, the test pod included, runs the hub image; certify the UBI image first |
| `signature-is-valid` | the chart is unsigned, which the verifier reports as SKIPPED and accepts |
| preflight `HasRequiredLabel`: `name`, `vendor`, `version`, `release`, `summary`, `description`, `maintainer` | `Dockerfile.ubi` labels, none naming Red Hat (`HasNoProhibitedLabels`) |
| `HasLicense`: a non-empty file in `/licenses` | `COPY LICENSE /licenses/LICENSE` |
| `RunAsNonRoot` | `USER 1001` |
| `BasedOnUbi`, `HasSupportedRedHatBaseImage` | `ubi9/python-312` (generally available) |
| `LayerCountAcceptable` (< 40) | 16 layers in all (4 in the base, 12 added) |
| Arbitrary UID: group 0 owns and can write what the process writes | `chgrp -R 0 ... && chmod -R g=u ...` |

**Measured during the slice (2026-11).** `Dockerfile.ubi` was built from a stub context (the
real application tree, an empty wheelhouse, a stub SPA), pushed to a local registry, and run
through `preflight check container` (quay.io/opdev/preflight:stable). Every container check
passed: HasLicense, HasUniqueTag, LayerCountAcceptable, HasNoProhibitedPackages,
HasRequiredLabel, HasNoProhibitedLabels, RunAsNonRoot, HasModifiedFiles, BasedOnUbi,
HasProhibitedContainerName and HasSupportedRedHatBaseImage. A container started as an
arbitrary UID in group 0 could write `/data`. The full image adds only the pinned wheels to
the virtualenv, which no RPM owns.

Not measured here: whether `chart-testing` passes on a live OpenShift cluster (it needs one).
Red Hat also scans the image for important and critical vulnerabilities in Red Hat
components at submission. This repository cannot run that test.
