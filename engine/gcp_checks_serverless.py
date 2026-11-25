"""GCP serverless checks: Cloud Functions, Cloud Run, App Engine and Cloud Build.

Read from Cloud Asset Inventory: ``functions`` and ``function_iam`` (both generations),
``run_services`` and ``run_service_iam``, ``appengine``, ``cloudbuild_triggers``.

The public-invoker checks read the IAM policy of the function or service: an
``allUsers`` binding to the invoker role is the exposure; the ingress setting is the
network side of the same question and is reported separately, because a function can be
public by IAM and internal-only by ingress (reachable by anyone inside the VPC) or the
reverse.
"""
from __future__ import annotations

from typing import Dict, List, Mapping, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-SERVERLESS"
INVOKER_ROLES = ("roles/cloudfunctions.invoker", "roles/run.invoker", "roles/cloudfunctions.developer",
                 "roles/cloudfunctions.admin", "roles/run.admin", "roles/run.developer")

_D = [
    G.define("GCP-FN-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud functions remove-iam-policy-binding <FUNCTION> --region=<REGION> "
             "--member=allUsers --role=roles/cloudfunctions.invoker",
             "The Cloud Function's IAM policy lets allUsers or allAuthenticatedUsers invoke "
             "it. Anyone on the internet can then call it, and the function runs with its "
             "service account's permissions. An unauthenticated public function on a "
             "privileged account lets anyone run a command remotely through a URL. Google's "
             "threat reports name public cloudfunctions.net endpoints that named actors "
             "abused to host malware and phishing. A public invoker is also how those "
             "endpoints could be reached.",
             "Anyone can run the function with its service account's permissions.",
             ("Read the policy: gcloud functions get-iam-policy <FUNCTION> --region=<REGION>.",
              "Remove the public binding and grant invoker to the specific callers "
              "(a service account, IAP, API Gateway).",
              "If the function must be public, make sure it runs as a service account with "
              "no permissions beyond what the handler needs (GCP-FN-03)."),
             "function_iam", "read the IAM policies of functions"),
    G.define("GCP-FN-02", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud functions deploy <FUNCTION> --ingress-settings=internal-only",
             "The Cloud Function accepts traffic from the internet (ingress ALLOW_ALL). "
             "Ingress is the network layer of the function's exposure. With internal-only, "
             "a function that allUsers can invoke by mistake still cannot be reached from "
             "outside the VPC. Functions called only by other Google Cloud services or from "
             "the VPC should not be routable from the internet at all.",
             "The function's endpoint is routable from the internet.",
             ("Set internal-only ingress: gcloud functions deploy <FUNCTION> "
              "--ingress-settings=internal-only (or internal-and-gclb behind a load balancer).",
              "Attach a VPC connector where callers are in the VPC.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-FN-03", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud functions deploy <FUNCTION> --service-account=<DEDICATED_SA>",
             "The Cloud Function runs as the App Engine or Compute Engine default service "
             "account, which Google grants roles/editor on the project. Any request that "
             "makes the function misbehave (an injection in its input, a dependency "
             "vulnerability) then runs with project-editor permissions, and a public "
             "function (GCP-FN-01) gives that to the internet. Each function should run as a "
             "dedicated account with only the permissions its code uses.",
             "A compromised function has project-editor permissions.",
             ("Create a dedicated service account with the roles the function uses.",
              "Redeploy with --service-account=<DEDICATED_SA>.",
              "Remove roles/editor from the default accounts once nothing depends on it."),
             "functions", "list Cloud Functions"),
    G.define("GCP-FN-04", SECTION, "LOW", G.IN_TRANSIT,
             "gcloud functions deploy <FUNCTION> --security-level=secure-always",
             "The HTTP-triggered Cloud Function accepts plain HTTP (security level "
             "SECURE_OPTIONAL). A caller that uses plain HTTP sends the request, including any "
             "credential in it, without encryption and receives the response the same way. "
             "secure-always redirects HTTP to HTTPS so an unencrypted call cannot succeed.",
             "The function can be called over unencrypted HTTP.",
             ("Redeploy with --security-level=secure-always.",
              "Update every caller to the HTTPS URL.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-RUN-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud run services remove-iam-policy-binding <SERVICE> --region=<REGION> "
             "--member=allUsers --role=roles/run.invoker",
             "The Cloud Run service's IAM policy lets allUsers invoke it. Anyone on the "
             "internet can then send requests to the container, which runs with its "
             "service account's permissions. An unauthenticated service on the default "
             "compute account gives project-editor access through a URL. Public services "
             "should be deliberate, placed behind a load balancer with Cloud Armor, and run "
             "as an account with minimal privileges.",
             "Anyone can call the service with its service account's permissions.",
             ("Read the policy: gcloud run services get-iam-policy <SERVICE> --region=<REGION>.",
              "Remove allUsers and grant run.invoker to the specific callers, or put IAP in front.",
              "If the service must be public, run it as a dedicated minimal service account "
              "(GCP-RUN-03) and set ingress to internal-and-cloud-load-balancing with Cloud Armor."),
             "run_service_iam", "read the IAM policies of Cloud Run services"),
    G.define("GCP-RUN-02", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud run services update <SERVICE> --region=<REGION> --ingress=internal",
             "The Cloud Run service accepts traffic from the internet (ingress all). As with "
             "functions, ingress is the network layer of exposure. A service meant for other "
             "services or the VPC should not have an internet-routable endpoint. A service "
             "meant for the public should be behind an external load balancer (ingress "
             "internal-and-cloud-load-balancing) where Cloud Armor and IAP apply.",
             "The service's run.app endpoint is routable from the internet.",
             ("Set ingress: gcloud run services update <SERVICE> --region=<REGION> "
              "--ingress=internal (or internal-and-cloud-load-balancing).",
              "Put public services behind an external HTTPS load balancer and Cloud Armor.",
              "Re-run the scan."),
             "run_services", "list Cloud Run services"),
    G.define("GCP-RUN-03", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud run services update <SERVICE> --region=<REGION> --service-account=<DEDICATED_SA>",
             "The Cloud Run service runs as the Compute Engine default service account, which "
             "Google grants roles/editor on the project. A vulnerability in the container, "
             "or a public invoker binding, then gives project-editor permissions. Each "
             "service should run as a dedicated account with only the roles its code uses.",
             "A compromised service has project-editor permissions.",
             ("Create a dedicated service account with the roles the service uses.",
              "Update the service: gcloud run services update <SERVICE> --region=<REGION> "
              "--service-account=<DEDICATED_SA>.",
              "Remove roles/editor from the default account once nothing depends on it."),
             "run_services", "list Cloud Run services"),
    G.define("GCP-RUN-04", SECTION, "LOW", G.INTEGRITY,
             "gcloud run services update <SERVICE> --region=<REGION> --binary-authorization=default",
             "The Cloud Run service does not enforce Binary Authorization, so any image from "
             "any registry can be deployed to it. Binary Authorization requires images to "
             "carry the pipeline's attestations before they run. This is the supply-chain "
             "control against a compromised registry or an image pushed from a laptop.",
             "Unsigned, unscanned images can be deployed to the service.",
             ("Define a Binary Authorization policy with the pipeline's attestor.",
              "Enable it: gcloud run services update <SERVICE> --region=<REGION> "
              "--binary-authorization=default.",
              "Re-run the scan."),
             "run_services", "list Cloud Run services"),
    G.define("GCP-GAE-01", SECTION, "LOW", G.AUTHZ,
             "gcloud iap web enable --resource-type=app-engine",
             "The App Engine application is not protected by Identity-Aware Proxy. Without "
             "IAP, anyone can reach every version's URL, and the application must do all "
             "authentication itself. IAP puts Google sign-in and IAM authorization in "
             "front of the whole application. Then one missing authentication check does "
             "not make an internal tool public.",
             "The application relies entirely on its own authentication.",
             ("Enable IAP for App Engine: gcloud iap web enable --resource-type=app-engine.",
              "Grant roles/iap.httpsResourceAccessor to the users and groups who need access.",
              "Apply this to applications meant for internal users."),
             "appengine", "list App Engine resources"),
    G.define("GCP-CB-01", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud builds triggers update <TRIGGER> --service-account=projects/<PROJECT>/"
             "serviceAccounts/<DEDICATED_SA>",
             "The Cloud Build trigger runs builds as the legacy Cloud Build service account "
             "(no serviceAccount set), which holds broad project permissions. These include "
             "the ability to push to Artifact Registry and, historically, to impersonate other "
             "accounts. Orca's Bad.Build research showed a principal with only "
             "cloudbuild.builds.create reaching the build account's token and tampering with "
             "the images the organization deploys. A trigger-specific account with only the "
             "permissions the build needs removes that route.",
             "Anyone who can start a build gets the build account's broad permissions.",
             ("Create a build service account with the narrow roles the pipeline needs.",
              "Set it on the trigger: gcloud builds triggers update <TRIGGER> "
              "--service-account=projects/<PROJECT>/serviceAccounts/<DEDICATED_SA>.",
              "Audit who holds cloudbuild.builds.create and cloudbuild.builds.editor."),
             "cloudbuild_triggers", "list Cloud Build triggers"),
    G.define("GCP-FN-05", SECTION, "LOW", G.BOUNDARY,
             "gcloud functions deploy <FUNCTION> --vpc-connector=<CONNECTOR> --egress-settings=all-traffic",
             "The Cloud Function's outbound traffic does not go through the VPC. It has no "
             "Serverless VPC Access connector, or the connector carries only private ranges "
             "while internet-bound traffic leaves directly from Google's shared egress. The "
             "function's egress is then outside every control the VPC has: no firewall egress "
             "rules, no Cloud NAT with a fixed address, no VPC Flow Logs, no Cloud Armor or "
             "DNS policy. A function that is made to misbehave (a dependency with a "
             "backdoor, an injection in its input) can send whatever it holds to any "
             "host, and nothing records the connection. Prowler, CloudSploit and Steampipe "
             "all flag a function without a connector.",
             "Function egress bypasses VPC firewall rules, NAT and flow logs.",
             ("Create a Serverless VPC Access connector in the function's region.",
              "Redeploy: gcloud functions deploy <FUNCTION> --vpc-connector=<CONNECTOR> "
              "--egress-settings=all-traffic, and route egress through Cloud NAT with firewall "
              "egress rules.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-FN-06", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud functions deploy <FUNCTION> --set-secrets=<VAR>=<SECRET>:latest "
             "--remove-env-vars=<VAR>",
             "The Cloud Function carries an environment variable whose name says it is a "
             "secret (a key, token, password or credential) with a literal value. The "
             "function's configuration, including every environment variable's value, is "
             "returned to anyone with cloudfunctions.functions.get. It is exported by Cloud "
             "Asset Inventory and Terraform state, and it appears in deployment logs. A "
             "credential there is held by every viewer of the project. CIS GCP "
             "Foundations 1.18 asks that secrets be mounted from Secret Manager instead. "
             "That keeps the value out of configuration and audits every read of it. This "
             "check matches the variable NAME only and never records the value.",
             "A credential is readable by everyone who can view the function's configuration.",
             ("Create the secret in Secret Manager and grant the function's service account "
              "secretmanager.secretAccessor on it.",
              "Redeploy with --set-secrets=<VAR>=<SECRET>:latest and --remove-env-vars=<VAR>, "
              "then rotate the credential that was exposed.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-FN-07", SECTION, "MEDIUM", G.PATCHING,
             "gcloud functions deploy <FUNCTION> --runtime=<SUPPORTED_RUNTIME>",
             "The Cloud Function runs on a runtime Google has decommissioned. Google's Cloud "
             "Functions runtime support schedule lists Node.js 6, 8, 10, 12, 14 and 16, Python "
             "3.7 and 3.8, Go 1.11, 1.13 and 1.16, Ruby 2.6 and 2.7, .NET Core 3.1 and PHP 7.4 as "
             "past their decommission date. The language runtime and its base image receive "
             "no security patches. So every vulnerability published since then in the "
             "interpreter, its TLS stack and its standard library can be exploited through the "
             "function's inputs. Google may refuse to redeploy the function, or may stop "
             "executing it, at any time. A decommissioned runtime is unpatched code on an "
             "internet-reachable URL.",
             "The function runs an interpreter that no longer receives security patches.",
             ("Update the code for a supported runtime and redeploy: gcloud functions deploy "
              "<FUNCTION> --runtime=<SUPPORTED_RUNTIME>.",
              "Rebuild dependencies against the new runtime and re-run the tests.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-FN-08", SECTION, "LOW", G.CONFIG,
             "gcloud functions deploy <FUNCTION> --max-instances=<N>",
             "The Cloud Function has no maximum instance count (0, unlimited). Cloud "
             "Functions scales to meet whatever request rate arrives. So a public or "
             "guessable endpoint with no cap lets anyone on the internet make the project "
             "pay for as many instances as they can drive traffic to. They can also use up "
             "the downstream database's connections and the shared regional quota that the "
             "project's other functions depend on. A cap is the only limit on a "
             "denial-of-wallet or a downstream denial-of-service through the function.",
             "Anyone who can reach the function can scale it without limit at the project's expense.",
             ("Set a cap sized to the function's real peak: gcloud functions deploy "
              "<FUNCTION> --max-instances=<N>.",
              "Alert on instance count and 429 responses.",
              "Re-run the scan."),
             "functions", "list Cloud Functions"),
    G.define("GCP-RUN-05", SECTION, "LOW", G.BOUNDARY,
             "gcloud run services update <SERVICE> --region=<REGION> --vpc-connector=<CONNECTOR> "
             "--vpc-egress=all-traffic",
             "The Cloud Run service's outbound traffic does not go through the VPC. It has "
             "neither a Serverless VPC Access connector nor Direct VPC egress, or its egress "
             "setting routes only private ranges through the VPC while internet-bound traffic "
             "leaves directly. The container's egress is then outside every VPC control (no "
             "firewall egress rules, no Cloud NAT address, no flow logs). So a compromised "
             "container, or a dependency that sends data back to its author, can send what "
             "it holds anywhere, and nothing records the connection.",
             "Service egress bypasses VPC firewall rules, NAT and flow logs.",
             ("Attach Direct VPC egress or a connector: gcloud run services update <SERVICE> "
              "--region=<REGION> --vpc-connector=<CONNECTOR> --vpc-egress=all-traffic.",
              "Route egress through Cloud NAT and write firewall egress rules for it.",
              "Re-run the scan."),
             "run_services", "list Cloud Run services"),
    G.define("GCP-RUN-06", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud run services update <SERVICE> --region=<REGION> "
             "--update-secrets=<VAR>=<SECRET>:latest --remove-env-vars=<VAR>",
             "A container in the Cloud Run service carries an environment variable whose "
             "name says it is a secret (a key, token, password or credential) with a literal "
             "value. The service's revision template, including every environment "
             "variable's value, is returned to anyone with run.services.get. It is exported by "
             "Cloud Asset Inventory and Terraform state, and it is kept on every past revision. "
             "A credential there is held by every viewer of the project, and it is "
             "not rotated when the revision is. Secret Manager references keep the value out "
             "of configuration and audit every read. This check matches the variable NAME "
             "only and never records the value.",
             "A credential is readable by everyone who can view the service's configuration.",
             ("Create the secret in Secret Manager and grant the service's account "
              "secretmanager.secretAccessor on it.",
              "Update the service with --update-secrets=<VAR>=<SECRET>:latest and "
              "--remove-env-vars=<VAR>, then rotate the exposed credential.",
              "Re-run the scan."),
             "run_services", "list Cloud Run services"),
    G.define("GCP-GAE-02", SECTION, "LOW", G.IN_TRANSIT,
             "gcloud app deploy app.yaml  # with 'secure: always' on every handler",
             "A serving App Engine version has a handler whose security level is not "
             "SECURE_ALWAYS, so the handler answers plain HTTP. A request over HTTP carries "
             "the session cookie, any token in a header and the form fields without encryption, "
             "and the response is sent the same way. A network attacker or a captive portal can "
             "read or rewrite both. CIS GCP Foundations 4.10 asks that App Engine applications "
             "enforce HTTPS. With 'secure: always' on every handler, App Engine redirects "
             "HTTP to HTTPS so an unencrypted request cannot be served.",
             "The application can be used over unencrypted HTTP.",
             ("Set secure: always on every handler in app.yaml (or securityLevel "
              "SECURE_ALWAYS in the version).",
              "Redeploy: gcloud app deploy app.yaml, and stop the old version.",
              "Re-run the scan."),
             "appengine", "list App Engine resources"),
    G.define("GCP-GAE-03", SECTION, "MEDIUM", G.PATCHING,
             "gcloud app deploy app.yaml  # with a supported runtime",
             "A serving App Engine version runs on a runtime that has reached the end of "
             "Google's support. Google's App Engine runtime support schedule lists Python 2.7, "
             "3.7 and 3.8, Node.js 10, 12, 14 and 16, Go 1.11 through 1.16, Ruby 2.6 and 2.7, "
             "PHP 5.5, 7.2, 7.3 and 7.4 and .NET Core 3.1 as past end of support. The "
             "interpreter and its base image receive no security patches. So every "
             "vulnerability published since then in the language runtime, its TLS stack and its "
             "standard library can be exploited through the application's requests. Prowler "
             "flags the same condition for PHP. This check applies the schedule to every "
             "language.",
             "The application runs an interpreter that no longer receives security patches.",
             ("Move the service to a supported runtime and update the runtime field in app.yaml.",
              "Deploy the new version with gcloud app deploy app.yaml, migrate traffic and "
              "stop the old version.",
              "Re-run the scan."),
             "appengine", "list App Engine resources"),
    G.define("GCP-CB-02", SECTION, "LOW", G.INTEGRITY,
             "gcloud builds triggers update github <TRIGGER> --require-approval",
             "The Cloud Build trigger starts builds without manual approval. A build runs "
             "with the trigger's service account against the project, publishes images the "
             "clusters deploy and often applies infrastructure. Without an approval step, a "
             "commit from anyone who can push to the watched branch, or a pull request the "
             "trigger accepts, runs that build immediately. Approval puts a named person "
             "between a change to the pipeline and its execution. That is the control "
             "against a compromised developer account or a malicious pull request reaching "
             "production.",
             "Any accepted commit runs a privileged build with no person approving it.",
             ("Require approval: gcloud builds triggers update github <TRIGGER> --require-approval.",
              "Grant roles/cloudbuild.builds.approver to the release owners only.",
              "Apply this to triggers that deploy or publish artefacts."),
             "cloudbuild_triggers", "list Cloud Build triggers"),
    G.define("GCP-CB-03", SECTION, "MEDIUM", G.INTEGRITY,
             "gcloud builds triggers update github <TRIGGER> --comment-control=COMMENTS_ENABLED",
             "A pull-request trigger builds every pull request without comment control. So a "
             "pull request from anyone who can open one against the repository (on a public "
             "repository, anyone on the internet) runs the build with the trigger's service "
             "account, with the pull request's own code and build configuration. That is "
             "remote code execution in the project's build environment. The build can read "
             "the account's token, push images to the registry the clusters pull from, and "
             "reach every secret the build is granted. Comment control makes a repository "
             "owner approve the run with /gcbrun first.",
             "Anyone who can open a pull request runs code as the build service account.",
             ("Enable comment control: gcloud builds triggers update github <TRIGGER> "
              "--comment-control=COMMENTS_ENABLED (or COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY).",
              "Give pull-request builds a service account with no deploy or push permissions.",
              "Re-run the scan."),
             "cloudbuild_triggers", "list Cloud Build triggers"),
    G.define("GCP-CB-04", SECTION, "LOW", G.INTEGRITY,
             "gcloud builds triggers update github <TRIGGER> --branch-pattern='^main$'",
             "The Cloud Build trigger runs on every branch or tag (its pattern matches "
             "everything). So any branch anyone pushes runs the pipeline with the trigger's "
             "service account and its permissions. A deploy pipeline is restricted by a "
             "branch name only if the pattern names the branch. With a match-all pattern, a "
             "developer's feature branch, or an attacker's branch pushed with a stolen "
             "repository credential, builds and deploys exactly as main does.",
             "Any pushed branch runs the privileged pipeline.",
             ("Set an exact pattern: gcloud builds triggers update github <TRIGGER> "
              "--branch-pattern='^main$' (or --tag-pattern for release tags).",
              "Protect the named branch in the repository so only reviewed merges reach it.",
              "Re-run the scan."),
             "cloudbuild_triggers", "list Cloud Build triggers"),
    G.define("GCP-CB-05", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud builds triggers update <TRIGGER> --update-substitutions=<VAR>=<NON_SECRET> "
             "# and reference Secret Manager through availableSecrets in the build config",
             "The Cloud Build trigger carries a substitution whose name says it is a secret "
             "(a key, token, password or credential) with a literal value. Substitutions are "
             "returned to anyone with cloudbuild.builds.get or cloudbuild.triggers.get. They are "
             "written into every build's record and its logs, and they are exported by Cloud "
             "Asset Inventory. A credential there is held by every viewer of the "
             "project's builds. Cloud Build's availableSecrets reads Secret Manager at build "
             "time and masks the value in logs instead. This check matches the substitution "
             "NAME only and never records the value.",
             "A credential is readable by everyone who can view the project's builds.",
             ("Move the value to Secret Manager and reference it through availableSecrets in "
              "the build configuration.",
              "Replace the substitution with a non-secret reference and rotate the exposed "
              "credential.",
              "Re-run the scan."),
             "cloudbuild_triggers", "list Cloud Build triggers"),
]
DEFS = {d.id: d for d in _D}

#: Runtimes Google's Cloud Functions runtime support schedule lists as decommissioned
#: (no patches, deployments refused). Java 11 and the current LTS runtimes are not here:
#: list only what Google has published as decommissioned.
DECOMMISSIONED_FUNCTION_RUNTIMES = frozenset((
    "nodejs6", "nodejs8", "nodejs10", "nodejs12", "nodejs14", "nodejs16",
    "python37", "python38", "go111", "go113", "go116", "ruby26", "ruby27",
    "dotnet3", "php74"))
#: App Engine standard runtimes past Google's end of support (the application keeps
#: running, unpatched). Legacy bundled-services runtimes are included.
END_OF_SUPPORT_APPENGINE_RUNTIMES = DECOMMISSIONED_FUNCTION_RUNTIMES | frozenset((
    "python27", "go112", "go114", "go115", "php55", "php72", "php73"))

#: A variable NAME that says it holds a credential, and the suffixes that say the
#: variable is a reference to one (a path, a resource name, a TTL) rather than the value.
_SECRET_WORDS = ("SECRET", "TOKEN", "PASSWORD", "PASSWD", "PWD", "API_KEY", "APIKEY",
                 "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL")
_REFERENCE_SUFFIXES = ("_NAME", "_PATH", "_FILE", "_URL", "_URI", "_ID", "_TTL", "_LENGTH",
                       "_ENABLED", "_VERSION", "_REF", "_HEADER", "_ISSUER", "_EXPIRY",
                       "_EXPIRATION", "_TIMEOUT", "_ALGORITHM", "_ALG", "_TYPE", "_PREFIX",
                       "_REQUIRED", "_MIN", "_MAX", "_POLICY", "_AUDIENCE")


def _secret_named(key: str) -> bool:
    k = str(key or "").upper()
    if not (any(w in k for w in _SECRET_WORDS) or k.endswith("_KEY")):
        return False
    return not k.endswith(_REFERENCE_SUFFIXES)


def _literal_secret_value(value) -> bool:
    """A value that is itself the credential rather than a reference to one."""
    v = str(value if value is not None else "").strip()
    if len(v) < 8 or v.isdigit():
        return False
    if v.startswith(("projects/", "sm://", "secretmanager://", "$", "<", "{{")) or "${" in v:
        return False
    return v.lower() not in ("changeme", "placeholder", "redacted", "true", "false", "none", "null")


def secret_env_names(env: Mapping) -> List[str]:
    """The variable names in a ``{name: value}`` map that look like a secret held as a
    literal value. Names only: the value never leaves this function."""
    return sorted(str(k) for k, v in (env or {}).items()
                  if _secret_named(str(k)) and _literal_secret_value(v))


def _public_invoker(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    pub = [(r, m) for r, m in G.public_roles(rec.iam)]
    if pub:
        return "FAIL", "public: " + ", ".join(f"{m} as {r}" for r, m in pub)
    return "PASS", "no public invoker"


def _fn_ingress(rec: AssetRecord) -> Tuple[str, str]:
    v = _fn_field(rec, "ingressSettings")
    if v is None:
        return "FAIL", "ingress not set (ALLOW_ALL by default)"
    return ("FAIL", "ingress ALLOW_ALL") if str(v) == "ALLOW_ALL" else ("PASS", f"ingress {v}")


def _fn_sa(rec: AssetRecord) -> Tuple[str, str]:
    sa = _fn_field(rec, "serviceAccountEmail")
    if sa is None:
        return "FAIL", "no service account set (default App Engine account)"
    if G.is_default_service_account(str(sa)):
        return "FAIL", f"runs as default service account {sa}"
    return "PASS", f"dedicated service account {sa}"


def _fn_https(rec: AssetRecord) -> Tuple[str, str]:
    if _fn_gen2(rec):
        return "PASS", "2nd-gen function (HTTPS only)"
    trig = G.prop(rec, "httpsTrigger")
    if trig is None:
        return "PASS", "not an HTTP-triggered function"
    level = str(trig.get("securityLevel") or "")
    if level == "SECURE_ALWAYS":
        return "PASS", "HTTPS enforced"
    return "FAIL", f"security level {level or 'SECURE_OPTIONAL (default)'}"


def _run_ingress(rec: AssetRecord) -> Tuple[str, str]:
    ann = (G.prop(rec, "metadata", "annotations") or {})
    v = ann.get("run.googleapis.com/ingress")      # the Knative v1 shape: an annotation
    if v is None:
        return "FAIL", "ingress not set (all by default)"
    s = str(v)
    return ("FAIL", "ingress all") if s in ("all", "INGRESS_TRAFFIC_ALL") else ("PASS", f"ingress {s}")


def _run_sa(rec: AssetRecord) -> Tuple[str, str]:
    sa = G.prop(rec, "spec", "template", "spec", "serviceAccountName")
    if not sa:
        return "FAIL", "no service account set (default compute account)"
    if G.is_default_service_account(str(sa)):
        return "FAIL", f"runs as default service account {sa}"
    return "PASS", f"dedicated service account {sa}"


def _run_binauthz(rec: AssetRecord) -> Tuple[str, str]:
    ann = (G.prop(rec, "metadata", "annotations") or {})
    if ann.get("run.googleapis.com/binary-authorization"):
        return "PASS", "Binary Authorization enforced"
    return "FAIL", "Binary Authorization not enforced"


def _gae_iap(rec: AssetRecord) -> Tuple[str, str]:
    if rec.asset_type != "appengine.googleapis.com/Application":
        return "PASS", "judged on the application"
    iap = G.prop(rec, "iap")
    if iap and iap.get("enabled"):
        return "PASS", "IAP enabled"
    return "FAIL", "IAP not enabled"


def _cb_sa(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "trigger disabled"
    sa = G.prop(rec, "serviceAccount")
    if not sa:
        return "FAIL", "runs as the legacy Cloud Build service account"
    return "PASS", f"dedicated build account {str(sa).rsplit('/', 1)[-1]}"


# ── Cloud Functions (both generations) ────────────────────────────────────────
def _fn_gen2(rec: AssetRecord) -> bool:
    """The asset type decides the shape. Cloud Asset Inventory serves a 1st-gen function,
    and a 2nd-gen one seen through the v1 API, as ``CloudFunction`` in the v1 shape
    (``ingressSettings`` at the top level), and a 2nd-gen function as ``Function`` in the
    v2 shape (``serviceConfig.ingressSettings``). Probing the other generation's fields
    on a record is a read the record's schema does not declare, which
    ``tests/test_gcp_field_shapes.py`` refuses."""
    return rec.asset_type == "cloudfunctions.googleapis.com/Function"


def _fn_field(rec: AssetRecord, name: str):
    """A field that lives at the top level of a 1st-gen function and under
    ``serviceConfig`` on a 2nd-gen one."""
    return G.prop(rec, "serviceConfig", name) if _fn_gen2(rec) else G.prop(rec, name)


def _vpc_egress_verdict(connector, egress, *, all_values) -> Tuple[str, str]:
    if not connector:
        return "FAIL", "no VPC connector (egress leaves directly)"
    if str(egress or "") in all_values:
        return "PASS", "all egress through the VPC"
    return "FAIL", f"VPC egress {egress or 'private ranges only'} (internet traffic leaves directly)"


def _fn_vpc_egress(rec: AssetRecord) -> Tuple[str, str]:
    return _vpc_egress_verdict(_fn_field(rec, "vpcConnector"), _fn_field(rec, "vpcConnectorEgressSettings"),
                               all_values=("ALL_TRAFFIC",))


def _fn_secret_env(rec: AssetRecord) -> Tuple[str, str]:
    env = _fn_field(rec, "environmentVariables")
    if env is None:
        return "PASS", "no environment variables"
    names = secret_env_names(env)
    if names:
        return "FAIL", "literal values in secret-named variables: " + ", ".join(names)
    return "PASS", "no secret-named variable holds a literal value"


def _fn_runtime(rec: AssetRecord) -> Tuple[str, str]:
    rt = str((G.prop(rec, "buildConfig", "runtime") if _fn_gen2(rec) else G.prop(rec, "runtime")) or "")
    if not rt:
        return "WARN", "runtime not stated"
    if rt.lower() in DECOMMISSIONED_FUNCTION_RUNTIMES:
        return "FAIL", f"decommissioned runtime {rt}"
    return "PASS", f"runtime {rt}"


def _fn_max_instances(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "serviceConfig", "maxInstanceCount") if _fn_gen2(rec) else G.prop(rec, "maxInstances")
    if v is None:
        return "WARN", "maximum instances not stated (the platform default applies)"
    try:
        n = int(v)
    except (TypeError, ValueError):
        return "WARN", f"maximum instances unreadable ({v!r})"
    return ("FAIL", "maximum instances 0 (unlimited)") if n <= 0 else ("PASS", f"maximum {n} instances")


# ── Cloud Run ─────────────────────────────────────────────────────────────────
def _run_template_annotations(rec: AssetRecord) -> Mapping:
    return G.prop(rec, "spec", "template", "metadata", "annotations") or {}


def _run_vpc_egress(rec: AssetRecord) -> Tuple[str, str]:
    ann = _run_template_annotations(rec)
    # In the Knative v1 shape the VPC settings are revision-template annotations; the v2
    # Admin API's template.vpcAccess never appears on a Cloud Asset Inventory record.
    connector = ann.get("run.googleapis.com/vpc-access-connector") or \
        ann.get("run.googleapis.com/network-interfaces")
    egress = ann.get("run.googleapis.com/vpc-access-egress")
    return _vpc_egress_verdict(connector, egress, all_values=("all-traffic",))


def _run_containers(rec: AssetRecord) -> list:
    """Cloud Asset Inventory serves a Cloud Run service in the Knative v1 shape
    (``spec.template.spec.containers``, a secret reference as ``env[].valueFrom``), never
    the v2 Admin API shape (``template.containers``, ``valueSource``)."""
    return G.prop(rec, "spec", "template", "spec", "containers") or []


def _run_secret_env(rec: AssetRecord) -> Tuple[str, str]:
    literal = {}
    for c in _run_containers(rec):
        for e in (c or {}).get("env") or []:
            if "value" in e and "valueFrom" not in e:
                literal[str(e.get("name"))] = e.get("value")
    if not _run_containers(rec):
        return "WARN", "container template not stated"
    names = secret_env_names(literal)
    if names:
        return "FAIL", "literal values in secret-named variables: " + ", ".join(names)
    return "PASS", "no secret-named variable holds a literal value"


# ── App Engine versions ───────────────────────────────────────────────────────
_VERSION_TYPE = "appengine.googleapis.com/Version"


def _gae_serving_version(rec: AssetRecord):
    """None when the record is a serving Version; otherwise the (status, message) that
    settles it without judging (an Application, a Service, a stopped version)."""
    if rec.asset_type != _VERSION_TYPE:
        return "PASS", "judged on versions"
    if str(G.prop(rec, "servingStatus") or "SERVING") != "SERVING":
        return "PASS", "version not serving"
    return None


def _gae_https(rec: AssetRecord) -> Tuple[str, str]:
    settled = _gae_serving_version(rec)
    if settled:
        return settled
    handlers = G.prop(rec, "handlers")
    if not handlers:
        return "WARN", "handlers not stated"
    weak = [str(h.get("urlRegex") or "*") for h in handlers
            if str(h.get("securityLevel") or "SECURE_DEFAULT") != "SECURE_ALWAYS"]
    if weak:
        return "FAIL", "handlers not SECURE_ALWAYS: " + ", ".join(weak[:5])
    return "PASS", "every handler enforces HTTPS"


def _gae_runtime(rec: AssetRecord) -> Tuple[str, str]:
    settled = _gae_serving_version(rec)
    if settled:
        return settled
    rt = str(G.prop(rec, "runtime") or "")
    if not rt:
        return "WARN", "runtime not stated"
    if rt.lower() in END_OF_SUPPORT_APPENGINE_RUNTIMES:
        return "FAIL", f"runtime {rt} is past end of support"
    return "PASS", f"runtime {rt}"


# ── Cloud Build triggers ──────────────────────────────────────────────────────
_MATCH_ALL = frozenset((".*", ".+", "^.*$", "^.+$", "(.*)", ".*?", "^(.*)$", "*"))
_COMMENT_CONTROL_ON = ("COMMENTS_ENABLED", "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY")


def _cb_approval(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "trigger disabled"
    if G.prop(rec, "approvalConfig", "approvalRequired"):
        return "PASS", "manual approval required"
    return "FAIL", "builds run without approval"


def _cb_pull_request(rec: AssetRecord):
    return G.prop(rec, "github", "pullRequest") or G.prop(rec, "repositoryEventConfig", "pullRequest")


def _cb_comment_control(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "trigger disabled"
    pr = _cb_pull_request(rec)
    if not pr:
        return "PASS", "not a pull-request trigger"
    cc = str(pr.get("commentControl") or "")
    if cc in _COMMENT_CONTROL_ON:
        return "PASS", f"comment control {cc}"
    return "FAIL", f"pull requests build without comment control ({cc or 'COMMENTS_DISABLED'})"


def _cb_source_pattern(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "trigger disabled"
    patterns = []
    for path in (("triggerTemplate", "branchName"), ("triggerTemplate", "tagName"),
                 ("github", "push", "branch"), ("github", "push", "tag"),
                 ("github", "pullRequest", "branch"),
                 ("repositoryEventConfig", "push", "branch"), ("repositoryEventConfig", "push", "tag"),
                 ("repositoryEventConfig", "pullRequest", "branch")):
        v = G.prop(rec, *path)
        if v:
            patterns.append(str(v))
    if not patterns:
        return "WARN", "source branch or tag pattern not stated"
    wide = [p for p in patterns if p.strip() in _MATCH_ALL]
    if wide:
        return "FAIL", "pattern matches every branch or tag: " + ", ".join(wide)
    return "PASS", "source pinned to " + ", ".join(patterns)


def _cb_secret_substitutions(rec: AssetRecord) -> Tuple[str, str]:
    subs = G.prop(rec, "substitutions")
    if not subs:
        return "PASS", "no substitutions"
    names = secret_env_names(subs)
    if names:
        return "FAIL", "literal values in secret-named substitutions: " + ", ".join(names)
    return "PASS", "no secret-named substitution holds a literal value"


CHECKS: Dict[str, tuple] = {
    "GCP-FN-01": ("function_iam", _public_invoker),
    "GCP-FN-02": ("functions", _fn_ingress),
    "GCP-FN-03": ("functions", _fn_sa),
    "GCP-FN-04": ("functions", _fn_https),
    "GCP-RUN-01": ("run_service_iam", _public_invoker),
    "GCP-RUN-02": ("run_services", _run_ingress),
    "GCP-RUN-03": ("run_services", _run_sa),
    "GCP-RUN-04": ("run_services", _run_binauthz),
    "GCP-GAE-01": ("appengine", _gae_iap),
    "GCP-CB-01": ("cloudbuild_triggers", _cb_sa),
    "GCP-FN-05": ("functions", _fn_vpc_egress),
    "GCP-FN-06": ("functions", _fn_secret_env),
    "GCP-FN-07": ("functions", _fn_runtime),
    "GCP-FN-08": ("functions", _fn_max_instances),
    "GCP-RUN-05": ("run_services", _run_vpc_egress),
    "GCP-RUN-06": ("run_services", _run_secret_env),
    "GCP-GAE-02": ("appengine", _gae_https),
    "GCP-GAE-03": ("appengine", _gae_runtime),
    "GCP-CB-02": ("cloudbuild_triggers", _cb_approval),
    "GCP-CB-03": ("cloudbuild_triggers", _cb_comment_control),
    "GCP-CB-04": ("cloudbuild_triggers", _cb_source_pattern),
    "GCP-CB-05": ("cloudbuild_triggers", _cb_secret_substitutions),
}
PROJECT_CHECKS: Dict[str, tuple] = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
