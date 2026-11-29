"""GCP organization-policy checks: the constraints Google itself enforces on new
organizations (the security baseline), the ones whose Google-managed default already
restricts, and the recommended ones an administrator has to set, judged on the policies
set at the scanned scope.

Read from Cloud Asset Inventory: ``org_policies`` (the ORG_POLICY content type on the
organization, folders and projects: the policies SET at each node, in the v1 shape).

HONESTY ABOUT WHAT THIS READS. CAI returns the policies set on each node, not the
EFFECTIVE policy a project ends up with, and an absent policy is not proof the
constraint is unenforced: Google's default for a constraint depends on when the
organization was created (secure-by-default organizations get the baseline bundle
enforced) or, for the "automatically enforced" constraints, restricts on its own.
``getEffectivePolicy`` (engine/gcp_reads ``effective_org_policy``) settles a project and
constraint the set policies leave open, when it is read. So:

* a constraint ENFORCED at the project, or at an ancestor with nothing beneath that
  turns it off, is PASS;
* a constraint EXPLICITLY NOT ENFORCED (or a list constraint set to allow all, or a
  Google-restricted default explicitly loosened) at the nearest node that sets it is FAIL;
* a constraint set NOWHERE visible is settled by the effective-policy read; where that
  read did not run or failed it is WARN: "not established", never PASS and never FAIL.

The hierarchy is evaluated as Google evaluates it (``_walk``): a list policy MERGES into its
parent's only with ``inheritFromParent: true``; otherwise the nearest policy REPLACES
everything above it, so a project's deny list of one value under an organization's
deny-all leaves every other value allowed. ``restoreDefault`` (and an effective policy with
no rule) is Google's default for the constraint, which for the DEFAULT tier is enforced.

THREE TIERS, stated in every risk text, because "Google enforces this by default" is true
of seven constraints and false of the rest:

* ``BASELINE`` -- Google's security-baseline bundle, enforced on every organization
  created since May 2024 (cloud.google.com/resource-manager/docs/secure-by-default-organizations
  lists exactly these);
* ``DEFAULT`` -- Google's managed default restricts even where no policy is set, so the
  defect is an explicit policy that LOOSENS it;
* ``RECOMMENDED`` -- Google's default leaves it off; it holds only where an administrator
  set it.

MANAGED TWINS. Google now publishes ``*.managed.*`` forms of several constraints beside
the legacy names. A twin and its legacy name are ONE check here: the check passes if
either is enforced at the deciding node (``TWINS``).

Each row is reported per project, because that is where the effect lands.
"""
from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot

SECTION = "GCP-ORGPOLICY"

BASELINE, DEFAULT, RECOMMENDED = "baseline", "default", "recommended"

#: kind -- how a SET policy is read:
#:   boolean      enforced -> PASS, not enforced -> FAIL
#:   boolean_off  the INVERTED boolean: enforced is the defect (the constraint turns an
#:                insecure default back on), not enforced -> PASS
#:   deny_all     a list constraint whose secure form is "deny all values"
#:   allow_list   a list constraint whose secure form is "allow only these values"
#:   list         a list constraint where any restriction set (deny all, an allow list or
#:                a deny list) is enforcement and "allow all" is the defect
#:   loosen       a Google-restricted default: deny all / a deny list keep it, an allow
#:                list or "allow all" is an explicit loosening
#:   values       a single-value list constraint judged by VALUE_RULES (good / bad values)
KINDS = ("boolean", "boolean_off", "deny_all", "allow_list", "list", "loosen", "values")

#: (check id, constraint, kind, what it protects)
CONSTRAINTS = {
    "GCP-ORG-01": ("iam.disableServiceAccountKeyCreation", "boolean",
                   "creation of user-managed service account keys"),
    "GCP-ORG-02": ("iam.disableServiceAccountKeyUpload", "boolean",
                   "upload of externally generated service account keys"),
    "GCP-ORG-03": ("iam.automaticIamGrantsForDefaultServiceAccounts", "boolean",
                   "the automatic roles/editor grant to default service accounts"),
    "GCP-ORG-04": ("iam.allowedPolicyMemberDomains", "allow_list",
                   "which identity domains may be bound in IAM policies"),
    "GCP-ORG-05": ("storage.uniformBucketLevelAccess", "boolean",
                   "uniform bucket-level access on new buckets"),
    "GCP-ORG-06": ("storage.publicAccessPrevention", "boolean",
                   "public access to Cloud Storage buckets"),
    "GCP-ORG-07": ("compute.vmExternalIpAccess", "deny_all",
                   "public IP addresses on Compute Engine instances"),
    "GCP-ORG-08": ("compute.requireOsLogin", "boolean",
                   "OS Login on every instance"),
    "GCP-ORG-09": ("compute.skipDefaultNetworkCreation", "boolean",
                   "creation of the default network in new projects"),
    "GCP-ORG-10": ("compute.restrictProtocolForwardingCreationForTypes", "deny_all",
                   "protocol-forwarding rules with external addresses"),
    "GCP-ORG-11": ("compute.disableSerialPortAccess", "boolean",
                   "interactive serial console access"),
    "GCP-ORG-12": ("compute.requireShieldedVm", "boolean",
                   "Shielded VM on every new instance"),
    "GCP-ORG-13": ("compute.disableNestedVirtualization", "boolean",
                   "nested virtualization"),
    "GCP-ORG-14": ("sql.restrictPublicIp", "boolean",
                   "public IP addresses on Cloud SQL instances"),
    "GCP-ORG-15": ("sql.restrictAuthorizedNetworks", "boolean",
                   "public authorized networks on Cloud SQL instances"),
    "GCP-ORG-16": ("essentialcontacts.allowedContactDomains", "allow_list",
                   "which domains may receive essential-contact notifications"),
    "GCP-ORG-17": ("compute.disableGuestAttributesAccess", "boolean",
                   "guest attributes reads from instance metadata"),
    "GCP-ORG-18": ("iam.disableCrossProjectServiceAccountUsage", "boolean",
                   "attaching a service account from another project"),
    # ── added from the constraints catalogue (org_policy_constraints.md) ──────
    "GCP-ORG-19": ("compute.restrictXpnProjectLienRemoval", "boolean",
                   "removal of the lien that protects a Shared VPC host project"),
    "GCP-ORG-20": ("compute.restrictSharedVpcSubnetworks", "list",
                   "which Shared VPC subnetworks service projects may attach to"),
    "GCP-ORG-21": ("compute.restrictVpcPeering", "list",
                   "which VPC networks may be peered"),
    "GCP-ORG-22": ("compute.restrictCloudNATUsage", "list",
                   "which subnetworks may use Cloud NAT"),
    "GCP-ORG-23": ("compute.restrictLoadBalancerCreationForTypes", "list",
                   "which load balancer types may be created"),
    "GCP-ORG-24": ("compute.disableInternetNetworkEndpointGroup", "boolean",
                   "creation of internet network endpoint groups"),
    "GCP-ORG-25": ("compute.setNewProjectDefaultToZonalDNSOnly", "boolean",
                   "zonal-only internal DNS for new projects"),
    "GCP-ORG-26": ("compute.disableVpcExternalIpv6", "boolean",
                   "external IPv6 ranges on subnetworks"),
    "GCP-ORG-27": ("compute.vmCanIpForward", "list",
                   "IP forwarding on Compute Engine instances"),
    "GCP-ORG-28": ("compute.restrictVpnPeerIPs", "list",
                   "which peer addresses Cloud VPN tunnels may connect to"),
    "GCP-ORG-29": ("compute.trustedImageProjects", "list",
                   "which projects may supply boot images and disks"),
    "GCP-ORG-30": ("gcp.resourceLocations", "list",
                   "where location-bound resources may be created"),
    "GCP-ORG-31": ("gcp.restrictServiceUsage", "list",
                   "which Google Cloud services may be used"),
    "GCP-ORG-32": ("gcp.restrictNonCmekServices", "list",
                   "which services must protect new resources with a customer-managed key"),
    "GCP-ORG-33": ("gcp.restrictCmekCryptoKeyProjects", "list",
                   "which projects may supply customer-managed encryption keys"),
    "GCP-ORG-34": ("gcp.restrictTLSVersion", "list",
                   "which TLS versions Google APIs accept for the resources beneath"),
    "GCP-ORG-35": ("gcp.detailedAuditLoggingMode", "boolean",
                   "request and response bodies in Cloud Storage audit logs"),
    "GCP-ORG-36": ("iam.serviceAccountKeyExpiryHours", "list",
                   "the maximum lifetime of a new service account key"),
    "GCP-ORG-37": ("iam.allowServiceAccountCredentialLifetimeExtension", "loosen",
                   "twelve-hour access tokens for service accounts"),
    "GCP-ORG-38": ("iam.workloadIdentityPoolProviders", "list",
                   "which external identity providers may federate into Cloud IAM"),
    "GCP-ORG-39": ("iam.workloadIdentityPoolAwsAccounts", "list",
                   "which AWS accounts may federate into Cloud IAM"),
    "GCP-ORG-40": ("iam.managed.disableServiceAccountApiKeyCreation", "boolean",
                   "API keys bound to service accounts"),
    "GCP-ORG-41": ("iam.serviceAccountKeyExposureResponse", "values",
                   "what Google does when it finds a service account key exposed publicly"),
    "GCP-ORG-42": ("storage.restrictAuthTypes", "list",
                   "HMAC-signed and other legacy authentication to Cloud Storage"),
    "GCP-ORG-43": ("storage.secureHttpTransport", "boolean",
                   "unencrypted HTTP access to Cloud Storage"),
    "GCP-ORG-44": ("cloudfunctions.allowedIngressSettings", "list",
                   "which ingress settings a Cloud Function (1st gen) may have"),
    "GCP-ORG-45": ("cloudfunctions.requireVPCConnector", "boolean",
                   "a VPC connector on every Cloud Function (1st gen)"),
    "GCP-ORG-46": ("run.allowedIngress", "list",
                   "which ingress settings a Cloud Run service may have"),
    "GCP-ORG-47": ("run.allowedVPCEgress", "list",
                   "which VPC egress settings a Cloud Run service may have"),
    "GCP-ORG-48": ("run.managed.requireInvokerIam", "boolean",
                   "the IAM invoker check on Cloud Run services"),
    "GCP-ORG-49": ("cloudkms.disableBeforeDestroy", "boolean",
                   "destruction of key versions that are still enabled"),
    "GCP-ORG-50": ("cloudbuild.disableCreateDefaultServiceAccount", "boolean",
                   "creation of the legacy Cloud Build service account"),
    "GCP-ORG-51": ("cloudbuild.useBuildServiceAccount", "boolean_off",
                   "the legacy Cloud Build service account as the default build identity"),
    "GCP-ORG-52": ("resourcemanager.allowedExportDestinations", "loosen",
                   "moving projects and folders to another organization"),
}

#: The managed (v2) spelling Google now uses beside a legacy name. One check: enforced
#: under either name is enforced. A managed boolean twin of a legacy list constraint
#: (protocol forwarding) is read by its own shape, so the kind is not consulted for it.
TWINS: Dict[str, Tuple[str, ...]] = {
    "iam.disableServiceAccountKeyCreation": ("iam.managed.disableServiceAccountKeyCreation",),
    "iam.disableServiceAccountKeyUpload": ("iam.managed.disableServiceAccountKeyUpload",),
    "compute.restrictProtocolForwardingCreationForTypes":
        ("compute.managed.restrictProtocolForwardingCreationForTypes",),
    "essentialcontacts.allowedContactDomains": ("essentialcontacts.managed.allowedContactDomains",),
    "iam.allowedPolicyMemberDomains": ("iam.managed.allowedPolicyMembers",),
}

#: Google's security-baseline bundle, as its page lists it (seven constraints, either
#: spelling), and the constraints whose Google-managed default restricts on its own.
TIER: Dict[str, str] = {
    "iam.disableServiceAccountKeyCreation": BASELINE,
    "iam.disableServiceAccountKeyUpload": BASELINE,
    "iam.automaticIamGrantsForDefaultServiceAccounts": BASELINE,
    "iam.allowedPolicyMemberDomains": BASELINE,
    "essentialcontacts.allowedContactDomains": BASELINE,
    "compute.restrictProtocolForwardingCreationForTypes": BASELINE,
    "storage.uniformBucketLevelAccess": BASELINE,
    "iam.disableCrossProjectServiceAccountUsage": DEFAULT,
    "iam.allowServiceAccountCredentialLifetimeExtension": DEFAULT,
    "iam.managed.disableServiceAccountApiKeyCreation": DEFAULT,
    "iam.serviceAccountKeyExposureResponse": DEFAULT,
    "cloudbuild.disableCreateDefaultServiceAccount": DEFAULT,
    "cloudbuild.useBuildServiceAccount": DEFAULT,
    "resourcemanager.allowedExportDestinations": DEFAULT,
}

#: The constraints whose GOOGLE-MANAGED DEFAULT is the secure state: what ``restoreDefault``
#: at a node, and an effective policy that sets no rule, both mean. This is the DEFAULT tier
#: (asserted below); a BASELINE or RECOMMENDED constraint's own default is unenforced (the
#: secure-by-default bundle is POLICIES set on the organization at its creation, which a
#: ``restoreDefault`` beneath them discards). Where each default comes from, in Google's
#: documentation (cloud.google.com/resource-manager/docs/organization-policy/org-policy-constraints,
#: the "Google-managed default behavior that restricts operations" list, unless noted):
#:   iam.disableCrossProjectServiceAccountUsage          enforced by default; IAM's "attach a
#:       service account to a resource in another project" page says the same
#:   iam.managed.disableServiceAccountApiKeyCreation     enforced by default (managed constraint)
#:   cloudbuild.disableCreateDefaultServiceAccount       enforced by default (Cloud Build's
#:       "changes to the default service account" page)
#:   iam.serviceAccountKeyExposureResponse               DISABLE_KEY when unset, since June 2024
#:       (IAM's "respond to exposed service account keys" page)
#:   iam.allowServiceAccountCredentialLifetimeExtension  no account may extend: tokens stay at
#:       one hour unless a policy lists the account
#:   resourcemanager.allowedExportDestinations           no move to another organization unless
#:       a policy lists it
#:   cloudbuild.useBuildServiceAccount                   not enforced by default (the legacy
#:       Cloud Build account is not the default identity), which for this INVERTED boolean
#:       is the secure state
DEFAULT_SECURE = frozenset({
    "iam.disableCrossProjectServiceAccountUsage",
    "iam.managed.disableServiceAccountApiKeyCreation",
    "cloudbuild.disableCreateDefaultServiceAccount",
    "iam.serviceAccountKeyExposureResponse",
    "iam.allowServiceAccountCredentialLifetimeExtension",
    "resourcemanager.allowedExportDestinations",
    "cloudbuild.useBuildServiceAccount",
})
if DEFAULT_SECURE != {c for c, t in TIER.items() if t == DEFAULT}:
    raise ValueError("DEFAULT_SECURE must name exactly the DEFAULT-tier constraints")

#: (good values, bad values) for a ``values`` constraint.
VALUE_RULES: Dict[str, Tuple[frozenset, frozenset]] = {
    "iam.serviceAccountKeyExposureResponse": (frozenset({"DISABLE_KEY"}),
                                              frozenset({"WAIT_FOR_ABUSE"})),
}

#: Severity and compliance where the generic MEDIUM / CM-6 would misstate the control.
_META: Dict[str, Tuple[str, dict]] = {
    "compute.restrictXpnProjectLienRemoval": ("LOW", G.CONFIG),
    "compute.restrictSharedVpcSubnetworks": ("MEDIUM", G.NETWORK),
    "compute.restrictVpcPeering": ("MEDIUM", G.NETWORK),
    "compute.restrictCloudNATUsage": ("MEDIUM", G.NETWORK),
    "compute.restrictLoadBalancerCreationForTypes": ("MEDIUM", G.NETWORK),
    "compute.disableInternetNetworkEndpointGroup": ("MEDIUM", G.NETWORK),
    "compute.setNewProjectDefaultToZonalDNSOnly": ("LOW", G.DNS),
    "compute.disableVpcExternalIpv6": ("MEDIUM", G.NETWORK),
    "compute.vmCanIpForward": ("MEDIUM", G.NETWORK),
    "compute.restrictVpnPeerIPs": ("MEDIUM", G.NETWORK),
    "compute.trustedImageProjects": ("MEDIUM", G.INTEGRITY),
    "gcp.resourceLocations": ("LOW", G.CONFIG),
    "gcp.restrictServiceUsage": ("MEDIUM", G.LEAST_FUNC),
    "gcp.restrictNonCmekServices": ("MEDIUM", G.AT_REST),
    "gcp.restrictCmekCryptoKeyProjects": ("MEDIUM", G.KEY_MGMT),
    "gcp.restrictTLSVersion": ("MEDIUM", G.IN_TRANSIT),
    "gcp.detailedAuditLoggingMode": ("LOW", G.LOGGING),
    "iam.serviceAccountKeyExpiryHours": ("MEDIUM", G.CRED_ROTATION),
    "iam.allowServiceAccountCredentialLifetimeExtension": ("MEDIUM", G.SHARED_CRED),
    "iam.workloadIdentityPoolProviders": ("MEDIUM", G.SHARED_CRED),
    "iam.workloadIdentityPoolAwsAccounts": ("MEDIUM", G.SHARED_CRED),
    "iam.managed.disableServiceAccountApiKeyCreation": ("MEDIUM", G.SHARED_CRED),
    "iam.serviceAccountKeyExposureResponse": ("MEDIUM", G.CRED_ROTATION),
    "storage.restrictAuthTypes": ("MEDIUM", G.SHARED_CRED),
    "storage.secureHttpTransport": ("MEDIUM", G.IN_TRANSIT),
    "cloudfunctions.allowedIngressSettings": ("MEDIUM", G.NETWORK),
    "cloudfunctions.requireVPCConnector": ("MEDIUM", G.NETWORK),
    "run.allowedIngress": ("MEDIUM", G.NETWORK),
    "run.allowedVPCEgress": ("MEDIUM", G.NETWORK),
    "run.managed.requireInvokerIam": ("MEDIUM", G.AUTHZ),
    "cloudkms.disableBeforeDestroy": ("LOW", G.KEY_MGMT),
    "cloudbuild.disableCreateDefaultServiceAccount": ("MEDIUM", G.LEAST_PRIV),
    "cloudbuild.useBuildServiceAccount": ("MEDIUM", G.LEAST_PRIV),
    "resourcemanager.allowedExportDestinations": ("HIGH", G.CONFIG),
}

#: How the defect each constraint prevents is exploited, in a reviewer's terms.
EXPLOIT: Dict[str, str] = {
    "iam.disableServiceAccountKeyCreation":
        "A user-managed key is a long-lived credential file. Google's threat reports list leaked "
        "and stolen service account keys among the leading causes of GCP compromise, and the key "
        "works until it is deleted. The legacy form also blocks Cloud Storage HMAC keys, which "
        "the storage.hmacKeys.create escalation primitive creates for a more privileged account.",
    "iam.disableServiceAccountKeyUpload":
        "An uploaded public key lets whoever holds the matching private key sign tokens for the "
        "service account with no end date. There is no Google-issued key material to find and "
        "revoke. It is the persistence method attackers prefer once they hold "
        "serviceAccountKeyAdmin.",
    "iam.automaticIamGrantsForDefaultServiceAccounts":
        "The Compute Engine and App Engine default service accounts receive roles/editor at "
        "project creation unless this is enforced. So any workload attached to one becomes "
        "project Editor, and so does any identity that can create such a workload "
        "(deploymentmanager.deployments.create, cloudbuild.builds.create).",
    "iam.allowedPolicyMemberDomains":
        "Without it a binding can name a consumer Gmail account or a principal in an attacker's "
        "own organization. The organization's MFA, offboarding and session controls never apply "
        "to that identity, and a single mistyped grant gives a role to a stranger.",
    "storage.uniformBucketLevelAccess":
        "Per-object ACLs are a second permission system that IAM review never sees. An ACL that "
        "makes one object public, or grants the account of a user who has left, stays in place "
        "after every IAM audit.",
    "storage.publicAccessPrevention":
        "A bucket made public by one binding or ACL is readable by the whole internet. This "
        "constraint blocks allUsers and allAuthenticatedUsers at the control plane, so a mistake "
        "in a bucket policy cannot publish the data.",
    "compute.vmExternalIpAccess":
        "An instance with a public address is reachable from the internet as soon as a firewall "
        "rule allows it. The sensitive-port and SSH/RDP exposures this scan reports all begin with "
        "an external IP that nothing stopped from being assigned.",
    "compute.requireOsLogin":
        "Without OS Login, SSH access is controlled by metadata keys that anyone with "
        "compute.instances.setMetadata can add. That is the project-wide lateral-movement "
        "primitive. With OS Login, access follows IAM and is revoked when the identity is.",
    "compute.skipDefaultNetworkCreation":
        "The default network comes with default-allow-ssh, default-allow-rdp and "
        "default-allow-internal rules open to 0.0.0.0/0. Every new project created without this "
        "constraint starts with those rules in place.",
    "compute.restrictProtocolForwardingCreationForTypes":
        "An external protocol-forwarding rule exposes every port of its target instance to the "
        "internet. A firewall review of the instance does not show the forwarding rule that "
        "does this.",
    "compute.disableSerialPortAccess":
        "The interactive serial console is a login path that does not go through SSH, OS Login "
        "or the network at all. Anyone with compute.instances.setMetadata can enable it and "
        "connect.",
    "compute.requireShieldedVm":
        "Without Secure Boot, vTPM and integrity monitoring, a bootkit or tampered kernel on an "
        "instance cannot be detected, and a compromised image boots with no check.",
    "compute.disableNestedVirtualization":
        "Nested virtualization lets a workload run its own hypervisor and guests inside the "
        "instance. Those guests are outside the inventory, agent and logging that the project "
        "applies to instances.",
    "sql.restrictPublicIp":
        "A Cloud SQL instance with a public address accepts connections from the internet on "
        "3306/5432/1433, so one leaked password is enough to expose the database.",
    "sql.restrictAuthorizedNetworks":
        "Authorized networks are unproxied database access from any public range that is "
        "entered. This constraint prevents the 0.0.0.0/0 entry that this scan reports elsewhere.",
    "essentialcontacts.allowedContactDomains":
        "An essential contact outside the organization's domains receives Google's abuse, "
        "security and suspension notices. An attacker who adds one learns of an investigation "
        "before the owner does, and a contractor who has left keeps receiving them.",
    "compute.disableGuestAttributesAccess":
        "Guest attributes are written from inside the instance and read through the Compute API. "
        "They show whatever the guest publishes (hostnames, keys, tokens) to anyone with "
        "compute.instances.getGuestAttributes.",
    "iam.disableCrossProjectServiceAccountUsage":
        "A service account attached to a workload in another project is controlled by that "
        "project's administrators. So if a project with weaker governance is compromised, the "
        "attacker gets a token for the service account's own project.",
    "compute.restrictXpnProjectLienRemoval":
        "The lien stops a Shared VPC host project from being deleted while service projects "
        "depend on it. Anyone with resourcemanager.projects.updateLiens in the project can remove "
        "it and then delete the network that every attached project runs on.",
    "compute.restrictSharedVpcSubnetworks":
        "Any service project may attach workloads to any shared subnet unless restricted. So a "
        "compromised low-trust project places an instance inside the production network segment.",
    "compute.restrictVpcPeering":
        "A Network Admin in one project can peer its VPC with any other network they hold "
        "permission on. This joins two trust zones at layer 3 without a firewall change that "
        "anyone reviewed.",
    "compute.restrictCloudNATUsage":
        "Cloud NAT gives a private subnet an internet egress path. An unrestricted one lets a "
        "workload in an isolated segment exfiltrate data or download tools through a gateway "
        "created in minutes.",
    "compute.restrictLoadBalancerCreationForTypes":
        "An external load balancer publishes a backend to the internet. Without the constraint a "
        "developer can put a global external HTTP(S) load balancer in front of an internal "
        "service, and no firewall rule on the backend ever shows it.",
    "compute.disableInternetNetworkEndpointGroup":
        "An internet NEG lets a load balancer in the project proxy traffic to any external "
        "FQDN or IP. That is an egress channel, and also a way to serve attacker-controlled "
        "content from a trusted Google front end.",
    "compute.setNewProjectDefaultToZonalDNSOnly":
        "Global internal DNS names conflict across zones and are the form the legacy metadata "
        "server resolves for every instance. Google's constraint description says this one is "
        "provisioned as part of the security baseline, but the baseline page's table does "
        "not list it, so it is treated here as recommended.",
    "compute.disableVpcExternalIpv6":
        "A dual-stack subnet with external IPv6 gives every instance on it a globally routable "
        "address. IPv6 firewall rules are reviewed far less often than IPv4 ones, and the "
        "vmExternalIpAccess constraint does not cover IPv6.",
    "compute.vmCanIpForward":
        "An instance that forwards IP packets can act as a router or NAT between networks, "
        "spoof source addresses and connect segments that the firewall design kept apart.",
    "compute.restrictVpnPeerIPs":
        "A Cloud VPN tunnel to an unapproved peer joins an outside network to the VPC at layer 3. "
        "An attacker with compute.vpnTunnels.create connects their own network to the estate.",
    "compute.trustedImageProjects":
        "Instances boot from any image the creator can read, including public ones. A backdoored "
        "community image, or an image from a project with a typo-squatted (look-alike) name, "
        "becomes the root filesystem of a production workload.",
    "gcp.resourceLocations":
        "Without it a resource can be created in any region. So data leaves the jurisdiction the "
        "organization promised and goes where its monitoring, backups and incident response do "
        "not reach.",
    "gcp.restrictServiceUsage":
        "Every enabled Google Cloud service is attack surface and an exfiltration channel. An "
        "attacker who cannot use Cloud Storage can still stage data through a service nobody "
        "monitors, unless the allowed set is limited.",
    "gcp.restrictNonCmekServices":
        "A resource created with Google-managed encryption cannot be cryptographically revoked. "
        "With CMEK required, disabling the key makes every copy, snapshot and export of the "
        "data unreadable at once.",
    "gcp.restrictCmekCryptoKeyProjects":
        "A CMEK key supplied from an arbitrary project is controlled by that project's "
        "administrators. They can disable it to hold the data for ransom, or read the data "
        "under key IAM that nobody in the data project reviews.",
    "gcp.restrictTLSVersion":
        "TLS 1.0 and 1.1 allow downgrade and padding-oracle attacks against the API traffic that "
        "carries credentials and data. Denying them here closes the path for every resource below.",
    "gcp.detailedAuditLoggingMode":
        "Without request and response bodies in Cloud Storage audit logs, an investigation sees "
        "that an object was read, but not what metadata or ACL was set. Regulated retention rules "
        "(SEC 17a-4, FINRA 4511) expect the detail.",
    "iam.serviceAccountKeyExpiryHours":
        "By default a created key never expires, so a key leaked years ago works today. A "
        "limited lifetime makes a stolen key short-lived and forces rotation.",
    "iam.allowServiceAccountCredentialLifetimeExtension":
        "A twelve-hour access token stays valid twelve times longer in a log, a crash dump or a "
        "stolen session than the one-hour default. Allowing the extension for a service account "
        "lengthens the time in which every leaked token works.",
    "iam.workloadIdentityPoolProviders":
        "Workload Identity Federation lets an external identity provider issue Google "
        "credentials. Without a limit, a provider an attacker controls (or a GitHub repository "
        "they own) can be configured as a trusted issuer.",
    "iam.workloadIdentityPoolAwsAccounts":
        "An AWS account federated into Cloud IAM exchanges its own roles for Google tokens. "
        "Without a limit, any AWS account, including an attacker's, can be configured as a "
        "trusted source.",
    "iam.managed.disableServiceAccountApiKeyCreation":
        "An API key bound to a service account is a bearer credential that acts as the account "
        "against every API in its targets. It has none of the rotation or expiry controls of a "
        "service account key.",
    "iam.serviceAccountKeyExposureResponse":
        "Google scans public repositories for leaked keys. DISABLE_KEY stops a found key at once. "
        "WAIT_FOR_ABUSE leaves it valid until Google observes misuse, which is after the "
        "attacker has used it.",
    "storage.restrictAuthTypes":
        "HMAC-signed requests authenticate with a long-lived secret that IAM Conditions and "
        "Workload Identity do not apply to. A leaked HMAC key reads and writes every bucket the "
        "account can.",
    "storage.secureHttpTransport":
        "The Cloud Storage XML API accepts plaintext HTTP by default. So object data, and the "
        "signature headers that authenticate the request, cross the network in readable form.",
    "cloudfunctions.allowedIngressSettings":
        "A function with ingress ALLOW_ALL answers the internet directly. A leaked trigger URL "
        "or an allUsers invoker binding becomes a public endpoint into the project.",
    "cloudfunctions.requireVPCConnector":
        "A function without a VPC connector reaches the internet directly from Google's network. "
        "So a compromised dependency exfiltrates data through an egress that no firewall sees.",
    "run.allowedIngress":
        "A Cloud Run service with ingress all is a public HTTPS endpoint. Restricting ingress to "
        "internal or load-balancer traffic puts Cloud Armor and IAP in front of it.",
    "run.allowedVPCEgress":
        "A Cloud Run service without VPC egress sends outbound traffic directly to the internet, "
        "outside the VPC firewall and flow logs. Egress through the VPC is what makes an "
        "exfiltration attempt visible.",
    "run.managed.requireInvokerIam":
        "With the invoker IAM check disabled, a Cloud Run service answers anyone who reaches its "
        "URL. This constraint stops the disabling flag from being set on a new revision.",
    "cloudkms.disableBeforeDestroy":
        "An enabled key version destroyed by an attacker with cloudkms.cryptoKeyVersions.destroy "
        "makes every CMEK-protected object unrecoverable after the scheduled window. Requiring "
        "disable first gives a day in which the loss is detected and reversed.",
    "cloudbuild.disableCreateDefaultServiceAccount":
        "The legacy Cloud Build service account holds broad project permissions. "
        "cloudbuild.builds.create then runs attacker-controlled build steps as it. This is the "
        "well-known Rhino escalation.",
    "cloudbuild.useBuildServiceAccount":
        "Enforcing this constraint makes new builds run as the legacy, broadly privileged Cloud "
        "Build service account by default. That opens again the cloudbuild.builds.create "
        "escalation that Google closed. The secure state is NOT enforced.",
    "resourcemanager.allowedExportDestinations":
        "Google's default forbids moving a project to another organization. An allow list lets a "
        "project, with its data, keys and service accounts, be moved into an organization the "
        "owner does not control. That is exfiltration of everything in one API call.",
}

_TIER_TEXT = {
    BASELINE: ("This constraint is in Google's security-baseline (secure-by-default) bundle, "
               "enforced automatically on every organization created since May 2024. An older "
               "organization has to set it manually."),
    DEFAULT: ("Google's managed default already restricts this even where no policy is set, so "
              "the defect is an explicit policy that loosens it. An absent policy is still reported "
              "as not established, because an ancestor outside this scan could hold the override."),
    RECOMMENDED: ("This constraint is NOT in Google's secure-by-default set. Google's default "
                  "leaves it off, so it applies only where an administrator set it."),
}


def tier(constraint: str) -> str:
    return TIER.get(constraint, RECOMMENDED)


def _remediation(constraint: str, kind: str) -> str:
    base = "gcloud resource-manager org-policies"
    if kind == "boolean":
        return f"{base} enable-enforce {constraint} --organization=<ORG>"
    if kind == "boolean_off":
        return f"{base} disable-enforce {constraint} --organization=<ORG>"
    if kind in ("deny_all", "loosen"):
        return f"{base} deny {constraint} --organization=<ORG>"
    if kind == "values":
        good = sorted(VALUE_RULES[constraint][0])
        return f"{base} allow {constraint} {good[0]} --organization=<ORG>"
    return f"{base} allow {constraint} <VALUE> --organization=<ORG>"


def _risk(constraint: str, kind: str, what: str) -> str:
    state = ("it is explicitly enforced at the nearest node that sets it, which turns the "
             "insecure default back on"
             if kind == "boolean_off" else
             "it is explicitly loosened at the nearest node that sets it, or set nowhere this "
             "scan can see" if kind in ("loosen", "values") else
             "it is explicitly off at the nearest node that sets it, or set nowhere this scan "
             "can see")
    return (f"The organization policy constraint {constraint} does not protect the project "
            f"({state}). It controls {what}. {EXPLOIT[constraint]} {_TIER_TEXT[tier(constraint)]} "
            f"A per-resource check can find each case of the defect after it exists. The "
            f"constraint is what stops the next one from being created.")


_D = []
for _cid, (_constraint, _kind, _what) in CONSTRAINTS.items():
    if _kind not in KINDS:
        raise ValueError(f"{_cid}: unknown constraint kind {_kind!r}")
    if _constraint not in EXPLOIT:
        raise ValueError(f"{_cid}: {_constraint} has no exploitation text")
    _sev, _comp = _META.get(_constraint, ("MEDIUM", G.CONFIG))
    _fix = _remediation(_constraint, _kind)
    _D.append(G.define(
        _cid, SECTION, _sev, _comp, _fix,
        _risk(_constraint, _kind, _what),
        f"Nothing stops {_what} being configured insecurely in the project."
        if _kind != "boolean_off" else
        f"The project allows {_what} again, which Google's default had blocked.",
        (f"Set the constraint at the organization: {_fix}."
         if _kind != "boolean_off" else
         f"Remove or disable the enforcing policy at the node that sets it: {_fix}.",
         "Grant exceptions at the folder or project that needs one, with a dated reason. "
         "Do not leave the constraint off everywhere.",
         "Re-run the scan; a policy set nowhere is reported as not established until it is set."),
        "org_policies", "list organization policies"))
DEFS = {d.id: d for d in _D}


def _names(constraint: str) -> Tuple[str, ...]:
    return (constraint,) + TWINS.get(constraint, ())


def _node_policies(rec: AssetRecord, constraint: str) -> List[dict]:
    """Every policy set at the node for the constraint or one of its managed twins."""
    wanted = set()
    for n in _names(constraint):
        wanted.add(n)
        wanted.add(f"constraints/{n}")
    return [p for p in rec.org_policy if str(p.get("constraint") or "") in wanted]


def default_verdict(kind: str, constraint: str) -> bool:
    """Google's own default for the constraint, judged: True where the default is the
    secure state (the DEFAULT tier, ``DEFAULT_SECURE``; an inverted boolean and a
    Google-restricted list are secure by construction), False otherwise."""
    return constraint in DEFAULT_SECURE or kind in ("boolean_off", "loosen")


#: A node's effective state for one constraint:
#:   ("default",)                     Google's default (restoreDefault, or nothing set)
#:   ("bool", enforced)               a boolean policy
#:   ("all", "ALLOW" | "DENY")        a list policy allowing or denying every value
#:   ("values", allowed, denied)      a list policy naming values; with no allowed value
#:                                    it is a deny list (every value it does not deny is
#:                                    allowed), otherwise an allow list less the denied
_State = tuple


def _policy_state(policy: Mapping) -> Tuple[str, Optional[_State]]:
    """How one set policy acts on the hierarchy, as (role, state):

    * ``base``  -- it REPLACES whatever its ancestors set (restoreDefault, a boolean, a
      list policy with ``allValues``, or a list policy that does not inherit);
    * ``merge`` -- a list policy with ``inheritFromParent: true``: its values are merged
      into the parent's effective policy;
    * ``none``  -- it says nothing (``inheritFromParent`` alone, or no policy field).

    v1's rule, from Resource Manager's ListPolicy reference: "by default, a ListPolicy set
    at a resource supersedes any Policy set anywhere up the resource hierarchy"; only
    ``inheritFromParent: true`` merges. A deny list that does not inherit therefore
    replaces an ancestor's deny-all with "everything but these"."""
    if "restoreDefault" in policy:
        return "base", ("default",)
    if "booleanPolicy" in policy:
        return "base", ("bool", bool((policy.get("booleanPolicy") or {}).get("enforced")))
    lp = policy.get("listPolicy")
    if not isinstance(lp, Mapping):
        return "none", None
    all_values = str(lp.get("allValues") or "")
    if all_values in ("ALLOW", "DENY"):
        return "base", ("all", all_values)
    allowed = frozenset(str(v) for v in (lp.get("allowedValues") or ()))
    denied = frozenset(str(v) for v in (lp.get("deniedValues") or ()))
    if lp.get("inheritFromParent"):
        return ("merge", ("values", allowed, denied)) if (allowed or denied) else ("none", None)
    return "base", ("values", allowed, denied)


def _merge(parent: Optional[_State], allowed: frozenset, denied: frozenset) -> _State:
    """The effective list state of inheriting values merged into the parent's effective
    state (Google's hierarchy evaluation: allowed and denied values are combined, a denied
    value always wins, and the default is never merged)."""
    if parent is None or parent[0] == "default":
        return ("values", allowed, denied)
    if parent[0] == "bool":
        return parent
    if parent[0] == "all":
        if parent[1] == "DENY":
            return parent
        return ("values", frozenset(), denied) if denied else parent
    p_allowed, p_denied = parent[1], parent[2]
    if not p_allowed:                       # a deny list: what it does not deny is allowed
        return ("values", frozenset(), p_denied | denied)
    return ("values", p_allowed | allowed, p_denied | denied)


def _judge(state: _State, kind: str, constraint: str) -> Optional[bool]:
    """The check's verdict on an effective state: True enforces, False explicitly does
    not, None decides nothing."""
    tag = state[0]
    if tag == "default":
        return default_verdict(kind, constraint)
    if tag == "bool":
        # a managed boolean twin of a list constraint is read by its own shape
        return (not state[1]) if kind == "boolean_off" else bool(state[1])
    if kind in ("boolean", "boolean_off"):
        return None                         # a list shape on a boolean constraint
    if tag == "all":
        return state[1] == "DENY"
    allowed, denied = state[1], state[2]
    if not allowed and not denied:
        return None
    if kind == "deny_all":
        # a deny list leaves every other value allowed; an allow list is a named exception
        # list, which is neither "deny all" nor "allow all"
        return None if allowed else False
    if kind == "allow_list":
        return bool(allowed)                # a deny list leaves every other value allowed
    if kind == "list":
        return True
    if kind == "loosen":
        return True if denied else False
    if kind == "values":
        good, bad = VALUE_RULES.get(constraint, (frozenset(), frozenset()))
        if any(v in bad for v in allowed):
            return False
        if (allowed and all(v in good for v in allowed)) or (denied and bad <= denied):
            return True
        return None
    return None


def _combine(verdicts: List[Optional[bool]]) -> Optional[bool]:
    """Several policies at one node (a constraint and its managed twins): enforced under
    any name is enforced; otherwise an explicit loosening under any name is the verdict."""
    if any(v is True for v in verdicts):
        return True
    if any(v is False for v in verdicts):
        return False
    return None


def _verdict(policy: dict, kind: str, constraint: str = "") -> Optional[bool]:
    """One policy judged on its own (its ancestors ignored): True when it enforces, False
    when it explicitly does not, None when it says nothing decidable."""
    _role, state = _policy_state(policy)
    if state is None:
        return None
    return _judge(state, kind, constraint)


def _policies_verdict(policies: List[dict], kind: str, constraint: str) -> Optional[bool]:
    """One node's verdict over every policy set there for the constraint and its twins,
    each judged on its own."""
    return _combine([_verdict(p, kind, constraint) for p in policies])


#: The parents an inheriting policy could merge into when no visible node above it sets
#: anything: nothing (or the default), allow all, deny all, an allow list, a deny list.
#: A verdict is drawn from inheriting policies alone only when it is the same over all.
_PARENTS: Tuple[Optional[_State], ...] = (
    None, ("all", "ALLOW"), ("all", "DENY"),
    ("values", frozenset({"\x00parent-allowed"}), frozenset()),
    ("values", frozenset(), frozenset({"\x00parent-denied"})),
)


def _walk(project: str, inv, snap: Snapshot, cid: str) -> Tuple[Optional[bool], Optional[str]]:
    """The policies SET on the project's chain, evaluated the way Google evaluates the
    hierarchy: from the project up, inheriting list policies merge, and the nearest policy
    that does not inherit REPLACES everything above it, so the walk stops there whatever
    it says. Returns (verdict, node): (True|False, node) when that decides it, (None, node)
    when the deciding node's policy is set but does not decide this check, (None, None)
    when no visible node sets the constraint."""
    constraint, kind, _what = CONSTRAINTS[cid]
    # One node may be reported as several records (CAI lists one asset per node, a
    # replayed snapshot may not), so a node's policies are pooled before judging.
    nodes = [("project", [r for r in inv.get("org_policies", []) if r.project == project])]
    # nearest ancestor first, as CAI lists them
    for anc in snap.ancestors.get(project, []):
        nodes.append((anc, [r for r in inv.get("_hierarchy", [])
                            if r.id.endswith("/" + anc) and not r.project]))
    merged_allowed, merged_denied = frozenset(), frozenset()
    merging_at: Optional[str] = None
    for where, recs in nodes:
        policies = [p for r in recs for p in _node_policies(r, constraint)]
        bases: List[_State] = []
        for p in policies:
            role, state = _policy_state(p)
            if role == "base":
                bases.append(state)
            elif role == "merge":
                merged_allowed |= state[1]
                merged_denied |= state[2]
                merging_at = merging_at or where
        if not bases:
            continue                        # nothing here replaces: keep walking up
        if merged_allowed or merged_denied:
            bases = [_merge(b, merged_allowed, merged_denied) for b in bases]
        return _combine([_judge(b, kind, constraint) for b in bases]), where
    if merged_allowed or merged_denied:
        # Inheriting policies with nothing visible above them: their effect depends on what
        # an ancestor outside this scan sets, unless every possible parent agrees.
        outcomes = {_judge(_merge(p, merged_allowed, merged_denied), kind, constraint)
                    for p in _PARENTS}
        return (outcomes.pop() if len(outcomes) == 1 else None), merging_at
    return None, None


def verdict_from_set_policies(project: str, inv, snap: Snapshot, cid: str
                ) -> Optional[Tuple[bool, str]]:
    """The verdict the policies SET decide for ``project`` on check ``cid``: (True, node)
    when the policy in force enforces, (False, node) when it explicitly does not, None when
    no visible node decides (the "not established" case, which the effective-policy read of
    ``engine/gcp_reads`` exists to settle)."""
    v, where = _walk(project, inv, snap, cid)
    return None if v is None else (v, where)


def _how(kind: str) -> str:
    return ("explicitly enforced (the insecure state)" if kind == "boolean_off" else
            "explicitly loosened" if kind in ("loosen", "values") else
            "explicitly not enforced")


def effective_row(snap: Snapshot, project: str, constraint: str) -> Optional[dict]:
    """The recorded effective-policy read for (project, constraint) (``engine/gcp_reads``
    records it on ``snap.reads``), or None when the read did not run."""
    rows = (getattr(snap, "reads", None) or {}).get("effective_org_policy")
    if rows is None:
        return None
    key = f"{project}/{constraint}"
    return next((r for r in rows if r.get("target") == key), None)


def effective_verdict(policy: Mapping, kind: str, constraint: str = "") -> Optional[bool]:
    """A v2 effective policy (``getEffectivePolicy``) -> the check's verdict, through this
    module's own v1 rules: each unconditioned rule becomes a v1 policy and
    ``_policies_verdict`` judges them. A policy whose spec sets no rule is the constraint's
    default, judged by ``default_verdict``: enforced for a constraint whose Google-managed
    default restricts (``DEFAULT_SECURE``), not enforced / allow all otherwise. A rule
    under a condition decides nothing."""
    spec = policy.get("spec") if isinstance(policy.get("spec"), Mapping) else {}
    rules = [r for r in (spec.get("rules") or []) if isinstance(r, Mapping)]
    v1: List[dict] = []
    for r in rules:
        if r.get("condition"):
            continue
        if "enforce" in r:
            v1.append({"booleanPolicy": {"enforced": bool(r.get("enforce"))}})
            continue
        lp: Dict[str, object] = {}
        if r.get("allowAll"):
            lp["allValues"] = "ALLOW"
        if r.get("denyAll"):
            lp["allValues"] = "DENY"
        values = r.get("values") if isinstance(r.get("values"), Mapping) else {}
        if values.get("allowedValues"):
            lp["allowedValues"] = [str(v) for v in values["allowedValues"]]
        if values.get("deniedValues"):
            lp["deniedValues"] = [str(v) for v in values["deniedValues"]]
        if lp:
            v1.append({"listPolicy": lp})
    if not rules:
        v1.append({"restoreDefault": {}})
    if not v1:
        return None
    return _policies_verdict(v1, kind, constraint)


_effective_verdict = effective_verdict


def _constraint_check(cid: str):
    constraint, kind, what = CONSTRAINTS[cid]
    t = tier(constraint)

    def check(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
        resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
        v, where = _walk(project, inv, snap, cid)
        if v is not None:
            if v:
                return [("PASS", resource, f"{constraint} enforced at {where} | project {project}")]
            return [("FAIL", resource, f"{constraint} {_how(kind)} at {where} | project {project}")]
        # Nothing visible decides it: set nowhere this scan can see, or set (at ``where``) in
        # a form this check cannot judge, such as an allow list on a deny-all constraint or
        # an inheriting list whose parent is out of sight. The effective policy, where it was
        # read (engine/gcp_reads, orgpolicy.policy.get), is Google's own answer and settles it.
        if where is not None:
            unseen = (f"is set at {where} in a form that does not decide whether it is "
                      f"enforced")
        else:
            unseen = "is set nowhere this scan can see"
        row = effective_row(snap, project, constraint)
        if row is not None:
            if "item" in row:
                v = _effective_verdict(row["item"], kind, constraint)
                if v is True:
                    return [("PASS", resource, f"{constraint} enforced by the effective policy "
                                               f"(getEffectivePolicy) | project {project}")]
                if v is False:
                    return [("FAIL", resource, f"{constraint} {_how(kind)} by the effective policy "
                                               f"(getEffectivePolicy) | project {project}")]
                return [("WARN", resource, f"{constraint} {unseen}, and the effective policy "
                                           f"decides it only under a condition or in a form this "
                                           f"check cannot judge | project {project}")]
            return [("WARN", resource, f"{constraint} {unseen}, and the effective policy could "
                                       f"not be read: {row.get('gap')} | project {project}")]
        if where is not None:
            return [("WARN", resource,
                     f"{constraint} {unseen}; the effective policy is not established "
                     f"| project {project}")]
        if t == DEFAULT:
            why = ("Google's managed default restricts it unless an ancestor overrides it, and "
                   "no policy under this name is visible to this scan; the effective policy is "
                   "not established")
        else:
            why = ("the effective policy is not established (Google's default depends on the "
                   "organization's age)" if t == BASELINE else
                   "the effective policy is not established (Google's default leaves it off)")
        return [("WARN", resource,
                 f"{constraint} is set nowhere this scan can see; {why} | project {project}")]
    return check


PAP_CONSTRAINT = "storage.publicAccessPrevention"


def public_access_prevention(snap: Snapshot, org_policies: Sequence[AssetRecord], project: str
                             ) -> Tuple[Optional[bool], str]:
    """Does ``storage.publicAccessPrevention`` protect the project's buckets? A bucket
    whose own setting is ``inherited`` takes it from here, and the Cloud Storage API
    reports only the bucket's own value. Judged exactly as GCP-ORG-06 judges it: the
    policies SET (the project, then the nearest ancestor that decides), then the recorded
    effective policy. (True, how) enforced, (False, how) explicitly not enforced,
    (None, why) not established. The one place this is decided: the access graph (R-48)
    and GCP-STG-03 (R-74) both ask it."""
    cid = next(c for c, (con, _k, _w) in CONSTRAINTS.items() if con == PAP_CONSTRAINT)
    per = {"org_policies": [r for r in org_policies if r.project == project],
           "_hierarchy": [r for r in org_policies if not r.project]}
    decided = verdict_from_set_policies(project, per, snap, cid)
    if decided is not None:
        v, where = decided
        return v, f"{PAP_CONSTRAINT} is {'enforced' if v else 'explicitly not enforced'} at {where}"
    row = effective_row(snap, project, PAP_CONSTRAINT)
    if row is not None and "item" in row:
        v = effective_verdict(row["item"], "boolean", PAP_CONSTRAINT)
        if v is not None:
            return v, (f"{PAP_CONSTRAINT} is {'enforced' if v else 'not enforced'} by the effective "
                       f"policy (getEffectivePolicy)")
        return None, (f"{PAP_CONSTRAINT} is set nowhere this scan can see, and the effective policy "
                      f"decides it only under a condition")
    if row is not None:
        return None, (f"{PAP_CONSTRAINT} is set nowhere this scan can see, and the effective policy "
                      f"could not be read: {row.get('gap')}")
    return None, (f"{PAP_CONSTRAINT} is set nowhere this scan can see on project {project} or its "
                  f"ancestors, and the effective policy was not read (Google's default depends on the "
                  f"organization's age)")


CHECKS: Dict[str, tuple] = {}
PROJECT_CHECKS: Dict[str, tuple] = {cid: (("org_policies",), _constraint_check(cid))
                                    for cid in CONSTRAINTS}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
