#!/usr/bin/env python3
"""cnapp_endpoints.py — the hosts each cloud's provider reaches, per sovereign
environment (F11 of docs/MULTICLOUD_ROADMAP.md; §3, principle 4).

WHY A REGISTRY
--------------
An Azure US Government tenant must never be sent to ``login.microsoftonline.com``, and a
UK Government OCI tenancy lives under a different domain from a commercial one. Which
hosts an environment uses is a fact about the cloud, so it is stated once, here, and
everything else derives from it:

* ``hub/cnapp_scopes`` accepts only the environments named here;
* the multi-cloud section of ``NETWORK.md`` is generated from it
  (``scripts/gen_network_endpoints.py``), so the egress inventory a customer writes
  firewall rules from cannot drift from what the code would reach;
* each provider's SDK client factory (Phase 1) pins its endpoints from it.

Nothing calls these hosts yet: no non-AWS provider plugin ships. AWS is not listed,
because botocore resolves AWS endpoints itself and ``NETWORK.md`` covers that row.

WHERE THE VALUES COME FROM
--------------------------
Each value was read from the provider's official SDK (D15), not typed from memory:
azure-identity 1.27 ``AzureAuthorityHosts``, azure-mgmt-core 1.6 ``get_arm_endpoints``,
msgraph-core 1.5 ``NationalClouds``, oci 2.189 ``REALMS`` and its client endpoint
templates, google-auth 2.62's universe domain and STS default, and the Alibaba Cloud
STS, RAM and Resource Center clients. ``tests/test_cnapp_endpoints.py`` re-checks them
against whichever of those SDKs is installed, so an SDK release that moves a host fails
a test.

Hosts are bare (no scheme, no path). ``{region}`` stands for the region a call targets.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

#: The sovereign boundary an environment's endpoints sit in. Different partitions never
#: share a host (tests/test_cnapp_endpoints.py), unless an environment declares
#: ``same_hosts_as``. One hub serves commercial, US Gov and China connections at once
#: (D16, docs/DECISIONS.md), so a connection's partition decides its endpoints and its
#: credential, never which hub it belongs to.
PARTITIONS = ("commercial", "us-gov", "uk-gov", "china")

_HOST = re.compile(r"^(?:[a-z0-9-]+|\{region\})(?:\.(?:[a-z0-9-]+|\{region\}))+$")


@dataclass(frozen=True)
class Environment:
    """One sovereign environment of one provider, and the hosts it is reached on.

    ``token`` exchanges a credential for an access token; ``inventory`` is the bulk
    inventory API the roadmap names for that cloud (§4.8); ``directory`` holds
    identities and their role assignments."""
    provider: str
    name: str
    partition: Optional[str]           # None: no fixed partition (a customer's cluster)
    token: Tuple[str, ...] = ()
    inventory: Tuple[str, ...] = ()
    directory: Tuple[str, ...] = ()
    same_hosts_as: Optional[str] = None
    note: str = ""

    def __post_init__(self):
        if self.partition is not None and self.partition not in PARTITIONS:
            raise ValueError(f"{self.provider}/{self.name}: unknown partition "
                             f"{self.partition!r}")
        for host in self.hosts():
            if not _HOST.match(host):
                raise ValueError(f"{self.provider}/{self.name}: {host!r} is not a bare "
                                 f"lower-case host ({{region}} is the only placeholder)")

    def hosts(self) -> Tuple[str, ...]:
        """Every host, each once, in role order."""
        return tuple(dict.fromkeys(self.token + self.inventory + self.directory))


def _oci(realm: str, domain: str, partition: str) -> Environment:
    return Environment(
        "oracle", realm, partition,
        token=(f"auth.{{region}}.{domain}",),
        inventory=(f"query.{{region}}.oci.{domain}", f"iaas.{{region}}.{domain}",
                   f"objectstorage.{{region}}.{domain}", f"dns.{{region}}.oci.{domain}",
                   f"cloudguard-cp-api.{{region}}.oci.{domain}"),
        directory=(f"identity.{{region}}.oci.{domain}",),
        note="Only instance-principal connections reach the auth host; an API key "
             "signs each request and exchanges no token.")


_ALIBABA = dict(token=("sts.aliyuncs.com", "sts.{region}.aliyuncs.com"),
                inventory=("resourcecenter.aliyuncs.com",),
                directory=("ram.aliyuncs.com",))

#: provider -> its environments; the first is the default.
#: The Dialogflow CX agent regions Google's region page lists ("Agent region ID"), each
#: served from <region>-dialogflow.googleapis.com; ``global`` is dialogflow.googleapis.com.
DIALOGFLOW_REGIONS = (
    "us-central1", "northamerica-northeast1", "us-east1", "us-west1", "us",
    "europe-west1", "europe-west2", "europe-west3", "europe-west4", "europe-west6",
    "australia-southeast1", "asia-northeast1", "asia-south1", "asia-southeast1",
    "asia-southeast2",
)

ENVIRONMENTS: Dict[str, Tuple[Environment, ...]] = {
    "azure": (
        Environment("azure", "public", "commercial",
                    token=("login.microsoftonline.com",),
                    inventory=("management.azure.com",),
                    directory=("graph.microsoft.com",)),
        Environment("azure", "usgov", "us-gov",
                    token=("login.microsoftonline.us",),
                    inventory=("management.usgovcloudapi.net",),
                    directory=("graph.microsoft.us", "dod-graph.microsoft.us"),
                    note="GCC High tenants use graph.microsoft.us and DoD tenants "
                         "dod-graph.microsoft.us."),
        Environment("azure", "china", "china",
                    token=("login.chinacloudapi.cn",),
                    inventory=("management.chinacloudapi.cn",),
                    directory=("microsoftgraph.chinacloudapi.cn",),
                    note="Operated by 21Vianet."),
    ),
    "gcp": (
        Environment("gcp", "public", "commercial",
                    token=("sts.googleapis.com", "iamcredentials.googleapis.com"),
                    inventory=("cloudasset.googleapis.com", "orgpolicy.googleapis.com",
                               "accessapproval.googleapis.com", "iam.googleapis.com",
                               "dialogflow.googleapis.com")
                    + tuple(f"{r}-dialogflow.googleapis.com" for r in DIALOGFLOW_REGIONS),
                    directory=("admin.googleapis.com",),
                    note="IAM policy is read through Cloud Asset Inventory. "
                         "iamcredentials is reached only when the connection "
                         "impersonates a service account. orgpolicy and accessapproval "
                         "answer the declared reads of engine/gcp_reads (the effective "
                         "organization policy, Access Approval settings), and iam the "
                         "IAM deny policies (granted on an organization only). dialogflow "
                         "answers a global Dialogflow CX agent's intents, entity types, "
                         "flows and pages, and <region>-dialogflow a regional agent's, read "
                         "only for an agent that logs. admin is the "
                         "Workspace directory, reached only when a connection opts in "
                         "with a Workspace customer id and an admin subject."),
    ),
    "oracle": (
        _oci("oc1", "oraclecloud.com", "commercial"),
        _oci("oc2", "oraclegovcloud.com", "us-gov"),
        _oci("oc3", "oraclegovcloud.com", "us-gov"),
        _oci("oc4", "oraclegovcloud.uk", "uk-gov"),
    ),
    "alibaba": (
        Environment("alibaba", "international", "commercial",
                    note="STS is called on the region a connection names (never a "
                         "mainland China region), to assume the scanner role; RAM "
                         "answers on one central host. sts.aliyuncs.com is where the SDK "
                         "sends the regions its own endpoint map lists; the hub names "
                         "the regional host itself and does not call it. Resource "
                         "Center is not read yet.", **_ALIBABA),
        Environment("alibaba", "china", "china", same_hosts_as="international",
                    note="The same API domain as the international site. The China "
                         "site is a separate account system, so it is a separate "
                         "partition. A China-site connection can be stored and is "
                         "refused when a session is opened.", **_ALIBABA),
    ),
    "kubernetes": (
        Environment("kubernetes", "default", None,
                    note="The cluster's own API server, taken from the connection. "
                         "There is no fixed host."),
    ),
}


def names(provider: str) -> Tuple[str, ...]:
    """The environment names a provider has, default first."""
    return tuple(e.name for e in ENVIRONMENTS[provider])


def get(provider: str, name: str) -> Environment:
    for env in ENVIRONMENTS[provider]:
        if env.name == name:
            return env
    raise KeyError(f"{provider} has no environment {name!r}")
