"""F11 of docs/MULTICLOUD_ROADMAP.md — engine/cnapp_endpoints, the per-environment host
registry, and the NETWORK.md block generated from it.

The guarantees: every host is a bare host; environments in different sovereign
partitions never share a host (a commercial host copied into a government environment
would send that tenant's token request out of its partition); the scope store accepts
exactly the registry's environments; NETWORK.md lists exactly the registry's hosts; and
the values agree with each provider's official SDK wherever that SDK is installed.
"""
import itertools
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from engine import cnapp_endpoints as E
from engine import cnapp_ref
from hub import cnapp_scopes

import gen_network_endpoints as G                                        # noqa: E402


def _envs():
    return [env for envs in E.ENVIRONMENTS.values() for env in envs]


# ── the registry's shape ─────────────────────────────────────────────────────
def test_every_non_aws_provider_has_environments_and_aws_has_none():
    assert set(E.ENVIRONMENTS) == set(cnapp_ref.PROVIDERS) - {"aws"}
    for provider, envs in E.ENVIRONMENTS.items():
        assert envs and all(env.provider == provider for env in envs)
        assert len(set(E.names(provider))) == len(envs), provider


@pytest.mark.parametrize("host", ["https://login.microsoftonline.com", "Login.example.com",
                                  "example.com/path", "{tenant}.example.com", "localhost",
                                  "example.com.", ""])
def test_a_host_that_is_not_bare_is_refused(host):
    with pytest.raises(ValueError):
        E.Environment("azure", "x", "commercial", token=(host,))


def test_an_unknown_partition_is_refused():
    with pytest.raises(ValueError):
        E.Environment("azure", "x", "eu-sovereign")


def test_environments_in_different_partitions_share_no_host():
    for provider, envs in E.ENVIRONMENTS.items():
        for a, b in itertools.combinations(envs, 2):
            if a.partition == b.partition or b.name == a.same_hosts_as \
                    or a.name == b.same_hosts_as:
                continue
            shared = set(a.hosts()) & set(b.hosts())
            assert not shared, (f"{provider}: {a.name} ({a.partition}) and {b.name} "
                                f"({b.partition}) share {sorted(shared)}")


def test_a_declared_shared_host_set_is_really_shared():
    """same_hosts_as is the one exemption from partition separation, so it must name a
    real sibling and the two host sets must be identical, not merely overlapping."""
    declared = [env for env in _envs() if env.same_hosts_as]
    assert [(e.provider, e.name) for e in declared] == [("alibaba", "china")]
    for env in declared:
        sibling = E.get(env.provider, env.same_hosts_as)
        assert sibling.partition != env.partition and sibling.hosts() == env.hosts()


def test_get_names_an_unknown_environment():
    assert E.get("oracle", "oc4").partition == "uk-gov"
    with pytest.raises(KeyError):
        E.get("azure", "germany")


# ── its callers ──────────────────────────────────────────────────────────────
def test_the_scope_store_accepts_exactly_the_registry_environments():
    assert cnapp_scopes.ENVIRONMENTS == {p: E.names(p) for p in E.ENVIRONMENTS}
    assert cnapp_scopes.ENVIRONMENTS["azure"][0] == "public"         # the default
    assert cnapp_scopes.ENVIRONMENTS["oracle"] == ("oc1", "oc2", "oc3", "oc4")


def test_network_md_lists_exactly_the_registry_hosts():
    assert G.main(["--check"]) == 0, (
        "NETWORK.md's endpoint block is stale: run "
        "`python scripts/gen_network_endpoints.py --update` and review the diff")
    block = G.render()
    for env in _envs():
        for host in env.hosts():
            assert f"`{host.replace('{region}', '<region>')}`" in block


def test_the_block_markers_are_required():
    with pytest.raises(SystemExit):
        G.splice("no markers here", G.render())
    with pytest.raises(SystemExit):
        G.splice(G.BEGIN + G.BEGIN + G.END, G.render())


# ── the values agree with the official SDKs, wherever one is installed ───────
# None of these SDKs is a dependency yet. Each test runs once its provider lands
# (Phase 1) and its SDK is in requirements, so a release that moves a host fails here.
def test_azure_authority_hosts_match_azure_identity():
    identity = pytest.importorskip("azure.identity")
    hosts = identity.AzureAuthorityHosts
    assert E.get("azure", "public").token == (hosts.AZURE_PUBLIC_CLOUD,)
    assert E.get("azure", "usgov").token == (hosts.AZURE_GOVERNMENT,)
    assert E.get("azure", "china").token == (hosts.AZURE_CHINA,)


def test_azure_resource_manager_hosts_match_azure_mgmt_core():
    tools = pytest.importorskip("azure.mgmt.core.tools")
    clouds = pytest.importorskip("azure.core").AzureClouds
    for name, cloud in (("public", clouds.AZURE_PUBLIC_CLOUD),
                        ("usgov", clouds.AZURE_US_GOVERNMENT),
                        ("china", clouds.AZURE_CHINA_CLOUD)):
        arm = tools.get_arm_endpoints(cloud)["resource_manager"]
        assert E.get("azure", name).inventory == (arm.split("//", 1)[1].strip("/"),)


def test_azure_graph_hosts_match_msgraph_core():
    clouds = pytest.importorskip("msgraph_core").NationalClouds
    host = {c.name: c.value.split("//", 1)[1].strip("/") for c in clouds}
    assert E.get("azure", "public").directory == (host["Global"],)
    assert E.get("azure", "usgov").directory == (host["US_GOV"], host["US_DoD"])
    assert E.get("azure", "china").directory == (host["China"],)


def test_oracle_realm_domains_match_the_oci_sdk():
    realms = pytest.importorskip("oci.regions_definitions").REALMS
    for env in E.ENVIRONMENTS["oracle"]:
        assert all(h.endswith("." + realms[env.name]) for h in env.hosts()), env.name


def test_gcp_hosts_sit_in_the_google_auth_universe():
    helpers = pytest.importorskip("google.auth._helpers")
    env = E.get("gcp", "public")
    assert all(h.endswith("." + helpers.DEFAULT_UNIVERSE_DOMAIN) for h in env.hosts())


def test_alibaba_sts_and_ram_hosts_match_the_alibaba_sdk():
    """The hosts the SDK's own endpoint rules resolve: RAM is ``central`` (one host), STS
    is ``regional``, and the SDK's endpoint map sends some regions to the central STS host."""
    pytest.importorskip("alibabacloud_ram20150501")
    from alibabacloud_ram20150501.client import Client as Ram
    from alibabacloud_sts20150401.client import Client as Sts
    from alibabacloud_tea_openapi import utils_models

    def cfg(**kw):
        return utils_models.Config(access_key_id="x", access_key_secret="y", **kw)
    env = E.get("alibaba", "international")
    assert env.directory == (Ram(cfg())._endpoint,)
    regional = Sts(cfg(region_id="ap-southeast-1"))._endpoint
    mapped = Sts(cfg(region_id="ap-south-1"))._endpoint
    assert env.token == (mapped, regional.replace("ap-southeast-1", "{region}"))


def test_a_refused_environment_is_never_listed_as_called():
    """Alibaba's China site can be stored and is refused when a session opens, so its row
    must not say its hosts are called."""
    assert G.refused_environments()["alibaba"] == ("china",)
    rows = {}
    for line in G.render().splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) > 8 and cells[1] in E.ENVIRONMENTS:
            rows[(cells[1], cells[2])] = cells[7]
    assert rows[("alibaba", "international")] == "token, directory"
    assert rows[("alibaba", "china")] == "—"
    assert rows[("azure", "china")] == "token, inventory, directory"


def test_called_today_comes_from_the_shipped_plugins_and_names_real_roles():
    """NETWORK.md must not claim a host is called unless a registered plugin says so."""
    called = G.called_roles()
    assert called["azure"] == ("token", "inventory", "directory")
    assert set(called) <= {"aws"} | set(E.ENVIRONMENTS)
    roles = {"token", "inventory", "directory"}
    assert all(set(r) <= roles for r in called.values())
