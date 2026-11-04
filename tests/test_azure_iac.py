"""Phase 1, Azure slice 3: the Azure onboarding modules grant what the hub reads, and
nothing that writes (deploy/azure, docs/MULTICLOUD_ROADMAP.md §6.1).

THE GRANTS ARE DERIVED, NOT LISTED TWICE. The Microsoft Graph permissions every module
must carry are the ones the Graph queries in engine/azure_directory name, so a query that
needs a new permission fails here until the modules grant it, and a permission no query
uses fails here until it is dropped. Structural: no terraform or bicep binary is needed.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import azure_directory                                       # noqa: E402
from hub import cnapp_federation                                         # noqa: E402

AZ = os.path.join(ROOT, "deploy", "azure")
CUSTOMER_TF = os.path.join(AZ, "terraform", "main.tf")
HUB_APP_TF = os.path.join(AZ, "hub-app", "main.tf")
BICEP = os.path.join(AZ, "bicep", "overwatch-reader.bicep")

READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
SECURITY_READER = "39bc4728-0917-49c7-9d2c-d95423bc2eb4"
#: Built-in roles that can write resources or role assignments. None may appear.
WRITE_ROLES = {"Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
               "Contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
               "User Access Administrator": "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"}


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


#: A quoted string (kept) or a comment (dropped), whichever starts first.
_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"' r"|'(?:\\.|[^'\\])*'" r"|(?:#|//)[^\n]*")


def _code(path):
    """The file without its comments, so prose about what is NOT granted cannot pass or
    fail a check about what is. A ``//`` inside a string (``api://...``) is not one."""
    return _TOKEN.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else "", _read(path))


def _graph_permissions(path):
    m = re.search(r"graph_permissions\s*=\s*toset\(\[(.*?)\]\)", _code(path), re.S)
    assert m, f"{path}: no graph_permissions list"
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def _needed():
    """Every permission the directory's reads need, the per-object reads included (group
    membership is read per group): the one list the consent request also carries."""
    need = set(azure_directory.GRAPH_PERMISSIONS)
    assert {q.permission for q in azure_directory.QUERIES.values()} <= need
    return need


def _all_files():
    for d, _dirs, files in os.walk(AZ):
        for f in files:
            if f.endswith((".tf", ".bicep")):
                yield os.path.join(d, f)


def test_every_module_grants_exactly_the_graph_permissions_the_queries_need():
    need = _needed()
    assert need, "the derivation found nothing to compare against"
    for path in (CUSTOMER_TF, HUB_APP_TF):
        assert _graph_permissions(path) == need, os.path.relpath(path, ROOT)


def test_every_graph_permission_is_a_read():
    for path in (CUSTOMER_TF, HUB_APP_TF):
        for perm in _graph_permissions(path):
            assert re.fullmatch(r"[A-Za-z]+\.Read\.[A-Za-z]+", perm), perm
    for path in _all_files():
        assert "ReadWrite" not in _code(path), os.path.relpath(path, ROOT)


def test_the_hub_app_requests_application_permissions_on_graph_only():
    code = _code(HUB_APP_TF)
    assert re.findall(r'type\s*=\s*"(\w+)"', code) == ["Role"], "never a delegated scope"
    assert code.count("required_resource_access {") == 1
    assert 'sign_in_audience = "AzureADMultipleOrgs"' in code


def test_the_hub_apps_federated_credential_trusts_the_audience_the_hub_asks_for():
    code = _code(HUB_APP_TF)
    assert re.search(r'audiences\s*=\s*\["%s"\]' % re.escape(cnapp_federation.ENTRA_AUDIENCE),
                     code)
    # The issuer and subject are not known until the §13 spike: inputs, never literals.
    assert re.search(r"issuer\s*=\s*var\.aws_token_issuer", code)
    assert re.search(r"subject\s*=\s*var\.aws_token_subject", code)


def test_no_module_grants_a_role_that_can_write():
    for path in _all_files():
        code = _code(path)
        for name, guid in WRITE_ROLES.items():
            assert guid not in code.lower(), (os.path.relpath(path, ROOT), name)
            assert f'"{name}"' not in code and f"'{name}'" not in code, \
                (os.path.relpath(path, ROOT), name)


def test_terraform_grants_reader_always_and_security_reader_only_when_asked():
    code = _code(CUSTOMER_TF)
    m = re.search(r"arm_roles\s*=\s*toset\(concat\(\[(.*?)\],\s*var\.grant_security_reader"
                  r"\s*\?\s*\[(.*?)\]\s*:\s*\[\]\)\)", code, re.S)
    assert m, "arm_roles changed shape: re-check what it grants"
    assert re.findall(r'"([^"]+)"', m.group(1)) == ["Reader"]
    assert re.findall(r'"([^"]+)"', m.group(2)) == ["Security Reader"]
    variables = _code(os.path.join(AZ, "terraform", "variables.tf"))
    assert re.search(r'variable "grant_security_reader".*?default\s*=\s*false', variables, re.S)


def test_terraform_grants_at_a_management_group_defaulting_to_the_tenant_root():
    code = _code(CUSTOMER_TF)
    assert 'scope                = "/providers/Microsoft.Management/managementGroups/' \
           '${local.management_group_id}"' in code
    assert re.search(r"coalesce\(var\.management_group_id,\s*data\.azuread_client_config"
                     r"\.current\.tenant_id\)", code)
    assert 'principal_type       = "ServicePrincipal"' in code


def test_bicep_grants_reader_at_a_management_group_and_nothing_from_graph():
    code = _code(BICEP)
    assert "targetScope = 'managementGroup'" in code
    assert set(re.findall(r"'([0-9a-f]{8}-[0-9a-f-]{27})'", code)) == {READER, SECURITY_READER}
    assert "var roles = grantSecurityReader ? [reader, securityReader] : [reader]" in code
    assert re.search(r"param grantSecurityReader bool = false", code)
    assert "Microsoft.Graph" not in code and "appRoleAssign" not in code
    resources = re.findall(r"resource \w+ '([^']+)'", code)
    assert resources == ["Microsoft.Authorization/roleAssignments@2022-04-01"]
