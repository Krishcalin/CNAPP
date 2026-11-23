# MonitorCloud reader: what a customer tenant grants MonitorCloud's multi-tenant Entra app, as
# code. The read-only Microsoft Graph application permissions that admin consent grants,
# and Reader at a management group (the Tenant Root Group unless you name another), so
# every subscription under it, today's and tomorrow's, is in scope. Nothing here can
# write: no ReadWrite Graph permission, and no role that can change a resource or an
# assignment.
#
# Binding the tenant to your MonitorCloud workspace still goes through the console's consent
# link. That redirect carries the single-use state the hub checks (hub/cnapp_consent.py);
# without it the hub has no proof the tenant is yours. Apply this before or after the
# consent: both converge on the same service principal.

locals {
  # The Graph application permissions the hub reads today, one per Graph query in
  # engine/azure_directory.QUERIES. tests/test_azure_iac.py keeps the two in step: a new
  # query that needs a new permission fails that test until it is granted here.
  graph_permissions = toset([
    "Application.Read.All",
    "AuditLog.Read.All",
    "GroupMember.Read.All",
    "Policy.Read.All",
    "RoleManagement.Read.Directory",
  ])

  # Built-in roles. Reader is what Resource Graph needs to see a subscription and its
  # resources. Security Reader adds Defender for Cloud's assessments, which nothing reads
  # yet, so it is off unless asked for.
  arm_roles = toset(concat(["Reader"], var.grant_security_reader ? ["Security Reader"] : []))

  # The Tenant Root Group's id is the tenant's own id.
  management_group_id = coalesce(var.management_group_id, data.azuread_client_config.current.tenant_id)
}

data "azuread_client_config" "current" {}

# The MonitorCloud app's service principal in this tenant: created here, or adopted when admin
# consent has already created it.
resource "azuread_service_principal" "overwatch" {
  client_id    = var.overwatch_client_id
  use_existing = true
}

data "azuread_service_principal" "msgraph" {
  client_id = "00000003-0000-0000-c000-000000000000" # Microsoft Graph, the same in every tenant
}

resource "azuread_app_role_assignment" "graph" {
  for_each            = local.graph_permissions
  app_role_id         = data.azuread_service_principal.msgraph.app_role_ids[each.value]
  principal_object_id = azuread_service_principal.overwatch.object_id
  resource_object_id  = data.azuread_service_principal.msgraph.object_id
}

resource "azurerm_role_assignment" "arm" {
  for_each             = local.arm_roles
  scope                = "/providers/Microsoft.Management/managementGroups/${local.management_group_id}"
  role_definition_name = each.value
  principal_id         = azuread_service_principal.overwatch.object_id
  principal_type       = "ServicePrincipal"
}
