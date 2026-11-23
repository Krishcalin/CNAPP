# The MonitorCloud app registration: applied once per cloud by whoever runs the hub, in the
# hub operator's own tenant, never in a customer's. It is multi-tenant, so a customer's
# administrator can consent to it, and what the consent link grants (`.default`) is exactly
# the permission list below. That list is the least-privilege boundary for every customer.
#
# The hub signs in as this app without a secret: AWS STS signs a JWT for the hub's IAM role
# (hub/cnapp_federation.py), and the federated identity credential below tells Entra to
# trust that issuer and subject. The exact issuer and subject AWS puts in the token have not
# been checked against a real tenant yet (docs/MULTICLOUD_ROADMAP.md §13), so both are
# inputs here, not guesses.

locals {
  # The same list as deploy/azure/terraform; tests/test_azure_iac.py holds both to the
  # Graph queries in engine/azure_directory.
  graph_permissions = toset([
    "Application.Read.All",
    "AuditLog.Read.All",
    "GroupMember.Read.All",
    "Policy.Read.All",
    "RoleManagement.Read.Directory",
  ])
}

data "azuread_service_principal" "msgraph" {
  client_id = "00000003-0000-0000-c000-000000000000" # Microsoft Graph, the same in every tenant
}

resource "azuread_application" "overwatch" {
  display_name     = var.display_name
  sign_in_audience = "AzureADMultipleOrgs"

  web {
    redirect_uris = [var.consent_redirect_uri]
  }

  required_resource_access {
    resource_app_id = data.azuread_service_principal.msgraph.client_id
    dynamic "resource_access" {
      for_each = local.graph_permissions
      content {
        id   = data.azuread_service_principal.msgraph.app_role_ids[resource_access.value]
        type = "Role" # an application permission, never a delegated one
      }
    }
  }
}

resource "azuread_application_federated_identity_credential" "aws_hub" {
  application_id = azuread_application.overwatch.id
  display_name   = "overwatch-hub-aws"
  description    = "The MonitorCloud hub's AWS IAM role, through AWS outbound identity federation."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = var.aws_token_issuer
  subject        = var.aws_token_subject
}
