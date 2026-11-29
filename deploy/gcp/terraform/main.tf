# MonitorCloud scanner identity for Google Cloud: a read-only service account that the
# MonitorCloud hub impersonates through a workload identity pool. No key is created.
#
# What this module creates, and nothing else:
#   - one service account (the scanner);
#   - one workload identity pool and one OIDC provider in it, trusting ONE issuer (the
#     hub's), ONE subject (the hub's identity) and ONE audience (this provider's own);
#   - the binding that lets that one subject impersonate the scanner account;
#   - read-only role bindings on the organization, folder or project you connect.
#
# The roles are the ones the collector reads through:
#   roles/cloudasset.viewer        Cloud Asset Inventory: every resource, IAM policy,
#                                  organization policy and OS inventory the checks read
#   roles/orgpolicy.policyViewer   the effective organization policy (orgpolicy.policy.get)
#   roles/accessapproval.viewer    Access Approval settings (accessapproval.settings.get)
#   roles/iam.denyReviewer         IAM deny policies (iam.denypolicies.list/get), org only
#   roles/dialogflow.reader        a Dialogflow CX agent's intents, entity types, flows and
#                                  pages (dialogflow.<kind>.list), for parameter redaction
# All but the first answer the reads declared in engine/gcp_reads.py. Turn any off with its
# variable: the checks that need it then say "not evaluated" or "not read", never "pass".

data "google_project" "host" {
  project_id = var.project_id
}

locals {
  # The provider's resource path, and the two forms of its name the trust uses.
  provider_path = "projects/${data.google_project.host.number}/locations/global/workloadIdentityPools/${var.pool_id}/providers/${var.provider_id}"
  # What the hub sends to Google's token exchange, and what you paste into the console.
  provider_audience = "//iam.googleapis.com/${local.provider_path}"
  # What the hub asks its own cloud to put in the token's "aud" claim for this provider.
  hub_token_audience = "https:${local.provider_audience}"

  # The read permissions beyond Cloud Asset Inventory, and the role that carries each.
  read_roles = merge(
    var.enable_org_policy_read ? { "orgpolicy.policy.get" = "roles/orgpolicy.policyViewer" } : {},
    var.enable_access_approval_read ? { "accessapproval.settings.get" = "roles/accessapproval.viewer" } : {},
    # Deny Reviewer can be granted on an organization only: a folder or project root leaves
    # the deny policies unread, which every path then says.
    var.enable_deny_policy_read && var.root_scope_kind == "org" ? { "iam.denypolicies.list" = "roles/iam.denyReviewer", "iam.denypolicies.get" = "roles/iam.denyReviewer" } : {},
    # Dialogflow API Reader: "Dialogflow-specific read-only calls". It also carries
    # dialogflow.agents.export, which the scanner never sends.
    var.enable_dialogflow_read ? { "dialogflow.intents.list" = "roles/dialogflow.reader", "dialogflow.entityTypes.list" = "roles/dialogflow.reader", "dialogflow.flows.list" = "roles/dialogflow.reader", "dialogflow.pages.list" = "roles/dialogflow.reader" } : {},
  )
  roles = toset(concat(["roles/cloudasset.viewer"], values(local.read_roles)))
}

resource "google_service_account" "scanner" {
  project      = var.project_id
  account_id   = var.service_account_id
  display_name = "MonitorCloud scanner (read-only)"
  description  = "Impersonated by the MonitorCloud hub through workload identity federation. Holds read-only roles."
}

resource "google_iam_workload_identity_pool" "overwatch" {
  project                   = var.project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "MonitorCloud"
  description               = "Trusts the MonitorCloud hub's identity, and nothing else."
}

resource "google_iam_workload_identity_pool_provider" "hub" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.overwatch.workload_identity_pool_id
  workload_identity_pool_provider_id = var.provider_id
  display_name                       = "MonitorCloud hub"

  attribute_mapping = {
    "google.subject" = "assertion.sub"
  }
  # Only the hub's own identity. Without this, any token the issuer signs for this
  # audience would be accepted.
  attribute_condition = "assertion.sub == \"${var.hub_token_subject}\""

  oidc {
    issuer_uri = var.hub_token_issuer
    # Stated, so the trust does not depend on a default.
    allowed_audiences = [local.hub_token_audience]
  }
}

# The one subject that may act as the scanner account.
resource "google_service_account_iam_member" "hub_impersonates_scanner" {
  service_account_id = google_service_account.scanner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.overwatch.name}/subject/${var.hub_token_subject}"
}

# Read-only roles on what you connect: exactly one of the three blocks below applies.
resource "google_organization_iam_member" "scanner" {
  for_each = var.root_scope_kind == "org" ? local.roles : toset([])
  org_id   = var.root_scope_native_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.scanner.email}"
}

resource "google_folder_iam_member" "scanner" {
  for_each = var.root_scope_kind == "folder" ? local.roles : toset([])
  folder   = "folders/${var.root_scope_native_id}"
  role     = each.value
  member   = "serviceAccount:${google_service_account.scanner.email}"
}

resource "google_project_iam_member" "scanner" {
  for_each = var.root_scope_kind == "project" ? local.roles : toset([])
  project  = var.root_scope_native_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.scanner.email}"
}
