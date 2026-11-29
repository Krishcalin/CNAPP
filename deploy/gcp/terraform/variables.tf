variable "project_id" {
  type        = string
  description = "The project that holds the scanner service account and the workload identity pool. A security or tooling project is the usual choice."
}

variable "root_scope_kind" {
  type        = string
  description = "What MonitorCloud reads: org, folder or project."
  validation {
    condition     = contains(["org", "folder", "project"], var.root_scope_kind)
    error_message = "root_scope_kind must be org, folder or project."
  }
}

variable "root_scope_native_id" {
  type        = string
  description = "The organization number, the folder number, or the project id (or number) to read."
}

variable "hub_token_issuer" {
  type        = string
  description = "The issuer in the MonitorCloud hub's identity token. For a hub in AWS it is your hub account's outbound identity federation issuer. Read it from the hub's cloud; it is not derived here."
  validation {
    condition     = startswith(var.hub_token_issuer, "https://")
    error_message = "hub_token_issuer must be an https URL."
  }
}

variable "hub_token_subject" {
  type        = string
  description = "The subject in the MonitorCloud hub's identity token: the hub's own identity. Read it from a token the hub was issued; it is not derived here."
  validation {
    condition     = length(var.hub_token_subject) > 0 && length(var.hub_token_subject) <= 127
    error_message = "hub_token_subject must be 1 to 127 characters (the limit of google.subject)."
  }
}

variable "service_account_id" {
  type        = string
  default     = "overwatch-scanner"
  description = "The scanner service account's id."
}

variable "pool_id" {
  type        = string
  default     = "overwatch"
  description = "The workload identity pool's id."
}

variable "provider_id" {
  type        = string
  default     = "overwatch-hub"
  description = "The pool provider's id."
}

variable "enable_org_policy_read" {
  type        = bool
  default     = true
  description = "Grant the read of effective organization policies. Off: every organization-policy check that the set policies do not settle stays 'not established'."
}

variable "enable_deny_policy_read" {
  type        = bool
  default     = true
  description = "Grant the read of IAM deny policies (roles/iam.denyReviewer, on an organization root only). Off, or a folder or project root: every path says the deny policies were not read."
}

variable "enable_dialogflow_read" {
  type        = bool
  default     = true
  description = "Grant the read of a Dialogflow CX agent's intents, entity types, flows and pages (roles/dialogflow.reader). Off: GCP-AI-25 says the parameters' redaction was not read."
}

variable "enable_access_approval_read" {
  type        = bool
  default     = true
  description = "Grant the read of Access Approval settings. Off: that check is 'not evaluated'."
}
