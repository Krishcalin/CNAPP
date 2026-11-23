variable "overwatch_client_id" {
  type        = string
  description = "The MonitorCloud app registration's client id for your cloud (Public, US Government or China), shown on the onboarding screen."
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", var.overwatch_client_id))
    error_message = "overwatch_client_id must be an application (client) id: a GUID."
  }
}

variable "management_group_id" {
  type        = string
  default     = ""
  description = "The management group to grant Reader at. Empty means the Tenant Root Group, so every subscription in the tenant is in scope, including ones created later."
}

variable "grant_security_reader" {
  type        = bool
  default     = false
  description = "Also grant Security Reader (Defender for Cloud assessments). Off by default: nothing MonitorCloud reads today needs it."
}
