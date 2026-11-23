variable "display_name" {
  type        = string
  default     = "MonitorCloud"
  description = "What a customer's administrator sees on the consent prompt."
}

variable "consent_redirect_uri" {
  type        = string
  description = "The console page Microsoft returns the administrator to after consent. The hub reads the same value from CNAPP_AZURE_CONSENT_REDIRECT_URI."
  validation {
    condition     = startswith(var.consent_redirect_uri, "https://")
    error_message = "consent_redirect_uri must be an https URL."
  }
}

variable "aws_token_issuer" {
  type        = string
  description = "The issuer AWS STS puts in the hub's web identity token: your AWS account's outbound identity federation issuer. Read it from AWS; it is not derived here."
}

variable "aws_token_subject" {
  type        = string
  description = "The subject AWS STS puts in the hub's web identity token: the hub's IAM role. Read it from a token the hub was issued; it is not derived here."
}
