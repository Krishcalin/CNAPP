# The four values the console's "Connect Google Cloud" form asks for.

output "service_account_email" {
  value       = google_service_account.scanner.email
  description = "The scanner service account."
}

output "audience" {
  value       = local.provider_audience
  description = "The pool provider's full resource name: the 'provider audience' in the console form."
  depends_on  = [google_iam_workload_identity_pool_provider.hub]
}

output "root_scope_kind" {
  value       = var.root_scope_kind
  description = "org, folder or project."
}

output "root_scope_native_id" {
  value       = var.root_scope_native_id
  description = "The organization, folder or project that was granted."
}

output "roles_granted" {
  value       = sort(tolist(local.roles))
  description = "The read-only roles the scanner account holds on the root."
}
