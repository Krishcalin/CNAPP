output "service_principal_object_id" {
  description = "The MonitorCloud service principal's object id in this tenant."
  value       = azuread_service_principal.overwatch.object_id
}

output "management_group_id" {
  description = "Where Reader was granted."
  value       = local.management_group_id
}

output "graph_permissions" {
  description = "The Microsoft Graph application permissions granted, all read-only."
  value       = sort(tolist(local.graph_permissions))
}
