output "client_id" {
  description = "Set the hub's CNAPP_AZURE_CLIENT_ID_<PUBLIC|USGOV|CHINA> to this, for the cloud this was applied in."
  value       = azuread_application.overwatch.client_id
}
