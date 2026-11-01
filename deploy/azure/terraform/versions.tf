terraform {
  required_version = ">= 1.3.0"
  required_providers {
    azuread = {
      source = "hashicorp/azuread"
      # >= 3.0.0: service principals are keyed by client_id (2.x called it application_id).
      version = ">= 3.0.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 3.0.0"
    }
  }
}

# This module configures no provider. Point both at your tenant and cloud in the calling
# configuration: azuread's `environment` is global, usgovernment or china, and azurerm's is
# public, usgovernment or china.
#
# AIR-GAP: as for deploy/terraform/scanner-role, pre-seed a provider mirror on a connected
# host and run `terraform init -plugin-dir=...` on the sealed one.
