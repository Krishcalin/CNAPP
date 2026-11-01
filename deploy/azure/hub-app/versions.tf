terraform {
  required_version = ">= 1.3.0"
  required_providers {
    azuread = {
      source = "hashicorp/azuread"
      # >= 3.0.0: application_id on the federated credential is the application's resource id.
      version = ">= 3.0.0"
    }
  }
}

# This module configures no provider. Point azuread at the hub operator's tenant, and set
# its `environment` (global, usgovernment or china) for the cloud this registration serves.
