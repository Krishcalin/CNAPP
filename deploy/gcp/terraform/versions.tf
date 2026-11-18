terraform {
  required_version = ">= 1.3.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0.0"
    }
  }
}

# This module configures no provider. Point `google` at your organization in the calling
# configuration, with credentials that may create a service account and a workload
# identity pool in var.project_id and set IAM policy on the root you connect.
#
# AIR-GAP: as for deploy/terraform/scanner-role, pre-seed a provider mirror on a connected
# host and run `terraform init -plugin-dir=...` on the sealed one.
