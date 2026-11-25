# A deliberately misconfigured Google Cloud project for scripts/validate_live.py
# (--provider gcp). Apply it in a throwaway project you own, run the harness, then
# `terraform destroy`. See README.md: the DNS zone must NOT be delegated.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "= 6.12.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "= 3.6.3"
    }
  }
}

variable "project_id" {
  type        = string
  description = "A throwaway project you own. Everything here is deliberately insecure."
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "dns_name" {
  type        = string
  description = "A DNS name with a trailing dot that is NOT delegated to this zone, for example sandbox.example.com."
}

provider "google" {
  project = var.project_id
  region  = var.region
}

resource "random_id" "suffix" {
  byte_length = 4
}

# GCP-STG-01: a bucket whose IAM policy lets allUsers read it.
resource "google_storage_bucket" "public" {
  name                        = "mc-sandbox-public-${random_id.suffix.hex}"
  location                    = "US"
  uniform_bucket_level_access = true
  public_access_prevention    = "inherited"
  force_destroy               = true
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket = google_storage_bucket.public.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# GCP-NET-03: SSH open to the whole internet.
resource "google_compute_network" "sandbox" {
  name                    = "mc-sandbox"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "ssh_world" {
  name          = "mc-sandbox-ssh-world"
  network       = google_compute_network.sandbox.name
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# GCP-NET-44: a public record at a Cloud Storage bucket no project holds.
resource "google_dns_managed_zone" "public" {
  name       = "mc-sandbox-zone"
  dns_name   = var.dns_name
  visibility = "public"
}

resource "google_dns_record_set" "dangling" {
  managed_zone = google_dns_managed_zone.public.name
  name         = "files.${var.dns_name}"
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["mc-sandbox-gone-${random_id.suffix.hex}.storage.googleapis.com."]
}
