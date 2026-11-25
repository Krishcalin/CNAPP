# A deliberately misconfigured Oracle Cloud compartment for scripts/validate_live.py
# (--provider oracle). Apply it in a tenancy you own, run the harness, then
# `terraform destroy`. See README.md.

terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "= 6.21.0"
    }
  }
}

variable "tenancy_ocid" {
  type = string
}

variable "user_ocid" {
  type        = string
  description = "The user Terraform signs in as (an administrator; not the scanner)."
}

variable "fingerprint" {
  type = string
}

variable "private_key_path" {
  type = string
}

variable "region" {
  type    = string
  default = "us-ashburn-1"
}

variable "compartment_ocid" {
  type        = string
  description = "A throwaway compartment. Everything here is deliberately insecure."
}

provider "oci" {
  tenancy_ocid     = var.tenancy_ocid
  user_ocid        = var.user_ocid
  fingerprint      = var.fingerprint
  private_key_path = var.private_key_path
  region           = var.region
}

# OCI-NET-01 and OCI-NET-02: SSH and RDP open to the whole internet.
resource "oci_core_vcn" "sandbox" {
  compartment_id = var.compartment_ocid
  cidr_blocks    = ["10.0.0.0/16"]
  display_name   = "mc-sandbox"
}

resource "oci_core_security_list" "open" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.sandbox.id
  display_name   = "mc-sandbox-open"

  ingress_security_rules {
    protocol = "6"
    source   = "0.0.0.0/0"
    tcp_options {
      min = 22
      max = 22
    }
  }

  ingress_security_rules {
    protocol = "6"
    source   = "0.0.0.0/0"
    tcp_options {
      min = 3389
      max = 3389
    }
  }
}

# OCI-OBJ-01: a bucket anyone on the internet can read and list.
data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.compartment_ocid
}

resource "oci_objectstorage_bucket" "public" {
  compartment_id = var.compartment_ocid
  namespace      = data.oci_objectstorage_namespace.ns.namespace
  name           = "mc-sandbox-public"
  access_type    = "ObjectRead"
}

# OCI-IAM-01: a user who may use a console password and has no MFA.
resource "oci_identity_user" "console" {
  compartment_id = var.tenancy_ocid
  name           = "mc-sandbox-console-user"
  description    = "MonitorCloud sandbox: a console user without MFA (OCI-IAM-01)"
}
