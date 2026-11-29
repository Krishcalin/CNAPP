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

# OCI-PATH-02: a group whose member signs in weakly (the console user above, who has no
# MFA) may manage all-resources in a compartment that has a compartment under it. The
# child inherits the grant. Everything here stays inside the throwaway compartment.
resource "oci_identity_compartment" "parent" {
  compartment_id = var.compartment_ocid
  name           = "mc-sandbox-parent"
  description    = "MonitorCloud sandbox: a parent compartment (OCI-PATH-02)"
  enable_delete  = true
}

resource "oci_identity_compartment" "child" {
  compartment_id = oci_identity_compartment.parent.id
  name           = "mc-sandbox-child"
  description    = "MonitorCloud sandbox: inherits the parent's policies (OCI-PATH-02)"
  enable_delete  = true
}

resource "oci_identity_group" "platform_ops" {
  compartment_id = var.tenancy_ocid
  name           = "mc-sandbox-platform-ops"
  description    = "MonitorCloud sandbox: manages the parent compartment (OCI-PATH-02)"
}

resource "oci_identity_user_group_membership" "platform_ops" {
  group_id = oci_identity_group.platform_ops.id
  user_id  = oci_identity_user.console.id
}

resource "oci_identity_policy" "parent_grant" {
  compartment_id = var.compartment_ocid
  name           = "mc-sandbox-parent-grant"
  description    = "MonitorCloud sandbox: a grant on a parent compartment (OCI-PATH-02)"
  statements = [
    "Allow group ${oci_identity_group.platform_ops.name} to manage all-resources in compartment ${oci_identity_compartment.parent.name}",
  ]
}

# The two paths below end at the administration of the WHOLE TENANCY, so their policies
# are attached to the root compartment and cannot be confined to the throwaway one. They
# are planted only when this is set. Set it only in a tenancy that is itself disposable.
variable "plant_tenancy_paths" {
  type        = bool
  default     = false
  description = "Also plant OCI-PATH-01 and OCI-PATH-03, which grant tenancy-wide rights."
}

variable "instance_shape" {
  type        = string
  default     = ""
  description = "Needed with plant_tenancy_paths: the shape of the one instance."
}

variable "instance_image_ocid" {
  type        = string
  default     = ""
  description = "Needed with plant_tenancy_paths: an image OCID in var.region."
}

variable "instance_ocpus" {
  type        = number
  default     = 0
  description = "For a flexible shape: its OCPUs. Leave 0 for a fixed shape."
}

variable "instance_memory_in_gbs" {
  type        = number
  default     = 0
  description = "For a flexible shape: its memory. Leave 0 for a fixed shape."
}

# OCI-PATH-01: an instance the internet reaches (a public IP, the open security list
# above, a 0.0.0.0/0 route to an internet gateway) is in a dynamic group that a root
# policy lets manage all-resources in tenancy. The instance is given no SSH key.
resource "oci_core_internet_gateway" "sandbox" {
  count          = var.plant_tenancy_paths ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.sandbox.id
  display_name   = "mc-sandbox-igw"
  enabled        = true
}

resource "oci_core_route_table" "public" {
  count          = var.plant_tenancy_paths ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.sandbox.id
  display_name   = "mc-sandbox-public"

  route_rules {
    network_entity_id = oci_core_internet_gateway.sandbox[0].id
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
  }
}

resource "oci_core_subnet" "public" {
  count             = var.plant_tenancy_paths ? 1 : 0
  compartment_id    = var.compartment_ocid
  vcn_id            = oci_core_vcn.sandbox.id
  cidr_block        = "10.0.0.0/24"
  display_name      = "mc-sandbox-public"
  route_table_id    = oci_core_route_table.public[0].id
  security_list_ids = [oci_core_security_list.open.id]
}

data "oci_identity_availability_domains" "ads" {
  compartment_id = var.tenancy_ocid
}

resource "oci_core_instance" "exposed" {
  count               = var.plant_tenancy_paths ? 1 : 0
  compartment_id      = var.compartment_ocid
  availability_domain = data.oci_identity_availability_domains.ads.availability_domains[0].name
  shape               = var.instance_shape
  display_name        = "mc-sandbox-exposed"

  dynamic "shape_config" {
    for_each = var.instance_ocpus > 0 ? [1] : []
    content {
      ocpus         = var.instance_ocpus
      memory_in_gbs = var.instance_memory_in_gbs
    }
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.public[0].id
    assign_public_ip = true
  }

  source_details {
    source_type = "image"
    source_id   = var.instance_image_ocid
  }
}

resource "oci_identity_dynamic_group" "exposed" {
  count          = var.plant_tenancy_paths ? 1 : 0
  compartment_id = var.tenancy_ocid
  name           = "mc-sandbox-exposed"
  description    = "MonitorCloud sandbox: the exposed instance (OCI-PATH-01)"
  matching_rule  = "ANY {instance.id = '${oci_core_instance.exposed[0].id}'}"
}

# OCI-PATH-03: a group whose member signs in weakly (the same console user) may use
# groups and use users in the tenancy, with nothing excluding the Administrators group.
resource "oci_identity_group" "group_admins" {
  count          = var.plant_tenancy_paths ? 1 : 0
  compartment_id = var.tenancy_ocid
  name           = "mc-sandbox-group-admins"
  description    = "MonitorCloud sandbox: may change any group's members (OCI-PATH-03)"
}

resource "oci_identity_user_group_membership" "group_admins" {
  count    = var.plant_tenancy_paths ? 1 : 0
  group_id = oci_identity_group.group_admins[0].id
  user_id  = oci_identity_user.console.id
}

resource "oci_identity_policy" "tenancy_paths" {
  count          = var.plant_tenancy_paths ? 1 : 0
  compartment_id = var.tenancy_ocid
  name           = "mc-sandbox-tenancy-paths"
  description    = "MonitorCloud sandbox: OCI-PATH-01 and OCI-PATH-03. Delete after the run."
  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.exposed[0].name} to manage all-resources in tenancy",
    "Allow group ${oci_identity_group.group_admins[0].name} to use users in tenancy",
    "Allow group ${oci_identity_group.group_admins[0].name} to use groups in tenancy",
  ]
}
