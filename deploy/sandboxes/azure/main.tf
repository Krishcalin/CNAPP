# A deliberately misconfigured Azure subscription for scripts/validate_live.py
# (--provider azure). Apply it in a throwaway subscription you own, run the harness, then
# `terraform destroy`. See README.md: the DNS zone must NOT be delegated.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "= 4.14.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "= 3.6.3"
    }
  }
}

variable "subscription_id" {
  type        = string
  description = "A throwaway subscription you own. Everything here is deliberately insecure."
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "dns_zone_name" {
  type        = string
  description = "A DNS name that is NOT delegated to this zone, for example sandbox.example.com."
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

resource "random_string" "suffix" {
  length  = 8
  upper   = false
  special = false
}

resource "azurerm_resource_group" "sandbox" {
  name     = "mc-sandbox"
  location = var.location
}

# AZ-NSG-01: SSH open to the whole internet.
resource "azurerm_network_security_group" "open" {
  name                = "mc-sandbox-open"
  location            = azurerm_resource_group.sandbox.location
  resource_group_name = azurerm_resource_group.sandbox.name

  security_rule {
    name                       = "ssh-world"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# AZ-STG-06: a blob container anyone on the internet can read.
resource "azurerm_storage_account" "public" {
  name                            = "mcsbx${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.sandbox.name
  location                        = azurerm_resource_group.sandbox.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_container" "public" {
  name                  = "public"
  storage_account_id    = azurerm_storage_account.public.id
  container_access_type = "blob"
}

# AZ-APP-01: an App Service app that accepts plain HTTP (the free tier).
resource "azurerm_service_plan" "free" {
  name                = "mc-sandbox-plan"
  resource_group_name = azurerm_resource_group.sandbox.name
  location            = azurerm_resource_group.sandbox.location
  os_type             = "Linux"
  sku_name            = "F1"
}

resource "azurerm_linux_web_app" "http" {
  name                = "mc-sandbox-http-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.sandbox.name
  location            = azurerm_resource_group.sandbox.location
  service_plan_id     = azurerm_service_plan.free.id
  https_only          = false

  site_config {
    always_on = false
  }
}

# AZ-DNS-01: a public record at an App Service name no subscription holds.
resource "azurerm_dns_zone" "public" {
  name                = var.dns_zone_name
  resource_group_name = azurerm_resource_group.sandbox.name
}

resource "azurerm_dns_cname_record" "dangling" {
  name                = "old-app"
  zone_name           = azurerm_dns_zone.public.name
  resource_group_name = azurerm_resource_group.sandbox.name
  ttl                 = 300
  record              = "mc-sandbox-gone-${random_string.suffix.result}.azurewebsites.net"
}
