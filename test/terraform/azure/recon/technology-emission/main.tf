// Module: azure-recon-technology-emission
// Proves that list-all emits CPE Technologies for Azure resources, end to end.
//
// ==================== TEST CASES ====================
//
// | #  | Resource Name   | Azure Resource Type                        | Decoder             | Expected CPEs (outputs.tf)  |
// |----|-----------------|--------------------------------------------|---------------------|-----------------------------|
// | 1  | ${prefix}-rg    | Microsoft.Resources/resourceGroups         | none                | (none)                      |
// | 2  | ${prefix}-asp   | Microsoft.Web/serverFarms                  | none                | (none)                      |
// | 3  | ${prefix}-webapp| Microsoft.Web/sites (linuxFxVersion        | azure-linuxfxversion| expected_webapp_cpes        |
// |    |                 |   PYTHON|3.11, nested siteConfig path)     |                     |                             |
// | 4  | ${prefix}-pg    | Microsoft.DBforPostgreSQL/flexibleServers  | azure-db-version    | expected_postgres_cpes      |
//
// AKS and Azure Redis are covered by unit tests only (recorded cost decision).

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  # State is configured via the shared fixture using S3 backend-config flags.
  backend "s3" {}
}

provider "azurerm" {
  features {
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}

data "azurerm_client_config" "current" {}

resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

locals {
  prefix   = "aurelian-itest-${random_string.suffix.result}"
  location = var.location
  tags = {
    ManagedBy = "terraform"
    Purpose   = "aurelian-technology-emission-testing"
  }
}

resource "azurerm_resource_group" "test" {
  name     = "${local.prefix}-rg"
  location = local.location
  tags     = local.tags
}

resource "azurerm_service_plan" "test" {
  name                = "${local.prefix}-asp"
  resource_group_name = azurerm_resource_group.test.name
  location            = azurerm_resource_group.test.location
  os_type             = "Linux"
  sku_name            = "B1"
  tags                = local.tags
}

resource "azurerm_linux_web_app" "test" {
  name                = "${local.prefix}-webapp"
  resource_group_name = azurerm_resource_group.test.name
  location            = azurerm_resource_group.test.location
  service_plan_id     = azurerm_service_plan.test.id

  site_config {
    # Azure reports linuxFxVersion = "PYTHON|3.11"; the one Azure decoder that
    # reads a nested path (properties.siteConfig.linuxFxVersion).
    application_stack {
      python_version = "3.11"
    }
  }
  tags = local.tags
}

resource "random_password" "pg" {
  length  = 24
  special = false
}

resource "azurerm_postgresql_flexible_server" "test" {
  name                   = "${local.prefix}-pg"
  resource_group_name    = azurerm_resource_group.test.name
  location               = azurerm_resource_group.test.location
  version                = "16"
  sku_name               = "B_Standard_B1ms"
  storage_mb             = 32768
  zone                   = "1"
  administrator_login    = "aurelianadmin"
  administrator_password = random_password.pg.result
  tags                   = local.tags
}
