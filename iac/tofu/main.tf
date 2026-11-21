locals {
  bucket_base_name = "arkhos-${var.client_slug}-${var.environment}"

  azure_rg_name = (
    var.azure_resource_group_name != ""
    ? var.azure_resource_group_name
    : "rg-arkhos-${var.client_slug}-${var.environment}"
  )

  azure_sa_name = (
    var.azure_storage_account_name != ""
    ? var.azure_storage_account_name
    : substr(lower(replace("arkhos${var.client_slug}${var.environment}", "-", "")), 0, 24)
  )

  common_tags = {
    managed_by  = "opentofu"
    service     = "arkhos"
    client_slug = var.client_slug
    environment = var.environment
  }
}

provider "aws" {
  region = var.aws_region
}

provider "google" {
  project = var.gcp_project_id != "" ? var.gcp_project_id : null
  region  = lower(var.gcp_region)
}

provider "azurerm" {
  features {}
}

# -----------------------------------------------------------------------------
# AWS S3 Big Bucket
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "client_vault" {
  count  = var.enable_aws_s3 ? 1 : 0
  bucket = local.bucket_base_name
  tags   = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "client_vault" {
  count                   = var.enable_aws_s3 ? 1 : 0
  bucket                  = aws_s3_bucket.client_vault[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "client_vault" {
  count  = var.enable_aws_s3 ? 1 : 0
  bucket = aws_s3_bucket.client_vault[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "client_vault" {
  count  = var.enable_aws_s3 ? 1 : 0
  bucket = aws_s3_bucket.client_vault[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

# -----------------------------------------------------------------------------
# Google Cloud Storage Big Bucket
# -----------------------------------------------------------------------------

resource "google_storage_bucket" "client_vault" {
  count                       = var.enable_gcp_gcs ? 1 : 0
  name                        = local.bucket_base_name
  project                     = var.gcp_project_id != "" ? var.gcp_project_id : null
  location                    = var.gcp_region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.common_tags

  versioning {
    enabled = true
  }
}

# -----------------------------------------------------------------------------
# Azure Blob Storage Big Bucket (Container)
# -----------------------------------------------------------------------------

resource "azurerm_resource_group" "client_vault" {
  count    = var.enable_azure_blob ? 1 : 0
  name     = local.azure_rg_name
  location = var.azure_location
  tags     = local.common_tags
}

resource "azurerm_storage_account" "client_vault" {
  count                           = var.enable_azure_blob ? 1 : 0
  name                            = local.azure_sa_name
  resource_group_name             = azurerm_resource_group.client_vault[0].name
  location                        = azurerm_resource_group.client_vault[0].location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags                            = local.common_tags

  blob_properties {
    versioning_enabled = true
  }
}

resource "azurerm_storage_container" "client_vault" {
  count                 = var.enable_azure_blob ? 1 : 0
  name                  = local.bucket_base_name
  storage_account_name  = azurerm_storage_account.client_vault[0].name
  container_access_type = "private"
}
