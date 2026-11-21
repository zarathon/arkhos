variable "client_slug" {
  description = "Unique lowercase tenant slug identifying the Arkhos client (e.g., acme-corp)."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$", var.client_slug))
    error_message = "client_slug must be 3-64 lowercase alphanumeric characters or hyphens."
  }
}

variable "environment" {
  description = "Deployment environment label (e.g., dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "enable_aws_s3" {
  description = "Whether to provision an AWS S3 Big Bucket for this client."
  type        = bool
  default     = false
}

variable "enable_gcp_gcs" {
  description = "Whether to provision a Google Cloud Storage Big Bucket for this client."
  type        = bool
  default     = false
}

variable "enable_azure_blob" {
  description = "Whether to provision an Azure Blob Storage Container Big Bucket for this client."
  type        = bool
  default     = false
}

variable "aws_region" {
  description = "AWS region for the S3 Big Bucket."
  type        = string
  default     = "us-east-1"
}

variable "gcp_project_id" {
  description = "Google Cloud project ID for the GCS Big Bucket."
  type        = string
  default     = ""
}

variable "gcp_region" {
  description = "Google Cloud region for the GCS Big Bucket."
  type        = string
  default     = "US-EAST1"
}

variable "azure_location" {
  description = "Azure region for the Resource Group and Storage Account."
  type        = string
  default     = "eastus"
}

variable "azure_resource_group_name" {
  description = "Optional custom Azure Resource Group name. Defaults to rg-arkhos-<client_slug>-<environment>."
  type        = string
  default     = ""
}

variable "azure_storage_account_name" {
  description = "Optional globally unique Azure Storage Account name (3-24 lowercase alphanumeric characters)."
  type        = string
  default     = ""
}
