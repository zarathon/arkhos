output "aws_s3_bucket_name" {
  description = "Name of the provisioned AWS S3 Big Bucket, if enabled."
  value       = var.enable_aws_s3 ? aws_s3_bucket.client_vault[0].bucket : null
}

output "aws_s3_bucket_arn" {
  description = "ARN of the provisioned AWS S3 Big Bucket, if enabled."
  value       = var.enable_aws_s3 ? aws_s3_bucket.client_vault[0].arn : null
}

output "gcp_gcs_bucket_name" {
  description = "Name of the provisioned Google Cloud Storage Big Bucket, if enabled."
  value       = var.enable_gcp_gcs ? google_storage_bucket.client_vault[0].name : null
}

output "gcp_gcs_bucket_url" {
  description = "URL of the provisioned Google Cloud Storage Big Bucket, if enabled."
  value       = var.enable_gcp_gcs ? google_storage_bucket.client_vault[0].url : null
}

output "azure_resource_group_name" {
  description = "Name of the provisioned Azure Resource Group, if enabled."
  value       = var.enable_azure_blob ? azurerm_resource_group.client_vault[0].name : null
}

output "azure_storage_account_name" {
  description = "Name of the provisioned Azure Storage Account, if enabled."
  value       = var.enable_azure_blob ? azurerm_storage_account.client_vault[0].name : null
}

output "azure_storage_container_name" {
  description = "Name of the provisioned Azure Blob Storage Container Big Bucket, if enabled."
  value       = var.enable_azure_blob ? azurerm_storage_container.client_vault[0].name : null
}

output "azure_storage_primary_blob_endpoint" {
  description = "Primary Blob endpoint URL of the Azure Storage Account, if enabled."
  value       = var.enable_azure_blob ? azurerm_storage_account.client_vault[0].primary_blob_endpoint : null
}
