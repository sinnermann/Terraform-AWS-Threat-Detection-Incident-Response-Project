# Downloads the official AWS and Random plugins needed to build resources
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Connects Terraform to your target AWS region
provider "aws" {
  region = var.aws_region
}

# Automatically looks up your 12-digit AWS Account ID (used in S3 bucket policies)
data "aws_caller_identity" "current" {}

# Automatically grabs the newest Amazon Linux 2023 OS image ID so you never hardcode an AMI ID
data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# Creates a short random suffix (e.g., "a1b2c3d4") so S3 bucket names are globally unique
resource "random_id" "suffix" {
  byte_length = 4
}
