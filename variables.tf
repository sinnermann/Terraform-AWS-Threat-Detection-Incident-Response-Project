# Which AWS region to deploy into (defaults to N. Virginia us-east-1)
variable "aws_region" {
  description = "Target AWS region where the threat detection pipeline and web app will deploy."
  type        = string
  default     = "us-east-1"
}

# Your email address where SNS will send the security alarm notification
variable "alert_email" {
  description = "Email address subscribed to the SNS topic to receive real-time CloudWatch security alerts."
  type        = string
}
