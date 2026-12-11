# Prints the live HTTP URL of the vulnerable web app once provisioning finishes
output "web_app_url" {
  description = "Public HTTP URL of the vulnerable IVE Tour Admin Portal."
  value       = "http://${aws_instance.vulnerable_webapp.public_ip}"
}

# Prints the auto-generated confidential S3 bucket name so you can target it in CloudShell
output "confidential_bucket_name" {
  description = "Name of the S3 bucket holding vip-secret-codes.txt."
  value       = aws_s3_bucket.confidential_data.id
}

# Prints the CloudWatch Alarm name for quick verification in the AWS Console
output "cloudwatch_alarm_name" {
  description = "Name of the CloudWatch Alarm monitoring stolen WebServerRole usage."
  value       = aws_cloudwatch_metric_alarm.stolen_credentials_alarm.alarm_name
}
