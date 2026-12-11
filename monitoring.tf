# ==============================================================================
# 1. AMAZON SNS: Real-Time Email Alerting Channel
# ==============================================================================

# Creates a Standard SNS topic that acts as the central notification hub when an alarm trips.
resource "aws_sns_topic" "security_alerts" {
  name = "IVE-Threat-Detection-Alerts-${random_id.suffix.hex}"
}

# Subscribes your email address to the SNS topic.
# Note: You must click "Confirm subscription" in your inbox before AWS delivers alerts.
resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ==============================================================================
# 2. AMAZON S3: Long-Term Storage for Raw CloudTrail Audit Logs
# ==============================================================================

# Creates a dedicated bucket where CloudTrail archives encrypted JSON audit log files.
# force_destroy = true ensures 'terraform destroy' deletes all log files and the bucket cleanly.
resource "aws_s3_bucket" "cloudtrail_logs" {
  bucket        = "ive-cloudtrail-audit-logs-${random_id.suffix.hex}"
  force_destroy = true
}

# Grants the AWS CloudTrail service permission to verify bucket ownership (GetBucketAcl)
# and write audit log files (PutObject) into this S3 bucket.
resource "aws_s3_bucket_policy" "cloudtrail_bucket_policy" {
  bucket = aws_s3_bucket.cloudtrail_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = join(".", ["cloudtrail", "amazonaws", "com"]) }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.cloudtrail_logs.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = join(".", ["cloudtrail", "amazonaws", "com"]) }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.cloudtrail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

# ==============================================================================
# 3. CLOUDWATCH LOGS & IAM ROLE: Live API Log Streaming
# ==============================================================================

# Creates a CloudWatch Log Group where CloudTrail streams API events within minutes.
# retention_in_days = 1 keeps log storage minimal and free-tier friendly.
resource "aws_cloudwatch_log_group" "cloudtrail_lg" {
  name              = "/aws/cloudtrail/ive-security-audit-${random_id.suffix.hex}"
  retention_in_days = 1
}

# Creates an IAM role that CloudTrail assumes in order to push logs into CloudWatch Logs.
resource "aws_iam_role" "cloudtrail_cw_role" {
  name = "CloudTrailToCloudWatchRole-${random_id.suffix.hex}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = join(".", ["cloudtrail", "amazonaws", "com"]) }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

# Grants the CloudTrail IAM role permission to create log streams and write log events.
resource "aws_iam_role_policy" "cloudtrail_cw_policy" {
  name = "CloudTrailWriteToCloudWatch"
  role = aws_iam_role.cloudtrail_cw_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.cloudtrail_lg.arn}:*"
      }
    ]
  })
}

# ==============================================================================
# 4. AWS CLOUDTRAIL: Continuous API Activity Recorder
# ==============================================================================

# Records management API calls (Read & Write) across your AWS account and streams them
# simultaneously to S3 and CloudWatch Logs. Uses Free-Tier defaults (no KMS fees).
resource "aws_cloudtrail" "audit_trail" {
  name                          = "ive-security-audit-trail-${random_id.suffix.hex}"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_logging                = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail_lg.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cw_role.arn

  # Ensures the S3 bucket policy and IAM permissions exist before CloudTrail starts logging
  depends_on = [
    aws_s3_bucket_policy.cloudtrail_bucket_policy,
    aws_iam_role_policy.cloudtrail_cw_policy
  ]
}

# ==============================================================================
# 5. CUSTOM METRIC FILTER: Threat Detection Rule
# ==============================================================================

# Scans every incoming CloudTrail JSON event in real time.
# Matches whenever the EC2 web server's IAM role (*WebServerRole*) calls S3 ListBuckets,
# publishing a value of "1" to our custom CloudWatch metric.
resource "aws_cloudwatch_log_metric_filter" "stolen_role_filter" {
  name           = "StolenRoleS3EnumerationFilter"
  pattern        = "{ ($.eventName = \"ListBuckets\") && ($.userIdentity.arn = \"*WebServerRole*\") }"
  log_group_name = aws_cloudwatch_log_group.cloudtrail_lg.name

  metric_transformation {
    name          = "UnauthorizedS3ListBuckets"
    namespace     = "CustomSecurity/ThreatDetection"
    value         = "1"
    default_value = "0"
  }
}

# ==============================================================================
# 6. CLOUDWATCH SECURITY ALARM: Automated Incident Trigger
# ==============================================================================

# Evaluates the custom metric every 60 seconds. If >= 1 unauthorized ListBuckets event
# occurs, the alarm transitions to IN ALARM and triggers the SNS email notification.
resource "aws_cloudwatch_metric_alarm" "stolen_credentials_alarm" {
  alarm_name          = "ALARM-Stolen-EC2-Credentials-Detected"
  alarm_description   = "Triggers when the EC2 WebServerRole is used to call S3 ListBuckets."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "UnauthorizedS3ListBuckets"
  namespace           = "CustomSecurity/ThreatDetection"
  period              = 60
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}
