# ==============================================================================
# 1. TARGET S3 BUCKET: Confidential Data Vault
# ==============================================================================

# Creates a private S3 bucket simulating a sensitive corporate data store.
resource "aws_s3_bucket" "confidential_data" {
  bucket        = "ive-tour-confidential-data-${random_id.suffix.hex}"
  force_destroy = true
}

# Uploads a confidential text file into the bucket for the attacker to exfiltrate.
resource "aws_s3_object" "vip_codes" {
  bucket  = aws_s3_bucket.confidential_data.id
  key     = "vip-secret-codes.txt"
  content = "IVE WORLD TOUR VIP BACKSTAGE CODES: DIVE-9921, SEOUL-VIP-8840, TOKYO-PASS-7712"
}

# ==============================================================================
# 2. EC2 IAM ROLE & INSTANCE PROFILE: The Compromised Identity
# ==============================================================================

# Creates the IAM role attached to the EC2 web server. Temporary credentials for this
# role are exposed via the EC2 Instance Metadata Service (169.254.169.254).
resource "aws_iam_role" "web_server_role" {
  name = "IVE-Lab-WebServerRole-${random_id.suffix.hex}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = join(".", ["ec2", "amazonaws", "com"]) }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

# Grants the web server role permission to list buckets and read/write S3 objects.
resource "aws_iam_role_policy" "web_server_s3_policy" {
  name = "S3TourDataAccess"
  role = aws_iam_role.web_server_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:ListAllMyBuckets", "s3:ListBucket", "s3:GetObject", "s3:PutObject"]
        Resource = "*"
      }
    ]
  })
}

# Wraps the IAM role in an Instance Profile so it can be attached to an EC2 instance.
resource "aws_iam_instance_profile" "web_server_profile" {
  name = "IVE-Lab-WebServerProfile-${random_id.suffix.hex}"
  role = aws_iam_role.web_server_role.name
}

# ==============================================================================
# 3. SECURITY GROUP: Network Firewall Rules
# ==============================================================================

# Allows inbound HTTP traffic (port 80) from anywhere so you can reach the web app,
# and allows all outbound traffic so the server can install Python packages on boot.
resource "aws_security_group" "web_app_sg" {
  name        = "ive-vulnerable-webapp-sg-${random_id.suffix.hex}"
  description = "Allow HTTP port 80 inbound to the vulnerable Flask lab app"

  ingress {
    description = "HTTP inbound"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ==============================================================================
# 4. EC2 COMPUTE INSTANCE: Vulnerable IVE Tour Admin Web Server
# ==============================================================================

# Launches a Free-Tier t3.micro Amazon Linux 2023 instance.
# On first boot, user_data installs Flask, writes our standalone app.py onto /opt/app.py,
# and starts the web server on port 80.
resource "aws_instance" "vulnerable_webapp" {
  ami                    = data.aws_ssm_parameter.al2023_ami.value
  instance_type          = "t3.micro"
  iam_instance_profile   = aws_iam_instance_profile.web_server_profile.name
  vpc_security_group_ids = [aws_security_group.web_app_sg.id]

  # Keeps IMDSv1 enabled so curl to 169.254.169.254 works during the RCE credential theft step
  metadata_options {
    http_tokens = "optional"
  }

  tags = {
    Name    = "IVE-Tour-Admin-WebApp"
    Project = "AWS-Threat-Detection-Lab"
  }

  user_data = <<-EOF
#!/bin/bash
dnf install -y python3-pip
pip3 install flask
cat << 'PYEOF' > /opt/app.py
${file("${path.module}/app.py")}
PYEOF
python3 /opt/app.py &
EOF
}
