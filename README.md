# AWS Threat Detection & Incident Response with Terraform, CloudTrail, CloudWatch & SNS

This repository implements an end-to-end **Cloud Threat Detection Engineering & Incident Response** lab on AWS using modular **Terraform** (Infrastructure as Code). It deploys a real-time SIEM/SOC log-monitoring and alerting pipeline alongside a deliberately vulnerable web application (**IVE World Tour Staff Admin Portal**) to simulate, detect, and investigate a multi-stage cloud credential-theft attack.

---

## How Everything Works Together (In Plain Words)

Imagine setting up a **bank vault with a secret security camera system** and then testing whether the alarm actually rings when someone breaks in:

1. **The Security Camera & Alarm System (Defense):**
   - **AWS CloudTrail** acts like a security camera recording every single API action that happens inside your AWS account.
   - **CloudWatch Log Group** is the video tape storage where CloudTrail streams those live JSON logs.
   - **CloudWatch Metric Filter** is an automated guard watching the tape 24/7 for one specific red flag: _"Did anyone use the web server's IAM role (`WebServerRole`) to list all S3 buckets (`ListBuckets`)?"_ (A normal web server never needs to do that—only a hacker snooping around would.)
   - **CloudWatch Alarm + Amazon SNS** is the alarm bell + phone call: the moment that red flag appears once, the alarm trips (`IN ALARM`) and SNS immediately emails you.

2. **The Vulnerable Target (Offense Testbed):**
   - **Amazon EC2 (`t3.micro`)** runs the **IVE World Tour Staff Admin Portal** (Python Flask + SQLite), which has two intentional bugs: a login form vulnerable to **SQL Injection** and a ping tool vulnerable to **Command Injection (RCE)**.
   - **EC2 IAM Role (`WebServerRole`)** gives the EC2 server permission to read from **Amazon S3** (where `vip-secret-codes.txt` is stored).
   - When you hack into the web app, steal `WebServerRole`'s temporary credentials from the server's internal metadata service (`169.254.169.254`), and run `aws s3 ls` from outside (CloudShell), CloudTrail records it, the Metric Filter catches it, and SNS emails you.

---

## 4-Phase Build & Validation Plan

- **Phase 1: Write the Modular Terraform & Application Stack (`providers.tf`, `variables.tf`, `monitoring.tf`, `workload.tf`, `app.py`, `outputs.tf`, `.gitignore`)**
  - Separate the standalone Python Flask web app (`app.py`) from the Terraform infrastructure files, configuring `force_destroy = true` on both S3 buckets so `terraform destroy` deletes every log and data file cleanly in one command.
- **Phase 2: Deploy to AWS (`terraform apply`) & Confirm SNS Email**
  - Run `terraform init`, `terraform validate`, and `terraform apply` with your alert email address, then confirm the SNS subscription link in your inbox.
- **Phase 3: Run the Attack Simulation & Verify the Alarm**
  - Execute the **SQL Injection → Command Injection (RCE) credential theft → external `aws s3 ls` / `cp`** chain in AWS CloudShell, then verify the `In alarm` state in CloudWatch and the real-time SNS alert email.
- **Phase 4: Clean Up (`terraform destroy`), Document (`README.md`) & Push to GitHub**
  - Tear down all AWS resources for **\$0 cost**, document the architecture and visual proof in `README.md`, and push the repository to GitHub.

---

## Security Theory & Architecture Flow

```text
[1. Attacker Browser] ──(SQLi + RCE)──► [2. EC2 Web App (Flask + SQLite)]
                                                  │
                                      (Queries IMDS 169.254.169.254)
                                                  ▼
[3. External CloudShell] ◄──(Stolen IAM Keys)── [IVE-Lab-WebServerRole]
         │
         ├──(aws s3 ls / cp)──► [4. Confidential S3 Bucket]
         │
         └──(API Audit Log)───► [5. AWS CloudTrail]
                                        │
                                        ▼
                                [6. CloudWatch Log Group]
                                        │
                                (Custom Metric Filter)
                                        ▼
                                [7. CloudWatch Alarm (IN ALARM)]
                                        │
                                        ▼
                                [8. Amazon SNS Email Alert]
```

### 1. The Attack Chain (Offensive Mechanics)

- **Initial Access — SQL Injection (SQLi):** When a backend web application concatenates raw user input directly into a SQL query (`SELECT username FROM admins WHERE username = '<input>' AND password = '<input>'`), an attacker can inject `' OR '1'='1' --` to close the string literal early, force a boolean `TRUE` condition, and comment out password verification.
- **Privilege Escalation — OS Command Injection (RCE):** Passing unsanitized user input into a system shell (`subprocess.check_output(..., shell=True)`) allows an attacker to append shell metacharacters (`;`) and execute arbitrary Linux commands on the underlying EC2 host.
- **Credential Theft — EC2 Instance Metadata Service (IMDS):** Every EC2 instance with an attached IAM Instance Profile exposes temporary security credentials (`AccessKeyId`, `SecretAccessKey`, and `SessionToken`) at the link-local address `169.254.169.254`. Under IMDSv1, any process or RCE payload on the host can retrieve these temporary credentials with a simple `curl` request.
- **External Data Exfiltration:** Because IAM role credentials are standard AWS API keys (`ASIA...`), an attacker can export them on an external machine outside AWS and enumerate or download confidential S3 data (`aws s3 ls` / `aws s3 cp`).

### 2. The Detection & Alerting Pipeline (Defensive Mechanics)

- **Telemetry Capture (`AWS CloudTrail`):** Every AWS API call—whether made from the Console, SDK, or CLI—is recorded as a structured JSON event by CloudTrail (`eventName`, `userIdentity.arn`, `sourceIPAddress`, and `eventTime`) and streamed into **CloudWatch Logs**.
- **Behavioral Detection Rule (`CloudWatch Logs Metric Filter`):** A legitimate web application serves HTTP traffic and accesses known buckets; it never enumerates all buckets in an AWS account (`ListBuckets`). Our custom JSON Metric Filter scans incoming CloudTrail events in real time for `{ (\(.eventName = "ListBuckets") && (\).userIdentity.arn = "*WebServerRole*") }`, converting suspicious behavior into a numerical security metric (`UnauthorizedS3ListBuckets`).
- **Automated Incident Trigger (`CloudWatch Alarm` + `Amazon SNS`):** When `UnauthorizedS3ListBuckets >= 1` within a 60-second evaluation window, the alarm transitions from `OK` to `IN ALARM` and invokes an **Amazon SNS** topic to email the security responder immediately.
- **Stateless vs. Sticky Alarm Behavior:** With `treat_missing_data = "notBreaching"`, a 1-minute metric alarm automatically returns to `OK` (green) once API calls stop. In production SOC environments, engineers preserve incident visibility via **SNS alert notifications**, **CloudWatch Alarm History**, or `treat_missing_data = "ignore"` so transient credential-theft spikes are never missed.

---

## Modular Terraform Repository Structure

```text
Threat-Detection-Incident-Response-with-AWS-CloudTrail-CloudWatch/
├── providers.tf     # Terraform version constraints, AWS & Random providers, AMI/Account lookups
├── variables.tf     # Configurable input parameters (aws_region and SNS alert_email)
├── monitoring.tf    # SNS topic/subscription, CloudTrail, CloudWatch Log Group, Metric Filter & Alarm
├── workload.tf      # Confidential S3 bucket, EC2 IAM Role/Profile, Security Group, and EC2 instance
├── app.py           # Standalone Python Flask + SQLite web app injected into EC2 via user_data
├── outputs.tf       # Exports live web_app_url, confidential_bucket_name, and cloudwatch_alarm_name
├── .gitignore       # Excludes .terraform/ provider binaries and local .tfstate files
├── screenshots/     # Visual proof of each attack, detection, and alerting stage
└── README.md        # Architecture theory, visual walkthrough, challenges, and deployment guide
```

---

## Visual Walkthrough: Attack, Detection & Alerting Proof

### Stage 1: Authentication Bypass via SQL Injection

Using the boolean SQL injection payload `' OR '1'='1' --` in the **Admin Username** field bypassed authentication and granted administrative access as `starship_admin`.

![SQL Injection Authentication Bypass](screenshots/1-sqli-bypass.png)

### Stage 2: Credential Theft via Command Injection (RCE + IMDS)

Chaining a shell command (`;`) in the **Server Network Diagnostics** tool queried `169.254.169.254/latest/meta-data/iam/security-credentials/` and extracted the temporary `AccessKeyId`, `SecretAccessKey`, and `Token` belonging to `IVE-Lab-WebServerRole`.

![Extracted EC2 IAM Credentials](screenshots/2-rce-credentials.png)

### Stage 3: External Data Exfiltration in AWS CloudShell

Exporting the stolen credentials in an external **AWS CloudShell** session allowed full S3 bucket enumeration (`aws s3 ls`, triggering the `ListBuckets` API event) and unauthorized download of `vip-secret-codes.txt`.

![CloudShell S3 Exfiltration](screenshots/3-cloudshell-exfiltration.png)

### Stage 4: CloudWatch Security Alarm Breach (`In alarm`)

Within minutes of the unauthorized `ListBuckets` API call, `StolenRoleS3EnumerationFilter` incremented `UnauthorizedS3ListBuckets` to `1`, pushing `ALARM-Stolen-EC2-Credentials-Detected` into the **`In alarm`** state.

![CloudWatch Overview Breach](screenshots/4-cloudwatch-overview.png)

![CloudWatch Alarm Status](screenshots/5-cloudwatch-alarm.png)

### Stage 5: Real-Time Amazon SNS Email Notification

Upon entering `ALARM`, CloudWatch triggered the `IVE-Threat-Detection-Alerts` SNS topic, delivering an immediate incident email containing the exact timestamp, AWS account ID, alarm ARN, and breached metric threshold.

![SNS Alert Email](screenshots/6-sns-alert-email.png)

---

## Engineering Challenges & Solutions

1. **Decoupling Application Code from Infrastructure Code:**
   - _Challenge:_ Embedding a multi-route Python Flask and HTML application inside a Terraform `user_data` heredoc reduces readability and complicates maintenance.
   - _Solution:_ Isolated the web application in a standalone `app.py` file and injected it cleanly at boot using Terraform's `file("${path.module}/app.py")` function inside `workload.tf`.
2. **CloudTrail Delivery & IAM Policy Dependency Ordering:**
   - _Challenge:_ Provisioning `aws_cloudtrail` concurrently with its S3 bucket policy or CloudWatch Logs IAM role permissions can fail if policies have not propagated yet.
   - _Solution:_ Added explicit `depends_on` ordering in `monitoring.tf` so the S3 bucket policy and CloudWatch IAM role policy are fully active before CloudTrail starts logging.
3. **Free-Tier Cost Optimization Without KMS or Paid Log Add-Ons:**
   - _Challenge:_ Enabling CloudTrail SSE-KMS encryption or Data/Insights events incurs charges outside the AWS Free Plan.
   - _Solution:_ Configured `aws_cloudtrail` for management events only using standard S3 encryption and set `retention_in_days = 1` on the CloudWatch Log Group.
4. **Automated Teardown of Non-Empty Audit & Data S3 Buckets:**
   - _Challenge:_ CloudTrail continuously writes log files to S3, causing `BucketNotEmpty` errors during `terraform destroy`.
   - _Solution:_ Configured `force_destroy = true` on both `aws_s3_bucket.cloudtrail_logs` and `aws_s3_bucket.confidential_data` so `terraform destroy` purges all objects and deletes every resource cleanly in one command.

---

## Deployment & Cleanup Workflow

1. **Initialize & Validate:**
   ```powershell
   terraform init
   terraform validate
   ```
2. **Deploy Infrastructure (Confirm the SNS subscription email in your inbox):**
   ```powershell
   terraform apply -var="alert_email=your-email@example.com" -auto-approve
   ```
3. **Simulate Breach & Verify Alert:**
   - Exploit SQL Injection (`' OR '1'='1' --`) and Command Injection on `web_app_url` to extract temporary `WebServerRole` credentials from `169.254.169.254`.
   - Export the stolen credentials externally and run `aws s3 ls` / `aws s3 cp` to trigger `ALARM-Stolen-EC2-Credentials-Detected` and receive the SNS alert email.
4. **Tear Down All Resources ($0 Cost):**
   ```powershell
   terraform destroy -var="alert_email=your-email@example.com" -auto-approve
   ```
