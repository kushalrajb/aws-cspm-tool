# AWS Cloud Security Posture Manager (CSPM)

A lightweight, automated Python security auditing tool that utilizes the `boto3` SDK to evaluate AWS cloud environments against enterprise security baselines. This script programmatically identifies severe misconfigurations across Identity and Access Management (IAM), Simple Storage Service (S3), and global Elastic Compute Cloud (EC2) network access.

---

## 🚀 Key Features

* **IAM Multi-Factor Authentication (MFA) Audit:** Iterates through all IAM user entities to identify accounts operating without active hardware or virtual MFA tokens, preventing compromised credential breaches.
* **S3 Public Exposure Scanning:** Evaluates bucket-level `PublicAccessBlock` configurations to immediately flag storage containers susceptible to public data leaks.
* **Multi-Region Network Perimeter Auditing:** Scans EC2 Security Groups across *all* active AWS regions to detect critical firewall violations, specifically targeting inbound SSH (Port 22) access open to the global internet (`0.0.0.0/0`).

---

## 🏗️ Repository Architecture

* 📁 **aws-cspm-tool/** (Root)
  * 📄 `cspm_scanner.py` — Core execution logic and AWS API integration engine
  * 📄 `requirements.txt` — Python package dependency manifest
  * 📄 `.gitignore` — Security rules preventing local credential or environment leakage
  * 📄 `README.md` — Project documentation

---

## 🛠️ Prerequisites

Before executing the CSPM scanner, ensure your environment is configured with:
* **Python 3.8+**
* An active **AWS IAM User/Role** with read-only permissions (`SecurityAudit` managed policy recommended)
* **AWS CLI** installed and configured locally (`aws configure`)

---

## 🚀 Installation & Usage

### 1. Clone the Repository
```bash
git clone [https://github.com/kushalrajb/aws-cspm-tool.git](https://github.com/kushalrajb/aws-cspm-tool.git)
cd aws-cspm-tool
```

### 2. Install Dependencies
It is highly recommended to run this within an isolated virtual environment.
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Execute the Audit
Run the main script to initiate the multi-service security scan:
```bash
python3 cspm_scanner.py
```

### 📊 Example Output
```text
=====================================================================
🛡️  AWS Cloud Security Posture Management (CSPM) Scanner
=====================================================================
🔍 [IAM] Scanning accounts for active Multi-Factor Authentication (MFA)...
  ✅ SECURE: IAM User 'admin-kushal' has active MFA.
  🚨 CRITICAL: IAM User 'service-account-dev' does NOT have MFA enabled!
📊 IAM Scan Finished. Total MFA Violations found: 1

🔍 [S3] Auditing bucket policies and Public Access Blocks...
  ✅ SECURE: Bucket 'app-production-assets' has strict Public Access Blocks activated.
  🚨 CRITICAL: Bucket 'legacy-test-data' is missing full Public Access Blocks!
📊 S3 Scan Finished. Total exposed buckets found: 1

🔍 [EC2] Multi-Region audit for Security Groups exposing SSH (Port 22)...
  🚨 CRITICAL [us-east-1]: Group 'default-web-sg' opens SSH to the internet!
📊 EC2 Scan Finished. Total non-compliant Security Groups: 1

=====================================================================
🎯 Posture Audit Sequence Terminated.
=====================================================================
```
