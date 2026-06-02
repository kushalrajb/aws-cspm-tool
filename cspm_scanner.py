import boto3
from botocore.exceptions import ClientError

def scan_iam_mfa():
    print("🔍 [IAM] Scanning accounts for active Multi-Factor Authentication (MFA)...")
    iam = boto3.client('iam')
    
    try:
        users = iam.list_users()['Users']
        violations = 0
        for user in users:
            username = user['UserName']
            mfa_devices = iam.list_mfa_devices(UserName=username)['MFADevices']
            if not mfa_devices:
                print(f"  🚨 CRITICAL: IAM User '{username}' does NOT have MFA enabled!")
                violations += 1
            else:
                print(f"  ✅ SECURE: IAM User '{username}' has active MFA.")
        print(f"📊 IAM Scan Finished. Total MFA Violations found: {violations}")
    except ClientError as e:
        print(f"  ❌ API Access Error: {e.response['Error']['Message']}")

def scan_s3_public_access():
    print("\n🔍 [S3] Auditing bucket policies and Public Access Blocks...")
    s3 = boto3.client('s3')
    
    try:
        buckets = s3.list_buckets()['Buckets']
        violations = 0
        for bucket in buckets:
            name = bucket['Name']
            is_exposed = False
            try:
                pab = s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
                if not all([pab['BlockPublicAcls'], pab['IgnorePublicAcls'], pab['BlockPublicPolicy'], pab['RestrictPublicBuckets']]):
                    is_exposed = True
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                    is_exposed = True
                else:
                    continue
            
            if is_exposed:
                print(f"  🚨 CRITICAL: Bucket '{name}' is missing full Public Access Blocks!")
                violations += 1
            else:
                print(f"  ✅ SECURE: Bucket '{name}' has strict Public Access Blocks activated.")
        print(f"📊 S3 Scan Finished. Total exposed buckets found: {violations}")
    except ClientError as e:
        print(f"  ❌ API Access Error: {e.response['Error']['Message']}")

def scan_security_groups():
    print("\n🔍 [EC2] Multi-Region audit for Security Groups exposing SSH (Port 22)...")
    ec2_launcher = boto3.client('ec2', region_name='us-east-1')
    violations = 0
    
    try:
        regions = [r['RegionName'] for r in ec2_launcher.describe_regions()['Regions']]
        for region in regions:
            ec2 = boto3.client('ec2', region_name=region)
            sgs = ec2.describe_security_groups()['SecurityGroups']
            for sg in sgs:
                for permission in sg.get('IpPermissions', []):
                    from_port = permission.get('FromPort')
                    to_port = permission.get('ToPort')
                    protocol = permission.get('IpProtocol')
                    
                    if from_port is not None and to_port is not None and protocol == 'tcp':
                        if from_port <= 22 <= to_port:
                            for ip_range in permission.get('IpRanges', []):
                                if ip_range.get('CidrIp') == '0.0.0.0/0':
                                    print(f"  🚨 CRITICAL [{region}]: Group '{sg['GroupName']}' opens SSH to the internet!")
                                    violations += 1
        print(f"📊 EC2 Scan Finished. Total non-compliant Security Groups: {violations}")
    except ClientError as e:
        print(f"  ❌ API Access Error: {e.response['Error']['Message']}")

def main():
    print("=====================================================================")
    print("🛡️  AWS Cloud Security Posture Management (CSPM) Scanner")
    print("=====================================================================")
    scan_iam_mfa()
    scan_s3_public_access()
    scan_security_groups()
    print("\n=====================================================================")
    print("🎯 Posture Audit Sequence Terminated.")
    print("=====================================================================")

if __name__ == "__main__":
    main()
