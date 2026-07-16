#!/usr/bin/env python3
"""
Control: AWS account is a member of an active AWS Organization.

AWS Organizations is a global service - there is nothing to iterate per
region, and this control evaluates the account as a whole rather than a
set of resources, so this script produces a single GLOBAL row instead of
per-resource rows.

organizations:DescribeOrganization is callable by any member account and
confirms org membership (raises AWSOrganizationsNotInUseException if the
account is not in an org at all). Verifying the account's own Status is
ACTIVE requires organizations:DescribeAccount, which is normally restricted
to the management account or a delegated administrator - if that call is
denied (the common case when running as a regular member account), the
script does not assume ACTIVE; it reports membership as confirmed via
DescribeOrganization and notes that account-status could not be
independently verified.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "AWS Account Is A Member Of An Active AWS Organization"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "AWSOrganizationsNotInUseException": "Account is not part of any AWS Organization",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def evaluate_account(org_client, account_id):
    """Return (status, evidence) for this account's AWS Organizations membership."""
    try:
        org = org_client.describe_organization()["Organization"]
    except ClientError as e:
        code, reason = classify_error(e)
        if code == "AWSOrganizationsNotInUseException":
            return "NON_COMPLIANT", "Account is not part of any AWS Organization"
        return "SKIPPED", f"Could not determine organization membership: {reason}"

    org_id = org.get("Id", "N/A")
    feature_set = org.get("FeatureSet", "N/A")
    master_account_id = org.get("MasterAccountId", "N/A")

    try:
        acct = org_client.describe_account(AccountId=account_id)["Account"]
        acct_status = acct.get("Status", "UNKNOWN")
        if acct_status != "ACTIVE":
            return "NON_COMPLIANT", (
                f"Account is a member of AWS Organization '{org_id}' but its status is "
                f"{acct_status}, not ACTIVE"
            )
        status_note = "; account status independently verified as ACTIVE"
    except ClientError as e:
        _, reason = classify_error(e)
        status_note = (
            f"; account status could not be independently verified ({reason} - "
            f"DescribeAccount typically requires management account or delegated admin "
            f"permissions), membership confirmed via DescribeOrganization"
        )

    return "COMPLIANT", (
        f"Account is a member of AWS Organization '{org_id}' "
        f"(feature set: {feature_set}, management account: {master_account_id}){status_note}"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    org_client = session.client("organizations", region_name="us-east-1")  # global service, single endpoint

    try:
        status, evidence = evaluate_account(org_client, account_id)
    except NoCredentialsError:
        status, evidence = "SKIPPED", "No valid credentials available"
    except Exception as e:
        status, evidence = "SKIPPED", f"Could not evaluate account organization membership: {e}"

    total_checked = 1
    compliant = 1 if status == "COMPLIANT" else 0
    non_compliant = 1 if status == "NON_COMPLIANT" else 0
    skipped = 1 if status == "SKIPPED" else 0

    results = [{"Region": "GLOBAL", "Status": status, "Evidence": evidence}]
    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"aws_organization_membership_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "Status", "Evidence"])
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print("\nAWS Organizations is a global service - checking account membership directly (no region scan needed)\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()