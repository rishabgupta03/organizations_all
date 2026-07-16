#!/usr/bin/env python3
"""
Control: AWS Organization Has Tag Policies Enabled and Attached
------------------------------------------------------------------------
Organizations is a GLOBAL service (single API endpoint - us-east-1),
callable only by the management account or a delegated administrator.
Like the AI-opt-out and SCP region-restriction controls, this evaluates
the ORGANIZATION AS A WHOLE - a single result row, not one per resource
or region.

Unlike those two controls, this one does NOT require org-wide (Root)
enforcement or content parsing of specific tagging rules - the control
only asks whether tag policies exist and are attached SOMEWHERE
(Root, an OU, or an individual account). A policy sitting unattached in
the org's policy list does nothing, so attachment is still required -
just not specifically at Root.

Evaluation steps:
  1. list_roots() - confirm TAG_POLICY is an ENABLED policy type for
     the org.
  2. list_policies(Filter="TAG_POLICY") - find every tag policy in the
     org.
  3. list_targets_for_policy(PolicyId) for each - check whether it has
     at least one target (Root, OU, or account).

Compliant     -> TAG_POLICY policy type enabled AND at least one tag
                  policy has at least one attachment target
Non-compliant -> policy type not enabled, no tag policies exist, or all
                  existing tag policies are unattached
Skipped       -> not called from the management account / delegated
                  admin, org not in use, or another API failure
"""

import boto3
import argparse
import csv
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Organization Has Tag Policies Enabled and Attached"
GLOBAL_REGION = "us-east-1"  # Organizations API is only available here
POLICY_TYPE = "TAG_POLICY"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
# Not applicable in the usual sense - Organizations is a global service
# with a single API endpoint. Kept as a no-op function so the script
# structure stays consistent with regional controls.
def get_regions(session):
    return [GLOBAL_REGION]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError) -> str:
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - not the management account or a delegated administrator",
        "AWSOrganizationsNotInUseException": "This account is not part of an AWS Organization",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def evaluate_organization(client):
    """
    Returns (status, evidence) for the organization's tag policy
    enablement and attachment posture as a whole.
    """
    try:
        roots = client.list_roots().get("Roots", [])
    except ClientError as e:
        return "SKIPPED", classify_error(e)

    if not roots:
        return "SKIPPED", "No organization root found"

    root = roots[0]
    policy_types = root.get("PolicyTypes", [])
    type_enabled = any(
        pt.get("Type") == POLICY_TYPE and pt.get("Status") == "ENABLED"
        for pt in policy_types
    )

    if not type_enabled:
        return (
            "NON_COMPLIANT",
            f"{POLICY_TYPE} is not an enabled policy type for this organization"
        )

    try:
        paginator = client.get_paginator("list_policies")
        policies = []
        for page in paginator.paginate(Filter=POLICY_TYPE):
            policies.extend(page.get("Policies", []))
    except ClientError as e:
        return "SKIPPED", classify_error(e)

    if not policies:
        return (
            "NON_COMPLIANT",
            f"{POLICY_TYPE} is enabled, but no tag policies exist in the organization"
        )

    attached_policy_names = []
    unattached_policy_names = []

    for policy in policies:
        policy_id = policy.get("Id", "N/A")
        policy_name = policy.get("Name", policy_id)

        try:
            targets = client.list_targets_for_policy(PolicyId=policy_id).get("Targets", [])
        except ClientError:
            continue  # try the next policy rather than failing the whole evaluation

        if targets:
            target_names = ", ".join(t.get("Name", t.get("TargetId", "unknown")) for t in targets)
            attached_policy_names.append(f"{policy_name} -> [{target_names}]")
        else:
            unattached_policy_names.append(policy_name)

    if attached_policy_names:
        return (
            "COMPLIANT",
            f"Tag policy(ies) enabled and attached: {'; '.join(attached_policy_names)}"
        )

    return (
        "NON_COMPLIANT",
        f"{len(policies)} tag policy(ies) exist ({', '.join(unattached_policy_names)}), "
        f"but none are attached to any Root/OU/account"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    client = session.client("organizations", region_name=GLOBAL_REGION)

    total_checked += 1
    status, evidence = evaluate_organization(client)

    if status == "COMPLIANT":
        compliant += 1
    elif status == "NON_COMPLIANT":
        non_compliant += 1
    else:
        skipped += 1

    results.append({
        "Region": "global",
        "OrganizationAccount": account_id,
        "Status": status,
        "Evidence": evidence
    })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"organizations_tag_policy_{account_id}.csv"
    fieldnames = ["Account", "Region", "OrganizationAccount", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "OrganizationAccount": row["OrganizationAccount"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV report generated: {csv_file}\n")


if __name__ == "__main__":
    main()