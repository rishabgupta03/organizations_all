#!/usr/bin/env python3
"""
Control: AWS Organization Has Opted Out of All AI Services and Child
Accounts Cannot Override the Policy
------------------------------------------------------------------------
Organizations is a GLOBAL service (single API endpoint - us-east-1),
callable only by the management account or a delegated administrator.
This control evaluates the ORGANIZATION AS A WHOLE - it produces a
single result row, not one row per resource or region, since there is
exactly one thing being evaluated: the org's AI services opt-out
posture.

Evaluation steps:
  1. list_roots() - confirm AISERVICES_OPT_OUT_POLICY is an ENABLED
     policy type for the org. If not enabled, no such policy can exist
     at all -> straight to NON_COMPLIANT.
  2. list_policies(Filter="AISERVICES_OPT_OUT_POLICY") - find AI
     opt-out policies that exist anywhere in the org.
  3. list_targets_for_policy(PolicyId) - confirm at least one such
     policy is attached directly to the ROOT. Attachment to Root is
     what makes it apply org-wide by default (inherited down through
     OUs/accounts unless a lower-level policy overrides it).
  4. describe_policy(PolicyId) - parse the policy's JSON Content:
       - services.default.opt_out_policy."@@assign" == "optOut"
         -> org-wide default opt-out is set
       - "@@operators_allowed_for_child_policies": ["@@none"] present
         at the default/services scope -> child accounts/OUs are
         blocked from overriding it

CAVEAT (scope, not a bug): AI opt-out policy JSON can define per-service
overrides under services.<service_name> in addition to services.default.
This script checks the "default" scope, which is the standard way to
apply a blanket opt-out, but does not exhaustively walk every possible
per-service override. If the org's actual policy carves out an
exception for one specific AI service under "default" being otherwise
locked, this script will not catch that nuance - a manual review of the
policy JSON is recommended to confirm the assumption holds for a given
org's actual policy document.

Compliant     -> policy type enabled, opt-out policy attached to Root,
                  default opt-out asserted, and child override blocked
Non-compliant -> any of the above conditions is not met
Skipped       -> not called from the management account / delegated
                  admin, org not in use, or another API failure
"""

import boto3
import argparse
import csv
import json
from botocore.exceptions import ClientError

CONTROL_NAME = (
    "AWS Organization Has Opted Out of All AI Services and Child "
    "Accounts Cannot Override the Policy"
)
GLOBAL_REGION = "us-east-1"  # Organizations API is only available here
POLICY_TYPE = "AISERVICES_OPT_OUT_POLICY"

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


def policy_asserts_default_opt_out(content: dict) -> bool:
    """Checks services.default.opt_out_policy.'@@assign' == 'optOut'."""
    try:
        default_block = content.get("services", {}).get("default", {})
        opt_out_policy = default_block.get("opt_out_policy", {})
        return opt_out_policy.get("@@assign", "").lower() == "optout"
    except AttributeError:
        return False


def policy_blocks_child_override(content: dict) -> bool:
    """
    Checks for '@@operators_allowed_for_child_policies': ['@@none'] at
    the services or services.default scope - the clause that prevents
    lower-level (OU/account) policies from overriding this setting.
    """
    for scope in (
        content.get("services", {}),
        content.get("services", {}).get("default", {}),
    ):
        operators = scope.get("@@operators_allowed_for_child_policies")
        if operators and "@@none" in [op.lower() for op in operators]:
            return True
    return False


def evaluate_organization(client):
    """
    Returns (status, evidence) for the organization's AI services
    opt-out posture as a whole.
    """
    try:
        roots = client.list_roots().get("Roots", [])
    except ClientError as e:
        return "SKIPPED", classify_error(e)

    if not roots:
        return "SKIPPED", "No organization root found"

    root = roots[0]
    root_id = root.get("Id", "N/A")
    policy_types = root.get("PolicyTypes", [])
    type_enabled = any(
        pt.get("Type") == POLICY_TYPE and pt.get("Status") == "ENABLED"
        for pt in policy_types
    )

    if not type_enabled:
        return (
            "NON_COMPLIANT",
            f"{POLICY_TYPE} is not an enabled policy type for this "
            f"organization - no AI opt-out policy can be enforced"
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
            f"{POLICY_TYPE} is enabled, but no AI opt-out policy exists in the organization"
        )

    for policy in policies:
        policy_id = policy.get("Id", "N/A")

        try:
            targets = client.list_targets_for_policy(PolicyId=policy_id).get("Targets", [])
        except ClientError as e:
            continue  # try the next policy rather than failing the whole evaluation

        attached_to_root = any(t.get("TargetId") == root_id for t in targets)
        if not attached_to_root:
            continue

        try:
            described = client.describe_policy(PolicyId=policy_id)
            content = json.loads(described["Policy"]["Content"])
        except (ClientError, KeyError, json.JSONDecodeError):
            continue

        default_opt_out = policy_asserts_default_opt_out(content)
        override_blocked = policy_blocks_child_override(content)

        if default_opt_out and override_blocked:
            return (
                "COMPLIANT",
                f"Policy '{policy.get('Name', policy_id)}' is attached to Root, "
                f"asserts default opt-out for all AI services, and blocks child "
                f"account/OU overrides"
            )

        missing = []
        if not default_opt_out:
            missing.append("default opt-out not asserted for all services")
        if not override_blocked:
            missing.append("child accounts/OUs are not blocked from overriding")

        return (
            "NON_COMPLIANT",
            f"Policy '{policy.get('Name', policy_id)}' is attached to Root, "
            f"but: {'; '.join(missing)}"
        )

    return (
        "NON_COMPLIANT",
        f"{len(policies)} AI opt-out policy(ies) exist, but none are "
        f"attached directly to the organization Root"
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
    filename = f"organizations_ai_services_opt_out_{account_id}.csv"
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