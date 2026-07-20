#!/usr/bin/env python3
"""
Control: AWS Organization Restricts Operations to Only the Configured
AWS Regions With SCP Policies
------------------------------------------------------------------------
Organizations is a GLOBAL service (single API endpoint - us-east-1),
callable only by the management account or a delegated administrator.
Like the AI-services-opt-out control, this evaluates the ORGANIZATION
AS A WHOLE - a single result row, not one per resource or region.

Unlike AI opt-out policies (which use Organizations' own "@@assign"
policy language), Service Control Policies use standard IAM policy JSON
(Version/Statement/Effect/Action/Condition). Region restriction is
conventionally implemented as a Deny statement conditioned on
aws:RequestedRegion NOT being in an allow-list.

Evaluation steps:
  1. list_roots() - confirm SERVICE_CONTROL_POLICY is an ENABLED policy
     type for the org.
  2. list_policies(Filter="SERVICE_CONTROL_POLICY") - find every SCP in
     the org.
  3. list_targets_for_policy(PolicyId) - for each SCP, find every target
     it is attached to (Root, any OU, or any account). Prowler-aligned
     mode: ANY attachment target counts, not just Root.
  4. describe_policy(PolicyId) - parse Statement entries for one with:
       Effect == "Deny"
       Condition using a negative-match operator (StringNotEquals,
       StringNotEqualsIfExists, or ForAllValues:StringNotEquals) keyed
       on "aws:RequestedRegion"
     The allowed region list is read directly from that condition value.

CAVEAT (scope, not a bug): this recognizes the conventional
Deny + aws:RequestedRegion pattern on ANY attached SCP, anywhere in the
org (Root, OU, or account level) - matching Prowler's behavior. This
is a looser definition of "compliant" than requiring Root-level
enforcement: if the matching SCP is only attached to a single OU or
account, other parts of the org outside that OU/account are NOT
actually region-restricted, even though this control will report
COMPLIANT. A manual review of actual SCP attachment scope is
recommended if org-wide guarantee (not just "an SCP exists somewhere")
is required.

Compliant     -> policy type enabled, a region-restricting Deny SCP is
                  attached anywhere in the org (Root, OU, or account)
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
    "AWS Organization Restricts Operations to Only the Configured AWS "
    "Regions With SCP Policies"
)
GLOBAL_REGION = "us-east-1"  # Organizations API is only available here
POLICY_TYPE = "SERVICE_CONTROL_POLICY"
NEGATIVE_MATCH_OPERATORS = {
    "stringnotequals",
    "stringnotequalsifexists",
    "forallvalues:stringnotequals",
}
REGION_CONDITION_KEY = "aws:requestedregion"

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


def find_region_restriction_statement(content: dict):
    """
    Scans a parsed SCP document's Statement list for a Deny statement
    conditioned on aws:RequestedRegion via a negative-match operator.
    Returns the sorted list of allowed regions if found, else None.
    """
    statements = content.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:
        if statement.get("Effect") != "Deny":
            continue

        condition = statement.get("Condition", {}) or {}
        for operator, condition_block in condition.items():
            if operator.lower() not in NEGATIVE_MATCH_OPERATORS:
                continue

            for key, value in (condition_block or {}).items():
                if key.lower() != REGION_CONDITION_KEY:
                    continue

                regions = value if isinstance(value, list) else [value]
                return sorted(regions)

    return None


def describe_target(client, target_id: str, root_id: str) -> str:
    """
    Best-effort human-readable label for a policy target: Root, OU, or
    Account. Falls back to the raw ID if a lookup fails.
    """
    if target_id == root_id:
        return f"Root ({target_id})"

    try:
        acct = client.describe_account(AccountId=target_id)
        name = acct.get("Account", {}).get("Name", target_id)
        return f"Account '{name}' ({target_id})"
    except ClientError:
        pass

    try:
        ou = client.describe_organizational_unit(OrganizationalUnitId=target_id)
        name = ou.get("OrganizationalUnit", {}).get("Name", target_id)
        return f"OU '{name}' ({target_id})"
    except ClientError:
        pass

    return target_id


def evaluate_organization(client):
    """
    Returns (status, evidence) for the organization's region-restriction
    posture as a whole.

    Prowler-aligned mode: a region-restricting Deny SCP counts as
    compliant if it is attached ANYWHERE in the org (Root, any OU, or
    any account) - not only if attached directly to Root.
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
            f"organization - no SCP can be enforced"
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
            f"{POLICY_TYPE} is enabled, but no SCPs exist in the organization"
        )

    for policy in policies:
        policy_id = policy.get("Id", "N/A")

        # Does this SCP have the region-restricting Deny pattern at all?
        try:
            described = client.describe_policy(PolicyId=policy_id)
            content = json.loads(described["Policy"]["Content"])
        except (ClientError, KeyError, json.JSONDecodeError):
            continue

        allowed_regions = find_region_restriction_statement(content)
        if not allowed_regions:
            continue

        # It matches the pattern - now confirm it's attached SOMEWHERE
        # (Root, OU, or account). This is the Prowler-aligned relaxation:
        # we no longer require the target to be Root specifically.
        try:
            targets = client.list_targets_for_policy(PolicyId=policy_id).get("Targets", [])
        except ClientError:
            continue

        if not targets:
            # Matches the pattern but isn't attached anywhere - not enforced.
            continue

        target_labels = [
            describe_target(client, t.get("TargetId", "N/A"), root_id)
            for t in targets
        ]

        return (
            "COMPLIANT",
            f"SCP '{policy.get('Name', policy_id)}' is attached to "
            f"{', '.join(target_labels)} and denies operations outside "
            f"allowed regions: {', '.join(allowed_regions)}"
        )

    return (
        "NON_COMPLIANT",
        f"{len(policies)} SCP(s) exist, but none (at any attachment "
        f"target) contain an attached Deny statement restricting "
        f"aws:RequestedRegion"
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
    filename = f"organizations_scp_region_restriction_{account_id}.csv"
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
