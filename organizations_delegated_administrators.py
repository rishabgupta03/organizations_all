#!/usr/bin/env python3
"""
Control: AWS Organization has only trusted delegated administrators.

Prowler-aligned mode:
  Prowler does not use a customer-supplied trust allowlist for this check.
  Its default posture is "zero trust by default" - ANY delegated
  administrator registered in the organization is flagged NON_COMPLIANT,
  because delegated admin is inherently a broad, org-wide grant of trust
  that should be explicitly reviewed/justified, not assumed safe.

  This script keeps the allowlist mechanism (still useful for real
  environments where you know which accounts SHOULD be delegated admins),
  but changes the "no allowlist provided" behavior to match Prowler:

    - If a trusted allowlist IS provided (CLI / file / env var):
        account in allowlist      -> COMPLIANT
        account NOT in allowlist  -> NON_COMPLIANT
    - If NO trusted allowlist is provided (Prowler-aligned default):
        ANY delegated administrator found -> NON_COMPLIANT
        (previously this was SKIPPED pending manual review)

That allowlist can come from any of (checked in this order of precedence):
  1. --trusted-account-ids   (comma-separated IDs on the CLI)
  2. --trusted-accounts-file (path to a file, one account ID per line, '#' comments allowed)
  3. TRUSTED_DELEGATED_ADMIN_IDS environment variable (comma-separated IDs)

AWS Organizations is a global service - there is no region loop. One row is
produced per delegated administrator found (or a single COMPLIANT row if
none exist).
"""

import argparse
import csv
import os
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "AWS Organization Has Only Trusted Delegated Administrators"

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
# TRUSTED ALLOWLIST RESOLUTION
# ==================================================
def load_trusted_ids(cli_arg, file_arg, env_var="TRUSTED_DELEGATED_ADMIN_IDS"):
    """
    Resolve the trusted-account allowlist with clear precedence:
      1. --trusted-account-ids (CLI)
      2. --trusted-accounts-file (file, one ID per line, '#' comments allowed)
      3. TRUSTED_DELEGATED_ADMIN_IDS environment variable
    Returns (trusted_ids_set_or_None, source_description).

    None means "no allowlist available" - in Prowler-aligned mode this
    triggers a default-deny (NON_COMPLIANT) for any delegated admin found,
    rather than SKIPPED.
    """
    if cli_arg:
        ids = {x.strip() for x in cli_arg.split(",") if x.strip()}
        return ids, "--trusted-account-ids (CLI)"

    if file_arg:
        try:
            with open(file_arg, "r") as f:
                ids = {
                    line.strip()
                    for line in f
                    if line.strip() and not line.strip().startswith("#")
                }
            if not ids:
                print(f"WARNING: --trusted-accounts-file '{file_arg}' contained no account IDs")
                return None, None
            return ids, f"--trusted-accounts-file ({file_arg})"
        except OSError as e:
            print(f"FATAL: Could not read --trusted-accounts-file '{file_arg}': {e}")
            sys.exit(1)

    env_val = os.environ.get(env_var)
    if env_val:
        ids = {x.strip() for x in env_val.split(",") if x.strip()}
        if ids:
            return ids, f"{env_var} environment variable"

    return None, None


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions (typically requires management account)",
        "AccessDenied": "Access denied - insufficient IAM permissions (typically requires management account)",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "AWSOrganizationsNotInUseException": "Account is not part of any AWS Organization",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def get_delegated_services(org_client, account_id):
    """
    Returns (services_list_or_None, error_reason_or_None).
    On failure, the caller gets a real reason instead of a generic
    "could not be retrieved" message.
    """
    try:
        resp = org_client.list_delegated_services_for_account(AccountId=account_id)
        return [s.get("ServicePrincipal", "?") for s in resp.get("DelegatedServices", [])], None
    except ClientError as e:
        _, reason = classify_error(e)
        return None, reason


def evaluate_delegated_admin(org_client, da, trusted_ids):
    """
    Return (status, evidence) for one delegated administrator account.

    Prowler-aligned mode: when trusted_ids is None (no allowlist supplied),
    default to NON_COMPLIANT for any delegated administrator found, instead
    of SKIPPED - matching Prowler's zero-trust-by-default posture for this
    control.
    """
    da_id = da.get("Id", "N/A")
    da_name = da.get("Name", "N/A")
    da_email = da.get("Email", "N/A")

    services, services_error = get_delegated_services(org_client, da_id)
    if services is not None:
        services_desc = f"delegated for: {', '.join(services)}" if services else "no delegated services returned"
    else:
        services_desc = f"delegated services could not be retrieved ({services_error})"

    if trusted_ids is None:
        # Prowler-aligned default-deny: no allowlist means every delegated
        # admin is treated as untrusted/unexpected until proven otherwise.
        return "NON_COMPLIANT", (
            f"Delegated administrator '{da_name}' ({da_id}, {da_email}) found ({services_desc}) - "
            f"no trusted account allowlist provided, so this delegated administrator is treated as "
            f"untrusted by default (Prowler-aligned posture). Supply --trusted-account-ids, "
            f"--trusted-accounts-file, or TRUSTED_DELEGATED_ADMIN_IDS to allow specific accounts."
        )

    if da_id in trusted_ids:
        return "COMPLIANT", f"Delegated administrator '{da_name}' ({da_id}) is on the trusted allowlist ({services_desc})"

    return "NON_COMPLIANT", (
        f"Delegated administrator '{da_name}' ({da_id}, {da_email}) is NOT on the trusted allowlist "
        f"({services_desc}) - untrusted/unexpected delegated administrator"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, trusted_ids):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    org_client = session.client("organizations", region_name="us-east-1")  # global service, single endpoint

    try:
        delegated_admins = []
        for page in org_client.get_paginator("list_delegated_administrators").paginate():
            delegated_admins.extend(page.get("DelegatedAdministrators", []))
    except ClientError as e:
        _, reason = classify_error(e)
        results.append({"Region": "GLOBAL", "ResourceId": "N/A", "Status": "SKIPPED", "Evidence": f"Could not list delegated administrators: {reason}"})
        return results, 0, 0, 0, 1
    except NoCredentialsError:
        results.append({"Region": "GLOBAL", "ResourceId": "N/A", "Status": "SKIPPED", "Evidence": "No valid credentials available"})
        return results, 0, 0, 0, 1

    if not delegated_admins:
        results.append({
            "Region": "GLOBAL", "ResourceId": "N/A", "Status": "COMPLIANT",
            "Evidence": "No delegated administrators registered in the organization - nothing to review",
        })
        return results, 1, 1, 0, 0

    for da in delegated_admins:
        total_checked += 1
        da_id = da.get("Id", "N/A")

        try:
            status, evidence = evaluate_delegated_admin(org_client, da, trusted_ids)
            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1
        except Exception as e:
            status = "SKIPPED"
            evidence = f"Could not evaluate delegated administrator: {e}"
            skipped += 1

        results.append({"Region": "GLOBAL", "ResourceId": da_id, "Status": status, "Evidence": evidence})

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"org_trusted_delegated_admins_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "ResourceId", "Status", "Evidence"])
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
    parser.add_argument(
        "--trusted-account-ids",
        help="Comma-separated list of AWS account IDs that are approved to be delegated administrators. "
             "Highest precedence. If omitted, falls back to --trusted-accounts-file, then the "
             "TRUSTED_DELEGATED_ADMIN_IDS environment variable, then Prowler-aligned default-deny "
             "(any delegated admin found is NON_COMPLIANT).",
        default=None,
    )
    parser.add_argument(
        "--trusted-accounts-file",
        help="Path to a file containing one trusted AWS account ID per line ('#' lines are comments). "
             "Used if --trusted-account-ids is not passed.",
        default=None,
    )
    args = parser.parse_args()

    trusted_ids, source = load_trusted_ids(args.trusted_account_ids, args.trusted_accounts_file)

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
    print("\nAWS Organizations is a global service - checking delegated administrators directly (no region scan needed)")
    if trusted_ids is None:
        print("NOTE: no trusted account allowlist resolved (checked --trusted-account-ids, "
              "--trusted-accounts-file, TRUSTED_DELEGATED_ADMIN_IDS env var) - "
              "Prowler-aligned default-deny in effect: any delegated administrator found will be "
              "reported NON_COMPLIANT\n")
    else:
        print(f"Trusted allowlist source : {source}")
        print(f"Trusted allowlist        : {', '.join(sorted(trusted_ids))}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id, trusted_ids)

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
