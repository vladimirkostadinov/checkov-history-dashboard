#!/usr/bin/env python3
"""Generate the bulk demo history: ~50 example Checkov scan JSONs + meta sidecars.

Deterministic (no randomness), and consistent with the hand-written examples
(eks-cluster.json, terraform-webapp*.json): generated scans all pre-date them
(Nov 1 - Dec 21, 2026) and every repo ends in the state its hand-written
example shows. Re-running this script reproduces the same files.

Each repo tells a small story: some checks are fixed part-way through (after
the "fixed on" date they flip failed -> passed), some stay failing (chronic
issues), some are always passing, and data-pipeline has one suppressed
(always-skipped) check so the dashboard's Status filter has all three values.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent

# check catalog: id -> (name, resource, file, lines, guideline)
CHECKS = {
    "CKV_AWS_3":  ("Ensure all data stored in EBS is securely encrypted", "aws_ebs_volume.data",
                   "modules/ec2/main.tf", [10, 40], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-3-ensure-all-data-stored-in-ebs-is-securely-encrypted"),
    "CKV_AWS_4":  ("Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389", "aws_security_group.rdp",
                   "sg.tf", [1, 25], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-4-ensure-no-security-groups-allow-ingress-from-0-0-0-0-0-to-port-3389"),
    "CKV_AWS_16": ("Ensure all data stored in RDS is securely encrypted at rest", "aws_db_instance.primary",
                   "modules/rds/main.tf", [5, 60], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-16-ensure-all-data-stored-in-rds-is-securely-encrypted-at-rest"),
    "CKV_AWS_17": ("Ensure all data stored in RDS is not publicly accessible", "aws_db_instance.primary",
                   "modules/rds/main.tf", [5, 60], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-17-ensure-all-data-stored-in-rds-is-not-publicly-accessible"),
    "CKV_AWS_18": ("S3 bucket has encryption enabled", "aws_s3_bucket.logs",
                   "modules/s3/main.tf", [12, 45], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/s3-policies/s3-16-s3-bucket-has-encryption-enabled"),
    "CKV_AWS_21": ("IAM policy should not have a policy with full administrative privileges", "aws_iam_policy.admin",
                   "policies/admin.tf", [1, 30], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/iam-policies/iam-21-iam-policy-should-not-have-a-policy-with-full-administrative-privileges"),
    "CKV_AWS_23": ("Ensure every security group rule has a description", "aws_security_group.web",
                   "sg.tf", [27, 80], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-23-ensure-every-security-group-rule-has-a-description"),
    "CKV_AWS_24": ("Ensure no security groups allow ingress from 0.0.0.0/0 to port 22", "aws_security_group.ssh",
                   "sg.tf", [82, 120], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-24-ensure-no-security-groups-allow-ingress-from-0-0-0-0-0-to-port-22"),
    "CKV_AWS_33": ("KMS rotation is enabled", "aws_kms_key.secrets",
                   "modules/kms/main.tf", [15, 38], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/kms-policies/kms-33-kms-rotation-is-enabled"),
    "CKV_AWS_38": ("Ensure EKS cluster has security groups configured", "aws_eks_cluster.main",
                   "modules/eks/main.tf", [25, 80], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/kubernetes-policies/kubernetes-6"),
    "CKV_AWS_41": ("Ensure no hard coded AWS access key and secret key exists in provider", "provider",
                   "main.tf", [1, 20], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-41-ensure-no-hard-coded-aws-access-key-and-secret-key-exists-in-provider"),
    "CKV_AWS_50": ("Ensure that X-Ray tracing is enabled on Lambda", "aws_lambda_function.transform",
                   "modules/lambda/main.tf", [8, 50], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-50-ensure-that-x-ray-tracing-is-enabled-on-lambda"),
    "CKV_AWS_58": ("EKS Cluster has secrets encrypted", "aws_eks_cluster.main",
                   "modules/eks/main.tf", [25, 80], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/kubernetes-policies/kubernetes-8"),
    "CKV_AWS_61": ("Ensure ECR repository has image scanning enabled", "aws_ecr_repository.images",
                   "modules/ecr/main.tf", [4, 30], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-61-ensure-ecr-repository-has-image-scanning-enabled"),
    "CKV_AWS_88": ("EC2 autoscaling group associated ELB has health check configured", "aws_autoscaling_group.web",
                   "modules/asg/main.tf", [20, 64], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws/aws-88-ec2-autoscaling-group-associated-elb-has-health-check"),
    "CKV_AWS_96": ("Ensure EKS control plane logging enabled", "aws_eks_cluster.main",
                   "modules/eks/main.tf", [25, 80], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/kubernetes-policies/kubernetes-7"),
    "CKV_AWS_145": ("S3 bucket replication enabled", "aws_s3_bucket.logs",
                    "modules/s3/main.tf", [12, 45], "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/s3-policies/s3-24-s3-bucket-replication-enabled"),
}

# repo story: short -> (repo, branch, environment, {check_id: outcome})
# outcome: "always-passed" | "always-failed" | "always-skipped" | "YYYY-MM-DD" (fix date)
REPOS = {
    "eks-cluster": ("platform/eks-cluster", "main", "staging", {
        "CKV_AWS_38": "always-passed",
        "CKV_AWS_58": "always-failed",
        "CKV_AWS_96": "always-failed",
    }),
    "webapp": ("platform/terraform-webapp", "main", "production", {
        "CKV_AWS_18": "always-passed",
        "CKV_AWS_145": "always-passed",
        "CKV_AWS_21": "always-passed",
        "CKV_AWS_33": "always-failed",   # still failing Dec 26, fixed Dec 27 (hand-written examples)
        "CKV_AWS_88": "always-failed",
        "CKV_AWS_41": "2026-11-15",     # keys moved to environment variables
    }),
    "data-pipeline": ("platform/data-pipeline", "develop", "dev", {
        "CKV_AWS_3":  "always-passed",
        "CKV_AWS_16": "2026-12-04",      # RDS encryption enabled
        "CKV_AWS_17": "always-failed",   # chronic public-access issue
        "CKV_AWS_50": "2026-11-26",      # X-Ray tracing enabled
        "CKV_AWS_61": "always-skipped",  # suppressed with a checkov skip comment
    }),
    "networking": ("platform/networking", "main", "production", {
        "CKV_AWS_4":  "2026-12-12",      # RDP rule removed
        "CKV_AWS_23": "always-failed",   # descriptions still missing
        "CKV_AWS_24": "2026-11-28",      # SSH locked down
    }),
}

COUNTS = {"eks-cluster": 12, "webapp": 14, "data-pipeline": 12, "networking": 12}
OFFSETS = {"eks-cluster": 1, "webapp": 0, "data-pipeline": 2, "networking": 3}


def commit_for(repo: str, when: datetime) -> str:
    """Stable pseudo commit SHA per (repo, date)."""
    digest = hashlib.sha256(f"{repo}:{when:%Y-%m-%d}".encode()).hexdigest()
    return digest[:7]


def build_scan(statuses: dict, checkov_version: str) -> dict:
    buckets = {"passed_checks": [], "failed_checks": [], "skipped_checks": []}
    for cid, outcome in statuses.items():
        name, resource, path, lines, guideline = CHECKS[cid]
        buckets[f"{outcome}_checks"].append({
            "check_id": cid,
            "check_name": name,
            "resource": resource,
            "guideline": guideline,
            "file_path": path,
            "file_line_range": lines,
        })
    summary = {key[:-7]: len(value) for key, value in buckets.items()}
    return {
        "result": {"terraform": {**buckets, "parser_error": 0}},
        "summary": {**summary, "parsing_errors": 0, "resource_count": 0,
                    "checkov_version": checkov_version},
        "url": "https://www.checkov.io/",
    }


def main() -> None:
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    dates = [start + timedelta(days=2 * i) for i in range(28)]  # Nov 1 - Dec 25, 2026

    total = 0
    for short, count in COUNTS.items():
        repo, branch, environment, story = REPOS[short]
        repo_dates = dates[OFFSETS[short]::2][:count]
        for i, day in enumerate(repo_dates):
            scan_time = day.replace(hour=6 + (i % 3), minute=(i * 17) % 60, second=0)
            statuses = {}
            for cid, outcome in story.items():
                if outcome.startswith("always-"):
                    statuses[cid] = outcome.removeprefix("always-")
                else:  # "YYYY-MM-DD" fix date: failed before, passed from that scan on
                    fixed = datetime.strptime(outcome, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                    statuses[cid] = "passed" if scan_time >= fixed else "failed"
            # scans must be byte-unique: identical content would be deduplicated
            # by the watcher (same behavior as real Checkov output, where the
            # tool version in the summary varies between runs)
            version = f"3.2.{380 + (scan_time - start).days}"
            stem = f"{short}-{scan_time:%Y%m%d}"
            (OUT / f"{stem}.json").write_text(
                json.dumps(build_scan(statuses, version), indent=2) + "\n", encoding="utf-8")
            meta = {"repo": repo, "branch": branch,
                    "commit": commit_for(repo, scan_time),
                    "environment": environment,
                    "timestamp": scan_time.strftime("%Y-%m-%dT%H:%M:%SZ")}
            (OUT / f"{stem}.meta.json").write_text(
                json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            total += 1
    print(f"generated {total} example scans + sidecars in {OUT}")


if __name__ == "__main__":
    main()
