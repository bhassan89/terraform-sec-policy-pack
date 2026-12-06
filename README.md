# terraform-sec-policy-pack

Rego policies for Terraform plans that touch EKS, RDS, S3, KMS and Lambda. The
same files run under `conftest` and as Trivy custom checks, so a team can use
whichever tool is already in its pipeline. A Go fixture runner checks that every
policy fires on its failing fixture, stays quiet on its passing one, and doesn't
fire anywhere else.

## What it checks

| ID | Fixture dir / short code | Severity | Check |
|----|-------|----------|-------|
| TFPP-EKS-001 | eks-public-endpoint | HIGH | EKS API endpoint is public and `public_access_cidrs` contains 0.0.0.0/0 or ::/0, or is unset (AWS default 0.0.0.0/0) |
| TFPP-EKS-002 | eks-secrets-encryption | HIGH | no `encryption_config` covering `secrets` |
| TFPP-EKS-003 | eks-control-plane-logging | MEDIUM | `enabled_cluster_log_types` missing any of api, audit, authenticator |
| TFPP-EKS-004 | eks-old-version | MEDIUM | `version` older than 1.33 |
| TFPP-RDS-001 | rds-unencrypted | HIGH | `storage_encrypted` not true on a DB instance or cluster |
| TFPP-RDS-002 | rds-public | CRITICAL | `publicly_accessible = true` on a DB instance or Aurora cluster instance |
| TFPP-RDS-003 | rds-deletion-protection | MEDIUM | `deletion_protection` not true |
| TFPP-RDS-004 | rds-backup-retention | MEDIUM | `backup_retention_period` under 7 days, or unset (AWS default 1) |
| TFPP-RDS-005 | rds-iam-auth | LOW | IAM database authentication off (MySQL, MariaDB, PostgreSQL, Aurora) |
| TFPP-S3-001 | s3-public-access-block | HIGH | bucket has no `aws_s3_bucket_public_access_block`, or one with any setting off |
| TFPP-S3-002 | s3-sse-kms | MEDIUM | no default encryption config, or one that isn't `aws:kms` / `aws:kms:dsse` |
| TFPP-S3-003 | s3-versioning | MEDIUM | no `aws_s3_bucket_versioning` with status `Enabled` |
| TFPP-S3-004 | s3-policy-public-principal | CRITICAL | bucket policy Allow with `Principal: "*"` and no Condition |
| TFPP-S3-005 | s3-public-acl | HIGH | canned ACL `public-read`, `public-read-write` or `authenticated-read` |
| TFPP-KMS-001 | kms-rotation | MEDIUM | `enable_key_rotation` not true on a symmetric key |
| TFPP-KMS-002 | kms-policy-public-principal | CRITICAL | key policy Allow with `Principal: "*"` and no Condition (`aws_kms_key` and `aws_kms_key_policy`) |
| TFPP-LAM-001 | lambda-url-no-auth | HIGH | function URL with `authorization_type = "NONE"` |
| TFPP-LAM-002 | lambda-env-kms | MEDIUM | environment variables set without `kms_key_arn` |
| TFPP-LAM-003 | lambda-deprecated-runtime | MEDIUM | deprecated runtime (list as of October 2026) |
| TFPP-LAM-004 | lambda-permission-public | HIGH | `aws_lambda_permission` with `principal = "*"` and no `source_arn` |

Some thresholds can be changed with data documents, no policy edits needed:

| Key | Default | Used by |
|-----|---------|---------|
| `tfpp.eks_min_version` | `"1.33"` | TFPP-EKS-004 |
| `tfpp.eks_required_log_types` | `["api", "audit", "authenticator"]` | TFPP-EKS-003 |
| `tfpp.rds_min_backup_days` | `7` | TFPP-RDS-004 |
| `tfpp.lambda_deprecated_runtimes` | see `policies/lambda/deprecated_runtime.rego` | TFPP-LAM-003 |

## Layout

```
policies/
  lib/plan.rego        plan helpers: resources(), linked(), result()
  lib/iam.rego         policy document helpers
  lib/testing.rego     builders for unit tests
  <service>/<check>.rego and <check>_test.rego
fixtures/<short_code>/{pass,fail}/
  main.tf              the Terraform the fixture is about
  plan.json            terraform show -json of it, rendered by scripts/render-plans.sh
cmd/fixture-runner     Go harness
```

## Usage

Make a plan JSON first:

```
terraform plan -out tfplan
terraform show -json tfplan > tfplan.json
```

### conftest

```
conftest test --all-namespaces -p policies tfplan.json

# with overrides
echo '{"tfpp": {"eks_min_version": "1.34"}}' > tfpp.json
conftest test --all-namespaces -p policies --data tfpp.json tfplan.json
```

`--all-namespaces` is needed because each check lives in its own package
(`tfpp.s3.versioning` etc.), which is what Trivy requires.

```
FAIL - tfplan.json - tfpp.s3.public_access_block - aws_s3_bucket.data: public access block aws_s3_bucket_public_access_block.data leaves block_public_policy off
```

With `-o json` each failure carries `metadata.id` (the check id) and
`metadata.address`.

### trivy

```
trivy config \
  --misconfig-scanners json \
  --config-check policies \
  --check-namespaces tfpp \
  tfplan.json
```

```
TFPP-RDS-002 (CRITICAL): aws_rds_cluster_instance.reports: publicly_accessible = true
```

`--misconfig-scanners json` matters. Without it Trivy recognises the file as a
Terraform plan, converts it into its own cloud model and runs only checks
written against that model (`input.aws.s3.buckets` and so on). With it, the plan
is handed to the checks as-is, which is what these policies read. The metadata
blocks use `input.selector: type: json` for the same reason; `type: cloud` would
make Trivy skip them on raw plan JSON.

Add `--skip-check-update` to stop Trivy downloading its built-in check bundle
on every run.

### Fixture runner

```
make check     # conftest on all 40 fixtures
make trivy     # conftest and trivy
go run ./cmd/fixture-runner -run 's3-' -v
go run ./cmd/fixture-runner -o json
```

For each `fixtures/<short_code>/fail` the runner expects findings with exactly
that check's id; for each `pass` directory it expects none. It maps directory
names to ids by reading `custom.short_code` from the policy metadata, and fails
if a check has no pass or fail fixture. Exit code is 0 when everything matches,
1 on any mismatch, 2 on usage or setup errors.

### Make targets

| Target | Does |
|--------|------|
| `make all` | fmt-check, opa-test, go-test, check |
| `make opa-test` | `opa check --strict` and `opa test` |
| `make go-test` | `go vet` and `go test -race` |
| `make check` / `make trivy` | fixture runner with conftest / conftest + trivy |
| `make plans` | re-render every `plan.json` from its `main.tf` |
| `make fmt` | opa fmt, gofmt, terraform fmt |
