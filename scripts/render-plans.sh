#!/usr/bin/env bash
# Render fixtures/<check>/{pass,fail}/main.tf to plan.json without AWS credentials.
# usage: scripts/render-plans.sh [fixture-dir ...]   (default: all of them)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [ $# -gt 0 ]; then
  dirs=("$@")
else
  dirs=()
  while IFS= read -r d; do dirs+=("$d"); done < <(find fixtures -name main.tf -exec dirname {} \; | sort)
fi

for dir in "${dirs[@]}"; do
  tmp="$(mktemp -d)"
  cp "$dir/main.tf" "$tmp/"
  # Fake creds and skip flags. Nothing in the fixtures needs an API call at plan
  # time with -refresh=false.
  cat >"$tmp/fixture_override.tf" <<'TF'
provider "aws" {
  access_key                  = "fixture"
  secret_key                  = "fixture"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
TF
  terraform -chdir="$tmp" init -backend=false -input=false >/dev/null
  terraform -chdir="$tmp" plan -input=false -refresh=false -out="$tmp/plan" >/dev/null
  # drop fields that change on every run so regenerating gives an empty diff
  terraform -chdir="$tmp" show -json "$tmp/plan" |
    jq 'del(.timestamp, .terraform_version, .configuration.provider_config)' >"$dir/plan.json"
  rm -r "$tmp"
  echo "wrote $dir/plan.json"
done
