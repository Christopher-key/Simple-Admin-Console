#!/usr/bin/env bash
# Run only in your private Azure Cloud Shell. Default: offline plan, no changes.
set +x
set -euo pipefail
umask 077

readonly finish_review_sha='72ad594401b79dc7f0f10de034a296bb4b8c5654'
readonly finish_review_release="api-build-$finish_review_sha"

finish_review_plan() {
  printf '%s\n' \
    'Plan only: no network, Azure reads/writes, secret generation or account access.' \
    "1. Clone and verify Budget source $finish_review_sha." \
    '2. Use the existing publisher to install its verified API build in the existing Budget Function App.' \
    '3. Run this checkout’s private account-review setup against the existing Budget and Admin resources.' \
    '4. Rerun the Budget website workflow manually, then opt in to administrator notifications.' \
    'No service reopen, new backend, paid-plan upgrade or automatic global lockdown activation.' \
    'Existing Azure usage charges may apply. Use --apply only in your private Azure Cloud Shell.'
}

if (( $# == 0 )); then
  finish_review_plan
  exit 0
fi
if (( $# == 1 )) && [[ "$1" == '--help' || "$1" == '-h' ]]; then
  printf '%s\n' 'Usage: bash tools/finish-account-review.sh [--apply]' ''
  finish_review_plan
  exit 0
fi
if (( $# != 1 )) || [[ "$1" != '--apply' ]]; then
  printf '%s\n' 'Usage: bash tools/finish-account-review.sh [--apply]' >&2
  exit 2
fi

for finish_review_tool in az python3 node git curl; do
  if ! command -v "$finish_review_tool" >/dev/null; then
    printf '%s is required; use your private Azure Cloud Shell in Bash.\n' "$finish_review_tool" >&2
    exit 2
  fi
done
finish_review_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ! -f "$finish_review_script_dir/setup-account-review.py" ]]; then
  printf '%s\n' 'Run the helper from a complete Simple-Admin-Console checkout.' >&2
  exit 2
fi
finish_review_dir=$(mktemp -d)
readonly finish_review_dir
trap 'rm -rf -- "$finish_review_dir"' EXIT

printf '%s\n' 'Downloading the pinned Budget source for the reviewed API release...'
git -c advice.detachedHead=false clone --quiet --depth 1 \
  --branch "$finish_review_release" \
  https://github.com/Christopher-key/Budget-App.git "$finish_review_dir/repository"
finish_review_head=$(git -C "$finish_review_dir/repository" rev-parse HEAD)
if [[ "$finish_review_head" != "$finish_review_sha" ]]; then
  printf '%s\n' 'The downloaded source does not match the reviewed commit; no API publication or setup was attempted.' >&2
  exit 1
fi

printf '%s\n' 'Publishing the verified API package using the existing Budget publisher...'
bash "$finish_review_dir/repository/infra/publish-github-build.sh" \
  --subscription 70620dac-9725-46a9-b2c6-f02a9c1e31df \
  --resource-group Simpleudget_group \
  --release "$finish_review_release" \
  --blob-name "budget-api-$finish_review_sha.zip"

printf '%s\n' 'Connecting metadata-only account review and browser notifications...'
python3 "$finish_review_script_dir/setup-account-review.py" --apply

printf '%s\n' \
  'API publication and private account-review setup completed.' \
  'Next: Budget-App → Actions → Azure Static Web Apps CI/CD → Run workflow (main).' \
  'Confirm the website deployment step ran; a green run with upload held is not a deployment.' \
  'Then sign in to the admin console → Account review → Enable notifications on each browser.' \
  'On iPhone/iPad, open the installed Home Screen console before enabling notifications.' \
  'Verify archive/reopen and push delivery with disposable accounts before relying on the policy.'
