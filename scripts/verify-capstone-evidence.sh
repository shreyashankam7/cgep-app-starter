#!/usr/bin/env bash
set -euo pipefail
vault=${1:?Provide evidence bucket}
run=${2:?Provide GitHub Actions run ID}
[[ "$run" =~ ^[0-9]+$ ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
aws s3 cp "s3://$vault/runs/$run/" "$dir/" --recursive --only-show-errors
key=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle_key"])' "$dir/receipt.json")
version=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["version_id"])' "$dir/receipt.json")
[[ "$key" == "runs/$run/"* && -n "$version" ]]
file="$dir/${key##*/}"
aws s3api get-object --bucket "$vault" --key "$key" --version-id "$version" "$file" >/dev/null
python - "$file" <<'PY'
import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
actual = hashlib.sha256(p.read_bytes()).hexdigest()
expected = pathlib.Path(str(p) + '.sha256').read_text().split()[0].lower()
assert actual == expected, 'SHA-256 mismatch'
print('SHA-256 MATCH')
PY
cosign verify-blob --bundle "$file.sig.bundle" \
  --certificate-identity 'https://github.com/shreyashankam7/cgep-app-starter/.github/workflows/grc-gate.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$file"
aws s3api get-object-retention --bucket "$vault" --key "$key" --version-id "$version" > "$dir/retention.json"
python - "$dir/retention.json" <<'PY'
import datetime, json, sys
r = json.load(open(sys.argv[1]))['Retention']
expiry = datetime.datetime.fromisoformat(r['RetainUntilDate'].replace('Z','+00:00'))
assert r['Mode'] == 'GOVERNANCE' and expiry > datetime.datetime.now(datetime.timezone.utc)
print('Object Lock:', r['Mode'], 'until', expiry.isoformat())
PY
printf '\nCHAIN INTACT\n'
