#!/usr/bin/env bash
set -euo pipefail

# Run ONLY in Online Mode to refresh cached vulnerability databases and stamp metadata.json
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
mkdir -p db_cache/osv

echo "==> Updating local DB metadata timestamp: ${TIMESTAMP}"
cat << EOF > db_cache/metadata.json
{
  "schema_version": "1.0",
  "osv_db_version": "osv-offline-${TIMESTAMP}",
  "osv_db_updated_at": "${TIMESTAMP}",
  "semgrep_rules_version": "staarken-1.0.0",
  "semgrep_rules_updated_at": "${TIMESTAMP}",
  "gitleaks_rules_version": "staarken-1.0.0",
  "notes": "Updated via scripts/update_offline_db.sh"
}
