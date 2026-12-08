#!/usr/bin/env bash
# Regenerates queries/ from rules/. CI fails if the committed queries are stale.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf queries && mkdir -p queries/splunk queries/kql
for rule in rules/*/*.yml; do
  name=$(basename "$rule" .yml)
  sigma convert -t splunk -p sysmon -p splunk_windows "$rule" -o "queries/splunk/$name.spl"
  sigma convert -t kusto -p microsoft_xdr "$rule" -o "queries/kql/$name.kql"
done
