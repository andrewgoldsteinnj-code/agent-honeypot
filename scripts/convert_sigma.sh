#!/bin/sh
# Check the Sigma rules and convert them to SIEM queries with sigma-cli.
#
#   SIGMA=/path/to/sigma SIGMA_KUSTO=/path/to/sigma scripts/convert_sigma.sh
#
# sigma-cli is not a dependency of this repo. detections/README.md says which
# versions were used and why there are two (same setup as the Agent Identity Lab).
# Output goes to detections/converted/ and is committed, so a reviewer can read
# the queries without installing anything.
set -eu
cd "$(dirname "$0")/.."
: "${SIGMA:?set SIGMA to sigma-cli 4.x with the splunk and elasticsearch backends}"
: "${SIGMA_KUSTO:?set SIGMA_KUSTO to sigma-cli 3.x with the kusto backend}"

RULES=detections/rules
OUT=detections/converted

# The ATT&CK tag validator downloads ATT&CK data at run time. The rules carry
# no ATT&CK tags (their ATLAS ids are in the descriptions), so skip it.
"$SIGMA" check --fail-on-issues -x attacktag "$RULES"

# convert TARGET OUTFILE SIGMA_BINARY PIPELINE_OR_EMPTY
convert() {
    target=$1 out=$2 bin=$3 pipeline=$4
    : > "$out"
    for rule in $(ls "$RULES"/*.yml | sort); do
        echo "### $rule" >> "$out"
        if [ -n "$pipeline" ]; then
            "$bin" convert -t "$target" -p "$pipeline" "$rule" >> "$out"
        else
            "$bin" convert -t "$target" "$rule" >> "$out"
        fi
        echo >> "$out"
    done
}

convert splunk "$OUT/splunk.txt" "$SIGMA" detections/pipelines/splunk.yml
convert esql "$OUT/elastic-esql.txt" "$SIGMA" detections/pipelines/elastic.yml
convert lucene "$OUT/elastic-lucene.txt" "$SIGMA" detections/pipelines/elastic.yml
convert kusto "$OUT/sentinel-kql.txt" "$SIGMA_KUSTO" ""
echo "checked and converted $(ls "$RULES"/*.yml | wc -l) rule files into $OUT"
