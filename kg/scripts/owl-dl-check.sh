#!/usr/bin/env bash
# OWL 2 DL check of the OWL layer (D40) with ROBOT (OWL API + HermiT) in its pinned
# Docker image. Not part of the kg CLI; kg owl reason copies the result into the
# inference report.
#
#   kg/scripts/owl-dl-check.sh     writes kg/ontology/dl-check.txt
#
# 1. validate-profile DL: the T-box, and T-box + A-box
# 2. HermiT (robot reason): T-box + A-box consistent, no unsatisfiable class
# 3. negative control: the T-box with a synthetic A-box that must be inconsistent
# ROBOT parses each --input file on its own; in the A-box file alone the properties are
# undeclared and the OWL API reads their triples as annotations, which HermiT ignores.
# So every A-box is checked in one Turtle file with the T-box.
set -euo pipefail

KG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ONT="$KG_DIR/ontology"
OUT="$ONT/dl-check.txt"
IMAGE="obolibrary/robot:v1.9.10"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

robot() {
  docker run --rm --user "$(id -u):$(id -g)" -v "$WORK:/w" "$IMAGE" robot "$@"
}
sha() { sha256sum "$1" | cut -c1-12; }
# exit status of a command, without stopping the script
status() { "$@" >"$WORK/log" 2>&1 && echo 0 || echo $?; }

cp "$ONT/wazuh-kg.ttl" "$WORK/tbox.ttl"
cat "$ONT/wazuh-kg.ttl" "$ONT/abox-lab.ttl" >"$WORK/lab.ttl"
cat "$ONT/wazuh-kg.ttl" - >"$WORK/negative.ttl" <<'EOF'
<https://lab.example/wazuh-kg/id/Technique/T1110> a wkg:Technique .
<https://lab.example/wazuh-kg/id/Runbook/synthetic> a wkg:Runbook ;
    wkg:coversRule <https://lab.example/wazuh-kg/id/Technique/T1110> .
EOF

version="$(robot --version)"
digest="$(docker image inspect "$IMAGE" --format '{{index .RepoDigests 0}}')"
hermit="$(docker run --rm --entrypoint sh "$IMAGE" -c \
  'unzip -p /tools/robot.jar META-INF/maven/net.sourceforge.owlapi/org.semanticweb.hermit/pom.properties' \
  | sed -n 's/^version=//p')"

profile() {  # first line of the DL profile report of /w/$1
  status robot validate-profile --profile DL --input "/w/$1" --output "/w/$1.dl" >/dev/null || true
  head -1 "$WORK/$1.dl"
}
dl_tbox="$(profile tbox.ttl)"
dl_lab="$(profile lab.ttl)"

robot measure --input /w/lab.ttl --metrics essential --format tsv --output /w/lab.tsv >/dev/null
metric() { awk -v k="$1" '$1 == k { print $2 }' "$WORK/lab.tsv"; }

lab_exit="$(status robot reason --reasoner HermiT --input /w/lab.ttl --output /w/lab-out.ttl)"
neg_exit="$(status robot reason --reasoner HermiT --input /w/negative.ttl --output /w/neg-out.ttl)"
neg_why="$(grep -o 'The ontology is inconsistent' "$WORK/log" | head -1 || true)"

{
  echo "ROBOT: $version ($digest)"
  echo "HermiT: $hermit (bundled with ROBOT)"
  echo "Inputs: wazuh-kg.ttl sha256 $(sha "$ONT/wazuh-kg.ttl"), abox-lab.ttl sha256 $(sha "$ONT/abox-lab.ttl")"
  echo
  echo "validate-profile DL, T-box:         $dl_tbox"
  echo "validate-profile DL, T-box + A-box: $dl_lab"
  echo "T-box + A-box as parsed: $(metric axiom_count) axioms, $(metric individual_count) individuals," \
    "$(metric abox_axiom_count) A-box axioms (assertions, not annotations)"
  if [ "$lab_exit" = 0 ]; then
    echo "HermiT, T-box + A-box: consistent, no unsatisfiable class (robot reason exit 0)"
  else
    echo "HermiT, T-box + A-box: FAILED (robot reason exit $lab_exit)"
  fi
  echo "HermiT, negative control (coversRule to a technique): ${neg_why:-no inconsistency} (robot reason exit $neg_exit)"
} >"$OUT"
cat "$OUT"
[ "$lab_exit" = 0 ] && [ "$neg_exit" != 0 ]
