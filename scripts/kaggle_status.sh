#!/usr/bin/env bash
# Check the two long-running Kaggle kernels and optionally download outputs.
#
#   ./scripts/kaggle_status.sh
#   ./scripts/kaggle_status.sh --download
#
# Kernel names:
#   training: tdwuyn/vulrepair-ck57-train-notebook
#   ablation: tdwuyn/vulrepair-ck57-ablation-notebook
#   beam-50 eval: 4 shards tdwuyn/vulrepair-ck57-eval-shard0..3
set -euo pipefail

TRAIN="${TRAIN_KERNEL:-tdwuyn/vulrepair-ck57-train-notebook}"
ABL="${ABLATION_KERNEL:-tdwuyn/vulrepair-ck57-ablation-notebook}"
EVAL_SHARDS=(
  "${EVAL_SHARD0:-tdwuyn/vulrepair-ck57-eval-shard0}"
  "${EVAL_SHARD1:-tdwuyn/vulrepair-ck57-eval-shard1}"
  "${EVAL_SHARD2:-tdwuyn/vulrepair-ck57-eval-shard2}"
  "${EVAL_SHARD3:-tdwuyn/vulrepair-ck57-eval-shard3}"
)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

status() {
  local k="$1"
  printf '%-45s ' "$k"
  kaggle kernels status "$k" 2>&1 | tail -1
}

status "$TRAIN"
status "$ABL"
for k in "${EVAL_SHARDS[@]}"; do status "$k"; done

if [ "${1:-}" = "--download" ]; then
  mkdir -p "$ROOT/kaggle-output/train" "$ROOT/kaggle-output/ablation"
  kaggle kernels output "$TRAIN" -p "$ROOT/kaggle-output/train" \
    --file-pattern '.*(model\.bin|\.json|\.log|\.md|\.csv)$' -o || true
  kaggle kernels output "$ABL" -p "$ROOT/kaggle-output/ablation" \
    --file-pattern '.*(\.json|\.log|\.md|\.csv)$' -o || true
  for i in 0 1 2 3; do
    mkdir -p "$ROOT/kaggle-output/eval-shard$i"
    kaggle kernels output "${EVAL_SHARDS[$i]}" -p "$ROOT/kaggle-output/eval-shard$i" \
      --file-pattern '.*(\.json|\.log|\.md|\.csv)$' -o || true
  done
fi
