#!/usr/bin/env bash
# 3-minute demo: verification -> offline eval smoke -> PA-1 case study.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "== 1/3: verify committed results =="
python3 eval/verify_results.py --out docs/results/VERIFICATION.md | tail -1

echo
echo "== 2/3: offline local eval smoke (5 rows, beam 1, live inference) =="
./run_eval.sh --limit 5 --beams 1 --no-reuse | tail -6

echo
echo "== 3/3: PA-1 case study =="
RAW="kaggle-output/case-study/case_study_beam50.json"
if [ -f "$RAW" ]; then
  echo "using Kaggle T4 raw JSON: $RAW"
  .eval/venv39/bin/python eval/case_study.py --from-json "$RAW" | tail -1
else
  echo "Kaggle JSON not found; local fallback (beam 10, temp output)"
  .eval/venv39/bin/python eval/case_study.py --beams 10 --max-length 128 \
    --out /tmp/case_study_demo.md --raw /tmp/case_study_demo.json | tail -1
fi
