#!/usr/bin/env bash
# Narrated demo (~2-3 min): verify -> live inference smoke -> RQ1/RQ4/bonus tables -> case study.
# Used live and for recording the backup video (see README "Video demo").
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PAUSE="${PAUSE:-2}"

say() { printf '\n\033[1;36m# %s\033[0m\n' "$*"; sleep 1; }
run() {
  printf '\033[1;32m$\033[0m '
  local s="$*" i
  for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.02; done
  printf '\n'
  eval "$*"
  sleep "$PAUSE"
}

clear
printf '\033[1mVulRepair (ESEC/FSE 2022) — tái hiện thực nghiệm, NT521 CK57\033[0m\n'
printf 'Checkpoint MickyMike/VulRepair · HF test split 1.706 hàm · stack pinned torch 1.10.2 / transformers 4.19.1\n'
sleep "$PAUSE"

say "1/5 Kiểm chứng số liệu đã commit (CSV dự đoán + bảng markdown)"
run "python3 eval/verify_results.py --out docs/results/VERIFICATION.md | tail -1"
run "python3 eval/verify_ablation.py --out docs/results/ablation/VERIFICATION.md | grep passed"

say "2/5 Inference offline trên GPU local (5 hàm, beam 1) — nhãn khớp Kaggle T4"
run "./run_eval.sh --limit 5 --beams 1 --no-reuse 2>&1 | grep -E 'Num examples|Test Accuracy|done in'"

say "3/5 RQ1: beam 50 trên 1.706 hàm (Kaggle T4 x2, 168 phút) — ours 43,73% vs paper 43,67%"
run "sed -n '1,7p' docs/results/results_beam50.md"
run "grep -h 'Perfect Prediction (ours)' docs/results/results_beam{1,5,10,50}.md"

say "4/5 RQ4 ablation + bonus bỏ leakage (797/1.706 cặp test trùng train)"
run "sed -n '3,7p' docs/results/ablation/SUMMARY.md"
run "sed -n '7,17p' docs/results/bonus_splits.md"

say "5/5 Case study CWE-787 / CWE-416 trên hàm toy ngoài dataset (beam 50)"
run "sed -n '5,20p' docs/results/case_study.md | cut -c1-150"

say "Kết luận: tái hiện 44% thành công; sau exact-dedup còn 25,41% — 515/746 hit (69%) là cặp test trùng train."
sleep "$PAUSE"
