# AGENTS.md — CK57 VulRepair replication

## 1. Mission

This repository is the working repo for course project **CK57: VulRepair: A T5-Based Automated Software Vulnerability Repair** (ESEC/FSE 2022).

The team must:

1. Reproduce the paper's experiments (at minimum RQ1: **44% perfect prediction** on 1,706 test functions).
2. Analyze strengths/weaknesses with self-measured evidence.
3. Optionally add a bonus experiment on new data/scenario or an improved method.
4. Produce a 15-minute presentation + demo and a written report.

Read these first:

- `docs/research/CK57-VulRepair-research.md` — facts, paper analysis, dataset audit, sources.
- `docs/research/work-plan.md` — phased plan, Kaggle workflow, risk register.
- `docs/3540250.3549098.pdf` — the paper.

## 2. Current state (2026-12-10)

- The repo now contains the **completed eval-only replication** restored from the pre-reset backup:
  - `eval/`, `kaggle/`, `run_eval.sh`, `demo.sh`
  - `docs/RESULTS.md`, `docs/SLIDES.md`, `docs/results/`
  - `docs/NT521-RESEARCH.md`, `docs/NT521-PLAN.md`
  - `docs/research/` (new research dossier + work plan)
- **Main result:** beam 50 = **746/1,706 = 43.73%** vs paper 745/1,706 = 43.67% (44% rounded).
- Beam sweep: **30% / 41% / 42% / 44%** for beam 1/5/10/50.
- `python eval/verify_results.py --out docs/results/VERIFICATION.md` → **45/45 checks PASS**.
- Case study CWE-787/CWE-416 + slide 15 phút (21 slide, gồm method 3A–3D và error analysis 11C) đã có; video demo backup `docs/demo/demo.mp4`.
- **Training:** M1 fine-tuned 30 epochs on T4 x2, 9.46 h, best val loss 0.1617; full beam-50 **867/1,706 = 50.82%** (top-1 41.91%). Exact-dedup 235/909 = **25.85%**; 72.9% of hits are leaked test pairs. Higher than paper due leakage/overfit, not a cleaner repair result.
- **RQ4:** M3 29.66%, M7 35.11%, M10 34.76% (paper 30/35/1; M10 discrepancy documented in `docs/RESULTS.md`).
- **Remaining:** dry-run 15 phút (human rehearsal).
- Local GPU is a **GTX 1650 4 GB** — do not attempt full training locally.
- Kaggle CLI is configured (`~/.kaggle/access_token`, user `tdwuyn`).
- Use Kaggle **T4 x2 (16 GB each)** for training/inference. Quota ~30 h/week, 12 h/session.

Status snapshot:

| Deliverable | Status |
|---|---|
| Research + plan | ✅ |
| Eval pipeline (Kaggle + offline local) | ✅ |
| RQ1 beam 50 | ✅ 43.73% |
| Beam sweep 1/5/10/50 | ✅ 30/41/42/44% |
| CWE analysis + case study | ✅ |
| Verification (45 checks) | ✅ |
| Slides 15 phút | ✅ |
| Training from scratch | ✅ 30 epochs, 9.46 h, best val 0.1617; beam-50 **50.82%**, dedup **25.85%** |
| RQ4 ablation M3/M7/M10 | ✅ 29.66% / 35.11% / 34.76% (M10 paper 1% anomaly) |
| Video demo | ✅ `docs/demo/demo.mp4` |
| Dry-run 15 phút | ⏳ |

## 3. Golden rules

- **Never commit** datasets, checkpoints, `*.bin`, `*.log`, `artifacts/`, `.venv/`, or secrets.
- **Never train on the local GPU.** Local GPU is only for smoke tests/demo with small beam.
- **Use `uv` with Python 3.10** (or 3.9 for exact stack). The system Python 3.14 is incompatible with the pinned 2022 stack.
- **Pin and record** Python/torch/transformers versions, GPU type, commit hash, seed, and command for every run.
- **Paper claims vs self-run claims must be labeled separately.** Never present a paper number as a reproduction.
- **Do not re-score `rq1_cve_fixes_raw_preds.csv` with naive string equality.** Use its `correctly_predicted` flag or token IDs; whitespace differences make 320/745 look correct instead of 745.
- **For M1, use the HuggingFace test split**, not `data/fine_tune_data/test.csv`. They overlap on only 477/1,706 pairs.
- **Report the leakage caveat** whenever quoting 44%: 797/1,706 HF test pairs are exact duplicates of train; ACSAC 2024 replication found ~9–13% after dedup.
- Prefer **inference-only ablations** with released checkpoints over retraining all 10 models.
- Keep changes minimal and reproducible; delete throwaway scripts or move reusable ones to `scripts/`.

## 4. Facts you must not get wrong

| Fact | Value |
|---|---|
| Paper DOI | `10.1145/3540250.3549098` |
| Upstream repo | https://github.com/awsm-research/VulRepair |
| Released model | `MickyMike/VulRepair` (892 MB, `pytorch_model.bin`) |
| Dataset | `MickyMike/cvefixes_bigvul` |
| Dataset rows | 8,482 (but only **6,004 unique `(source,target)` pairs**) |
| Duplicate rows | 2,478 |
| HF split | 6,776 train / 1,706 test |
| Repo CSV split | 5,937 train / 839 val / 1,706 test |
| HF test leaked vs HF train | **797 / 1,706 (46.7%)** |
| Repo test leaked vs repo train | **678 / 1,706 (39.7%)** |
| Repo test ∩ HF test | 477 pairs |
| Paper RQ1 | VulRepair 44%, CodeBERT 31%, VRepair 23% |
| Paper test size | 1,706 functions; 745 correct at beam 50 |
| **Self-run RQ1 (T4 x2)** | **746 / 1,706 = 43.73%**; row-label agreement 1,705/1,706 (99.94%) |
| **Self-run beam sweep** | **512 / 691 / 716 / 746** hits for beam **1 / 5 / 10 / 50** (30/41/42/44%) |
| **Self-trained M1 beam 50** | **867 / 1,706 = 50.82%**; top-1 41.91%; exact-dedup **235 / 909 = 25.85%**; 72.9% of hits leaked |
| Known divergence | row 288 (CWE-400, CVE-2011-2918): T4 finds patch in top-50, RTX 3090 does not; FP32 near-tie |
| Test-internal duplication | 91 groups / 182 rows (10.7%) |
| Verification | 45/45 checks PASS (`eval/verify_results.py`) |
| Best validation epoch in author log | ~epoch 23 (loss 0.2555); later epochs overfit |
| Author training time | ~5.8 h on RTX 3090, 75 epochs, batch 4 |
| M1 default output | `M1_VulRepair_PL-NL/raw_predictions/VulRepair_raw_preds.csv` |

## 5. Repository layout (actual)

```text
pwn-proj/
├── AGENTS.md
├── README.md
├── .gitignore
├── run_eval.sh                # offline local eval (pinned venv, resumable shards)
├── demo.sh                    # 3-step demo: verify -> smoke -> case study
├── docs/
│   ├── 3540250.3549098.pdf
│   ├── NT521-RESEARCH.md      # research bản cũ (đầy đủ)
│   ├── NT521-PLAN.md          # plan bản cũ
│   ├── RESULTS.md             # kết quả tái hiện + phân tích độ lệch
│   ├── REPORT.md / REPORT.pdf # báo cáo viết (5 trang)
│   ├── SLIDES.md / SLIDES.pdf # slide 15 phút (Marp) + bản PDF
│   ├── demo/demo.mp4          # video demo backup (scripts/demo_walkthrough.sh)
│   ├── results/               # CSV dự đoán + verification + case study + length analysis
│   └── research/              # research dossier + work plan mới
├── eval/
│   ├── local_eval.py          # chạy offline, chia shard, resume
│   ├── merge_results.py       # gộp shard + align với paper
│   ├── verify_results.py      # 45 invariant checks
│   ├── length_analysis.py     # %PP theo độ dài hàm / bản vá
│   ├── error_analysis.py      # đặc trưng lỗi + 30 mẫu sai gán nhãn
│   └── case_study.py          # PA-1 CWE-787/CWE-416
├── kaggle/
│   ├── vulrepair_eval.py      # kernel beam sweep trên T4 x2
│   ├── kernel-metadata.json
│   └── case-study/            # kernel beam 50 cho case study
└── kaggle-output/             # output tải từ Kaggle, ignored by git
```

`upstream/VulRepair/` and `artifacts/` are optional working dirs, not required by the restored eval pipeline. The pipeline downloads/mocks the upstream script itself.

## 6. Environment setup

```bash
cd /home/dwyn/Documents/proj/pwn-proj
uv python install 3.10
uv venv --python 3.10 .venv
source .venv/bin/activate
```

Exact stack (fidelity priority):

```bash
pip install -r upstream/VulRepair/requirements.txt
# Python 3.9.7 is the paper's tested version; 3.10 usually works.
```

Practical stack (speed priority, must validate inference against 44%):

```bash
pip install "torch>=2.1" transformers datasets pandas scikit-learn tqdm tensorboard
```

Record the environment:

```bash
python -V | tee artifacts/env.txt
pip freeze | tee -a artifacts/env.txt
nvidia-smi | tee -a artifacts/env.txt
```

## 7. Data setup and audit

```bash
mkdir -p artifacts/data-audit
# Repo CSV splits:
#   data/fine_tune_data/{train,val,test,whole}.csv
# HF splits:
#   MickyMike/cvefixes_bigvul (train/test)
```

Minimum audit to reproduce:

- `whole.csv` rows = 8,482.
- unique `(source,target)` = 6,004.
- duplicate rows = 2,478.
- repo test leaked into repo train = 678.
- HF test leaked into HF train = 797.
- HF test multiset `(source,target)` matches the official `rq1_cve_fixes_raw_preds.csv`.
- M1 `vulrepair_main.py` hardcodes `datasets.load_dataset("MickyMike/cvefixes_bigvul", split="test")`.

Write results to `artifacts/data-audit/summary.md`.

## 8. Inference reproduction (M1)

```bash
git clone https://github.com/awsm-research/VulRepair.git upstream/VulRepair
cd upstream/VulRepair/M1_VulRepair_PL-NL
mkdir -p raw_predictions
python vulrepair_main.py \
  --output_dir=./saved_models \
  --model_name=model.bin \
  --tokenizer_name=MickyMike/VulRepair \
  --model_name_or_path=MickyMike/VulRepair \
  --do_test \
  --encoder_block_size 512 \
  --decoder_block_size 256 \
  --num_beams=50 \
  --eval_batch_size 1 2>&1 | tee test-beam50.log
```

Expected: `Test Accuracy: 0.4367` (~44%), 1,706 rows, 745 correct.

For beam curve, rerun with `--num_beams=1,2,3,4,5,10,50`.

If results deviate, check in this order:

1. Test split (must be HF `test`).
2. Tokenizer `added_tokens.json` and `resize_token_embeddings`.
3. `clean_tokens` / whitespace handling.
4. `transformers`/`torch` version.
5. Model checkpoint (must be `MickyMike/VulRepair` for inference-only).

## 9. Training on Kaggle

Create `kaggle/vulrepair_train/kernel-metadata.json`:

```json
{
  "id": "tdwuyn/vulrepair-ck57-train",
  "title": "vulrepair-ck57-train",
  "code_file": "train.py",
  "language": "python",
  "kernel_type": "script",
  "is_private": true,
  "enable_gpu": true,
  "enable_internet": true,
  "dataset_sources": [],
  "competition_sources": [],
  "kernel_sources": []
}
```

Training command (inside the kernel):

```bash
cd VulRepair/M1_VulRepair_PL-NL
python vulrepair_main.py \
  --model_name=model.bin \
  --output_dir=./saved_models \
  --tokenizer_name=Salesforce/codet5-base \
  --model_name_or_path=Salesforce/codet5-base \
  --do_train \
  --epochs 40 \
  --encoder_block_size 512 \
  --decoder_block_size 256 \
  --train_batch_size 4 \
  --eval_batch_size 4 \
  --learning_rate 2e-5 \
  --max_grad_norm 1.0 \
  --evaluate_during_training \
  --seed 123456 2>&1 | tee train.log
```

Notes:

- Use batch **4**, not 8. `train.log` has 1,485 steps/epoch with 5,937 samples.
- The author's best validation loss is at epoch ~23; early stopping patience 10–15 is reasonable.
- The script saves only `saved_models/checkpoint-best-loss/model.bin`; it does not resume optimizer state.
- Test the checkpoint with `--model_name_or_path=Salesforce/codet5-base` and `--do_test`.
- Save checkpoint + log to `/kaggle/working/`; download with `kaggle kernels output`.
- Do not keep multiple 892 MB checkpoints unless needed.

Kaggle commands:

```bash
kaggle kernels push -p kaggle/vulrepair_train
kaggle kernels status tdwuyn/vulrepair-ck57-train
kaggle kernels output tdwuyn/vulrepair-ck57-train -p kaggle-output/train
```

Training kernel notes (2026-12):

- `kaggle/vulrepair_train/train.py` runs **30 epochs** on T4 x2 with the same pinned stack; measured ~18.9 min/epoch (smoke 19.35 min), full run 9.46 h.
- It patches only `args.n_gpu = torch.cuda.device_count()` (DataParallel), keeps batch 4 / seed 123456, and saves `checkpoint-best-loss/model.bin`.
- `kaggle/vulrepair_train_smoke/` is the 1-epoch smoke kernel.
- After training, download the checkpoint and upload it as the private dataset `tdwuyn/vulrepair-ck57-trained`; `kaggle/vulrepair_train_eval/` evaluates it with beam 50.
- `kaggle/vulrepair_ablation/` evaluates released checkpoints M3/M7/M10 (RQ4) on the repo test CSV; shards run two at a time, one per GPU.
- Kaggle **script** kernels were stuck in `KernelWorkerStatus.QUEUED` in Dec 2026 while **notebook** kernels started normally. Notebook mirrors are `kaggle/vulrepair_train_notebook/train.ipynb` and `kaggle/vulrepair_ablation_notebook/ablation.ipynb`; use those if the script kernels queue.
- Ablation checkpoints were downloaded locally (Kaggle IP is blocked by Google Drive quota) and uploaded as private dataset `tdwuyn/vulrepair-ck57-ablation-ckpts`; mount path is `/kaggle/input/datasets/<owner>/<dataset>/...`.

## 10. Evaluation protocol

- Metric: `%Perfect Prediction` = fraction of test functions where any beam candidate exactly matches ground truth.
- Headline: beam 50, batch 1, 1,706 test functions.
- Also report top-1, top-5, top-10 for practicality.
- For per-CWE/length/complexity analysis, reuse the same predictions; do not re-run unless necessary.
- When comparing to paper, always include `paper`, `self_run`, `delta`, and environment.
- For dedup evaluation, remove test rows whose `(source,target)` appears in train before computing %PP.

## 10A. Restored eval pipeline (already reproduced)

Artifacts are committed under `docs/results/`; the full beam-50 run is **746/1,706 = 43.73%** and verification passes **45/45**.

```bash
# 1. Verify committed CSVs and markdown tables
python3 eval/verify_results.py --out docs/results/VERIFICATION.md

# 2. Offline local smoke (creates .eval/ Python 3.9 venv, downloads checkpoint once)
./run_eval.sh --limit 5 --beams 1
./run_eval.sh --limit 20 --beams 5     # 20-row replay, ~1 min on GTX 1650

# 3. Full beam 50 on Kaggle T4 x2 (168 min for 1,706 rows)
kaggle kernels push -p kaggle --accelerator NvidiaTeslaT4
kaggle kernels status tdwuyn/vulrepair-eval
kaggle kernels output tdwuyn/vulrepair-eval -p kaggle-output

# 4. Merge shards + align with paper raw predictions
python3 eval/merge_results.py \
  --preds kaggle-output/preds \
  --test test.csv \
  --paper vulrepair_raw_preds_for_cve_fixes_test.csv \
  --beams 50 --out docs/results --top 15

# 5. PA-1 case study (CWE-787/CWE-416)
.eval/venv39/bin/python eval/case_study.py --beams 50

# 6. Bonus: dedup / CVE / project disjoint splits (no GPU)
python3 eval/bonus_splits.py --beam 50

# 7. RQ4 ablation verification (committed M3/M7/M10 predictions)
python3 eval/verify_ablation.py --out docs/results/ablation/VERIFICATION.md
```

Important invariants:

- Shard files must be named `beam<B>_<start>_<end>.csv` and cover rows `0..1705` contiguously.
- Do not run two shards concurrently on the same physical GPU; CUDA OOM.
- Use HF `test.csv`, never `data/fine_tune_data/test.csv` (only 477/1,706 pairs overlap).
- `row 288` is the known T4-vs-RTX3090 divergence; 9 whitespace-only targets, of which the 8 with empty predictions count as correct under upstream `clean_tokens` (row 934 is 0 in both runs).
- Main leakage caveat: 797/1,706 HF test pairs also occur in HF train (exact-dedup %PP 25.41%). Separately, the test split has 91 duplicate groups / 182 rows (10.7%).
- Do not rerun the full sweep unless the checkpoint or test split changes.

## 11. Known pitfalls

| Pitfall | Fix |
|---|---|
| `FileNotFoundError: ./raw_predictions/...` | `mkdir -p raw_predictions` before test |
| `transformers.AdamW` removed in modern versions | import `AdamW` from `torch.optim` |
| `torch.load` needs `weights_only=False` on PyTorch ≥2.6 | patch the call |
| Local CUDA OOM with beam 50 | use beam 5 or run on Kaggle |
| `args.n_gpu = 1` hardcoded | patch to `torch.cuda.device_count()` if using 2 GPUs |
| HF dataset download blocked | download CSV and patch loader |
| Wrong test split | M1 → HF test; M7–M10 → repo CSV |
| Naive string equality on raw predictions | use `correctly_predicted` or token IDs |
| Google Drive checkpoint quota | download early; mirror to Kaggle Dataset |
| Training exceeds 12 h | early stop ~35 epochs; checkpoint; split sessions |

## 12. Verification checklist before claiming done

- [x] Command and environment logged.
- [x] Data audit numbers match the research doc.
- [x] Inference %PP and beam curve recorded.
- [x] Training checkpoint tested on the correct split.
- [x] At least one ablation recorded or explicitly marked unavailable.
- [x] Analysis has self-run evidence, not only paper quotes.
- [x] Leakage caveat included wherever 44% is quoted.
- [x] Demo runs 3× and has a backup video.
- [x] No large files or secrets committed.

## 13. Next actions

Core replication is done. Remaining work is presentation/demo and optional extensions:

1. Verify restored artifacts:
   ```bash
   python3 eval/verify_results.py --out docs/results/VERIFICATION.md
   # expected: OK: 45 checks passed
   ```
2. Run the 15-minute dry-run with a timer; rehearse Q&A using `docs/NT521-RESEARCH.md` A10 and `docs/SLIDES.md` speaker notes.
3. Backup video: `docs/demo/demo.mp4`; re-record with `scripts/demo_walkthrough.sh` (README "Quay lại video demo") if results change.
4. Done: training from scratch (`docs/RESULTS.md` §8) and dedup / CVE / project-disjoint bonus (§7).
5. If any result changes, update `docs/RESULTS.md`, `docs/results/VERIFICATION.md`, and this file.

**Do not redo** the beam sweep or full beam-50 eval unless the checkpoint/test split changes; results are committed and verified.

## 14. References

- Research dossier: `docs/research/CK57-VulRepair-research.md`
- Work plan: `docs/research/work-plan.md`
- Upstream: https://github.com/awsm-research/VulRepair
- Model: https://huggingface.co/MickyMike/VulRepair
- Dataset: https://huggingface.co/datasets/MickyMike/cvefixes_bigvul
- Paper: https://doi.org/10.1145/3540250.3549098
- Data-quality study: https://arxiv.org/abs/2503.06387
