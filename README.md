# NT521.R11.ANTN — VulRepair

Đồ án cuối kỳ môn **Lập trình an toàn và khai thác lỗ hổng phần mềm** (NT521.R11.ANTN), HK1 2026–2027.

Tái hiện thực nghiệm paper:

> Fu, M., Tantithamthavorn, C., Le, T., Nguyen, V., Phung, D. (2022).
> **VulRepair: A T5-Based Automated Software Vulnerability Repair.**
> ESEC/FSE '22. DOI: [10.1145/3540250.3549098](https://doi.org/10.1145/3540250.3549098)

## Tài liệu

| Tài liệu | Nội dung |
|---|---|
| [`docs/NT521-RESEARCH.md`](docs/NT521-RESEARCH.md) | Research đầy đủ: pipeline, dataset, RQ1–RQ4, repro, ưu/nhược, Q&A |
| [`docs/NT521-PLAN.md`](docs/NT521-PLAN.md) | Plan thực thi: rubric, phân vai, timeline W1–W6, reproduction matrix |
| [`docs/3540250.3549098.pdf`](docs/3540250.3549098.pdf) | Paper gốc (author copy) |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Kết quả tái hiện thực nghiệm (Beam 50, Beam Sweep 1/5/10/50, Top-10/Top-15 CWE, phân tích độ lệch) |
| [`docs/REPORT.md`](docs/REPORT.md) / [`REPORT.pdf`](docs/REPORT.pdf) | Báo cáo viết: bài toán, phương pháp, kết quả tái hiện, bonus leakage, ưu/nhược |
| [`docs/SLIDES.md`](docs/SLIDES.md) / [`SLIDES.pdf`](docs/SLIDES.pdf) | Slide 15 phút (Marp) + speaker notes, bám storyboard A9 |
| [`docs/research/CK57-VulRepair-research.md`](docs/research/CK57-VulRepair-research.md) | Research dossier mới: audit dữ liệu, split mismatch, leakage, hướng bonus |
| [`docs/research/work-plan.md`](docs/research/work-plan.md) | Work plan pipeline 9 phase + Kaggle workflow |

## Phạm vi

- **Bắt buộc (rubric 5đ):** tái hiện eval-only trên checkpoint [`MickyMike/VulRepair`](https://huggingface.co/MickyMike/VulRepair) — beam 50 trên test set 1,706 hàm, đối chiếu %Perfect Prediction với paper (~44%); beam sweep và bảng %PP theo CWE.
- **Điểm cộng (+1đ):** case study CWE-787/CWE-416 trên hàm toy + eval subset CWE.
- **Không bắt buộc:** train lại từ đầu (chỉ khi có GPU ≥8 GB VRAM).

## Kết quả / trạng thái

| Deliverable | Trạng thái |
|---|---|
| Research + plan | ✅ |
| [`kaggle/vulrepair_eval.py`](kaggle/vulrepair_eval.py) + [`eval/merge_results.py`](eval/merge_results.py) | ✅ Đã chạy trên Kaggle T4 ×2 |
| [`run_eval.sh`](run_eval.sh) + [`eval/local_eval.py`](eval/local_eval.py) | ✅ Chạy offline trên máy local (smoke + replay 20 dòng khớp Kaggle) |
| [`docs/RESULTS.md`](docs/RESULTS.md) (nhóm vs paper, lệch số + nguyên nhân) | ✅ Beam 50: **43,73%** (746/1.706) vs 43,67% paper; Beam 1/5/10/50: **30% / 41% / 42% / 44%** |
| [`eval/verify_results.py`](eval/verify_results.py) + [`docs/results/VERIFICATION.md`](docs/results/VERIFICATION.md) | ✅ 45 check PASS (rows, hits, CWE table, bảng Top-15, row 288, duplication) |
| PA-1 case study CWE-787/CWE-416 | ✅ [`docs/results/case_study.md`](docs/results/case_study.md) (beam 50 trên Kaggle T4; local 4 GB fallback beam 10) |
| Bonus dedup / CVE-disjoint | ✅ [`docs/results/bonus_splits.md`](docs/results/bonus_splits.md): full 43,73% → exact-dedup **25,41%**; CVE-disjoint 3,11% |
| Train lại M1 từ đầu | ✅ 30 epoch, T4 ×2, **9,46 h**, best val loss **0,1617**; beam-50 full **50,82%**, exact-dedup **25,85%** |
| RQ4 ablation M3/M7/M10 | ✅ **29,66% / 35,11% / 34,76%** (paper 30/35/1; M10 lệch — xem `docs/RESULTS.md`) |
| Slide 15 phút | ✅ [`docs/SLIDES.md`](docs/SLIDES.md) |
| Video demo backup | ✅ [`docs/demo/demo.mp4`](docs/demo/demo.mp4) (`scripts/demo_walkthrough.sh`) |
| Dry-run 15 phút | ⏳ nhóm tự tập + bấm giờ |

## Demo nhanh

```bash
./demo.sh                       # verify 45 check -> inference smoke 5 dòng (live) -> PA-1 case study
./scripts/demo_walkthrough.sh   # bản có thuyết minh dùng để quay video (~70 s)
```

Script tự dùng `kaggle-output/case-study/case_study_beam50.json` nếu đã tải; nếu chưa, chạy case study local beam 10 vào `/tmp` (không ghi đè báo cáo đã commit).

### Quay lại video demo

```bash
uv tool install asciinema                                   # 2.4
curl -sLo /tmp/agg https://github.com/asciinema/agg/releases/latest/download/agg-x86_64-unknown-linux-gnu && chmod +x /tmp/agg
stty cols 120 rows 36
PAUSE=4 asciinema rec --overwrite -c scripts/demo_walkthrough.sh /tmp/demo.cast
/tmp/agg --font-size 18 --theme monokai /tmp/demo.cast /tmp/demo.gif
ffmpeg -y -i /tmp/demo.gif -movflags +faststart -pix_fmt yuv420p \
  -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" -c:v libx264 -crf 23 docs/demo/demo.mp4
```

## Chạy eval trên Kaggle (GPU T4)

Kernel [`kaggle/vulrepair_eval.py`](kaggle/vulrepair_eval.py) tự dựng đúng stack pinned của paper (Python 3.9, torch 1.10.2+cu113, transformers 4.19.1) bằng `uv`, tải checkpoint + test split về `/root`, chạy 1,706 hàm theo shard (beam 50, 2 GPU song song), merge và so từng dòng với raw predictions của paper.

```bash
# 1 lần: cài CLI + token (Kaggle → Settings → API → Create New Token)
pip install kaggle
ls ~/.kaggle/access_token

# Push + theo dõi + tải kết quả
kaggle kernels push   -p kaggle --accelerator NvidiaTeslaT4
kaggle kernels status tdwuyn/vulrepair-eval
kaggle kernels logs   tdwuyn/vulrepair-eval
kaggle kernels output tdwuyn/vulrepair-eval -p kaggle-output
```

Kết quả trong `kaggle-output/`:

| File | Nội dung |
|---|---|
| `vulrepair_predictions_beam50.csv` | 1,706 dòng: `row, raw_predictions, correctly_predicted, cwe_id, cve_id, source, target` |
| `results_beam50.md` | %PP của nhóm vs paper, Top-10 CWE, độ khớp từng dòng |
| `run_meta.json` | thời gian từng shard, agreement, cấu hình |

Đổi beam: sửa `BEAMS` ở đầu kernel (1/5/10/50). Raw predictions của paper xếp thứ tự khác `test.csv` → kernel align theo `(source, target)` và báo `prediction_string_agreement`; smoke test 5 dòng cho kết quả khớp 100%.

Merge thủ công (khi tải shard từ nhiều version/nhiều kernel):

```bash
python eval/merge_results.py \
  --preds kaggle-output/preds kaggle-output-shard2/preds \
  --test test.csv --paper vulrepair_raw_preds_for_cve_fixes_test.csv \
  --beams 50 --out docs/results
```

`--allow-partial` cho phép merge khi còn thiếu shard (chỉ để kiểm tra giữa chừng).

## Chạy offline trên máy local

`run_eval.sh` dựng venv Python 3.9 pinned bằng `uv`, tải checkpoint + test split **một lần** vào `.eval/`, rồi chạy upstream `vulrepair_main.py` với dataset giả lập từ CSV. Shard được lưu theo `beam<B>_<start>_<end>.csv` nên có thể resume.

```bash
./run_eval.sh --limit 5 --beams 1     # smoke, ~20s
./run_eval.sh --limit 20 --beams 5    # replay 20 dòng, ~1 phút
./run_eval.sh                          # full 1.706 dòng, beam 50
./run_eval.sh --device cpu --beams 1 --limit 5
```

- Full beam 50 cần **≥8 GB VRAM** (yêu cầu của repo gốc). Máy 4 GB (GTX 1650) chạy được beam ≤5 trên hàm dài; beam 50 OOM — dùng `--device cpu` (chậm), `--beams 5`, hoặc `--force-low-vram` để thử. Script dừng sớm với gợi ý nếu VRAM <8 GB và beam >5.
- Lần đầu cần mạng để tải checkpoint (851 MB) + `test.csv`; các lần sau chạy offline (`TRANSFORMERS_OFFLINE=1`, `HF_HUB_OFFLINE=1`).
- Chỉ dùng `test.csv` từ HF. `data/fine_tune_data/test.csv` trong repo upstream là split khác (chỉ 516 CVE trùng), không đối chiếu được paper; script kiểm tra và từ chối nếu sai.

## Kiểm chứng kết quả

```bash
python eval/verify_results.py --out docs/results/VERIFICATION.md
```

Script kiểm tra 1.706 dòng liên tục, hit count từng beam, bảng CWE khớp `results_beam*.md`, bảng Top-15 theo beam trong `docs/RESULTS.md`, row 288, 9 dòng target chỉ có whitespace (8 dòng dự đoán rỗng được tính đúng), và duplication của test split. Kết quả hiện tại: **45/45 check PASS**.

## PA-1 case study (CWE-787 / CWE-416)

```bash
.eval/venv39/bin/python eval/case_study.py --beams 50
```

Sinh patch cho 5 hàm toy ngoài dataset (3× CWE-787, 2× CWE-416), lưu top-5 ứng viên mỗi hàm vào [`docs/results/case_study.md`](docs/results/case_study.md) (top-10 trong `case_study_raw.json`) kèm bảng đối chiếu CWE subset. Bản chính thức chạy **beam 50 trên Kaggle T4**: 0/5 exact match nhưng **2/5 top-1 đúng ngữ nghĩa** — minh họa hạn chế của exact-match. Local GPU 4 GB tự hạ xuống beam 10 nếu chạy lại.

### Chạy beam 50 trên Kaggle T4

```bash
kaggle kernels push -p kaggle/case-study
kaggle kernels status tdwuyn/vulrepair-case-study-beam50
kaggle kernels output tdwuyn/vulrepair-case-study-beam50 -p kaggle-output/case-study
.eval/venv39/bin/python eval/case_study.py \
  --from-json kaggle-output/case-study/case_study_beam50.json
```

Kernel [`kaggle/case-study/case_study_beam50.py`](kaggle/case-study/case_study_beam50.py) tự dựng pinned stack, tải checkpoint và chạy 5 hàm toy với beam 50 trên T4 16 GB; `--from-json` dựng lại báo cáo đầy đủ (kèm bảng CWE subset + ví dụ thật) từ JSON tải về.

## Nguồn

- Code: <https://github.com/awsm-research/VulRepair>
- Checkpoint: <https://huggingface.co/MickyMike/VulRepair>
- Dataset: <https://huggingface.co/datasets/MickyMike/cvefixes_bigvul>
- Artifact: <https://doi.org/10.5281/zenodo.7080271>
