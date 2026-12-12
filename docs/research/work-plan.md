# CK57 — Work Plan: Pipeline tái hiện VulRepair từ đầu đến cuối

**Mục tiêu:** đạt tối đa rubric đồ án (1 + 3 + 5 + 1 điểm), với mốc bắt buộc là tái hiện RQ1 (44%) và có phân tích ưu/nhược dựa trên số liệu tự đo.

**Nguyên tắc:** luôn có artifact chạy được sớm; không dồn toàn bộ rủi ro vào bước train; mọi con số phải có log/CSV/commit hash.

**Tài liệu liên quan:** [`CK57-VulRepair-research.md`](CK57-VulRepair-research.md) (facts & nguồn), [`../../AGENTS.md`](../../AGENTS.md) (hướng dẫn agent).

---

## 0. Pipeline tổng quan

```mermaid
flowchart LR
    P0["P0<br/>Kickoff & assets"] --> P1["P1<br/>Env + repo + data audit"]
    P1 --> P2["P2<br/>Inference reproduction<br/>(RQ1: 44%)"]
    P2 --> P3["P3<br/>Training reproduction<br/>(Kaggle)"]
    P2 --> P4["P4<br/>Ablations<br/>(released checkpoints)"]
    P3 --> P4
    P4 --> P5["P5<br/>Analysis & pros/cons"]
    P5 --> P6["P6<br/>Bonus<br/>(dedup / CVE-disjoint)"]
    P6 --> P7["P7<br/>Demo CLI/UI"]
    P7 --> P8["P8<br/>Slides + report + rehearsal"]
    P8 --> P9["P9<br/>Presentation + cleanup"]
```

**Đường găng (critical path):** P1 → P2 → P3 → P4 → P5 → P8. P6/P7 có thể chạy song song với P3/P4 nếu phân công tốt.

---

## 1. Mốc bàn giao & tiêu chí thành công

| Mốc | Khi nào | Điều kiện đạt | Bằng chứng |
|---|---|---|---|
| M0 — Repo & môi trường sẵn sàng | Cuối ngày 2 | `python -c "import torch, transformers"` OK; model released load được | log setup + `pip freeze` |
| M1 — Data audit | Cuối ngày 3 | Tái tạo bảng 4.3 trong research doc | `artifacts/data-audit/report.md` + CSV |
| M2 — Inference RQ1 | Cuối tuần 1 | %PP ∈ [42%, 46%] với beam 50; có beam curve | log + CSV + bảng |
| M3 — Train xong | Cuối tuần 2 | Checkpoint tự train + test %PP; có loss curve | checkpoint + log + bảng |
| M4 — Ablation | Cuối tuần 3 | Ít nhất M3 hoặc M7; có delta so paper | bảng RQ1/RQ4 |
| M5 — Analysis | Cuối tuần 3 | 3–5 figure/table + 1 trang ưu/nhược | `artifacts/analysis/` |
| M6 — Bonus | Cuối tuần 4 | Dedup + CVE-disjoint có số liệu | `artifacts/bonus/` |
| M7 — Demo | Cuối tuần 5 | Chạy được 3 sample + backup video | `demo/` + video |
| M8 — Slides/report | Trước buổi báo cáo 3 ngày | 15 phút, khớp rubric, tập dượt 2 lần | PDF + script |
| M9 — Báo cáo | Theo lịch lớp | Không quá giờ; Q&A trả lời được | — |

---

## 2. Phân công vai trò

Giả định nhóm 4–5 người. Nếu ít hơn, gộp vai trò.

| Vai trò | Trách nhiệm chính | Deliverable |
|---|---|---|
| **Lead / PM** | Chốt scope, timeline, rubric; điều phối; review số liệu; viết báo cáo | Kế hoạch, report, slide tổng |
| **Paper lead** | Hiểu paper, kiến trúc, RQ; viết phần method; Q&A prep | Slide method + glossary |
| **Data/Eval engineer** | Data audit, split, leakage, evaluation script, beam curve | `scripts/audit_data.py`, `scripts/evaluate.py` |
| **MLOps/Training** | Kaggle kernel, train, checkpoint, versioning, reproducibility | checkpoint + log + kernel metadata |
| **Analysis/Bonus** | Per-CWE, length, complexity, error analysis, dedup/CVE-disjoint | figure/table + bonus report |
| **Demo/Slides** | CLI/UI demo, slide design, rehearsal, backup video | `demo/`, slide PDF, video |

**Quy tắc phối hợp:**

- Mỗi artifact có owner và ngày tạo.
- Không ai sửa số liệu của người khác mà không ghi changelog.
- Mọi bảng số phải có script tái tạo.
- Trước khi báo cáo, Lead review toàn bộ số.

---

## 3. Chi tiết từng phase

### P0 — Kickoff & asset lock (0,5 ngày)

**Việc làm:**

1. Đọc research doc mục 0–5; thống nhất scope tối thiểu (RQ1 + RQ4).
2. Tạo repo structure:
   ```text
   upstream/         # clone VulRepair (không commit)
   scripts/          # script của nhóm
   artifacts/        # output (không commit)
   demo/
   kaggle/
   docs/research/
   ```
3. Tạo `.gitignore` cho `upstream/`, `artifacts/`, `.venv/`, `*.bin`, `*.log`.
4. Bookmark tất cả link trong research doc mục 13.
5. Tạo kênh liên lạc + bảng task (GitHub Projects/Notion/Sheets).

**DoD:** repo structure tồn tại; scope được chốt bằng văn bản; mỗi người biết vai trò.

**Rủi ro:** scope quá rộng (cố train cả 10 model). **Xử lý:** chỉ M1 + 1 ablation; các model khác dùng checkpoint có sẵn.

---

### P1 — Environment, repo, data audit (1–2 ngày)

**P1.1. Clone & ghi commit**

```bash
cd /home/dwyn/Documents/proj/pwn-proj
mkdir -p upstream
git clone https://github.com/awsm-research/VulRepair.git upstream/VulRepair
cd upstream/VulRepair
git rev-parse HEAD | tee ../../artifacts/repo-commit.txt
```

**P1.2. Tạo môi trường**

```bash
cd /home/dwyn/Documents/proj/pwn-proj
uv python install 3.10
uv venv --python 3.10 .venv
source .venv/bin/activate
# Chọn 1 trong 2:
pip install -r upstream/VulRepair/requirements.txt   # exact stack
# hoặc
pip install "torch>=2.1" transformers datasets pandas scikit-learn tqdm tensorboard
```

Ghi lại:
```bash
python -V | tee artifacts/env.txt
pip freeze | tee -a artifacts/env.txt
nvidia-smi | tee -a artifacts/env.txt
```

**P1.3. Data audit**

Tải 4 CSV (repo) + HF test/train. Chạy script audit (xem research doc mục 14.3) và tạo:

- `artifacts/data-audit/summary.md`
- `artifacts/data-audit/splits.csv`
- `artifacts/data-audit/leakage.csv`
- `artifacts/data-audit/checksums.txt`

**Các số phải khớp:**

| Số | Kỳ vọng |
|---|---:|
| whole rows | 8.482 |
| unique pairs | 6.004 |
| duplicate rows | 2.478 |
| repo test leaked | 678 / 1.706 (39,7%) |
| HF test leaked | 797 / 1.706 (46,7%) |
| repo test ∩ HF test | 477 |
| HF test rows | 1.706 |

**P1.4. Xác nhận test set của M1**

- Đọc `vulrepair_main.py`: `datasets.load_dataset(..., split="test")`.
- So multiset `(source,target)` của HF test với raw predictions chính thức → phải khớp.
- Ghi kết luận vào `artifacts/data-audit/test-set-identity.md`.

**DoD:** môi trường import OK; audit tái tạo đúng bảng; có kết luận dùng HF test cho M1.

**Rủi ro:** Python 3.14 local. **Xử lý:** luôn dùng `.venv` Python 3.10; không dùng `python3` hệ thống.

---

### P2 — Inference reproduction (2–3 ngày)

Đây là **mốc quan trọng nhất**. Làm trước khi train.

**P2.1. Chạy 1 sample (smoke)**

```bash
cd upstream/VulRepair/M1_VulRepair_PL-NL
mkdir -p raw_predictions
python - <<'PY'
# load tokenizer/model, chọn 1 dòng test, generate beam 5
# mục tiêu: xác nhận model load + generate + decode
PY
```

**P2.2. Chạy full test, beam 50**

```bash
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

**Kỳ vọng:** `Test Accuracy: 0.4367`; 1.706 dòng; 745 correct.

**P2.3. Beam curve**

Chạy lại với `--num_beams=1,2,3,4,5,10,50`. Lưu mỗi lần vào `artifacts/inference/beam-<k>/`.

**P2.4. Đối chiếu raw predictions chính thức**

- Đếm `correctly_predicted` = 745.
- Không so chuỗi thô; nếu so, bỏ whitespace và ghi rõ.
- Ghi nhận xét: 320/745 khớp thô, 741/745 khớp sau khi bỏ whitespace.

**DoD:** bảng:

| Beam | Paper | Self-run | Delta |
|---|---:|---:|---:|
| 1 | 30% | ? | ? |
| 5 | 41% | ? | ? |
| 50 | 44% | ? | ? |

**Rủi ro:**

- OOM local → chạy trên Kaggle hoặc beam nhỏ.
- Lệch test set → kiểm tra loader.
- Lệch tokenizer → kiểm tra added tokens, `resize_token_embeddings`.
- Lệch version → thử exact stack.

**Nếu không chạy được full local:** đẩy Kaggle kernel inference-only; 2–4 h.

---

### P3 — Training reproduction (3–5 ngày, chạy nền)

**Mục tiêu:** có checkpoint tự train và test %PP; không nhất thiết đúng 44% tuyệt đối, nhưng phải giải thích được delta.

**P3.1. Chuẩn bị Kaggle kernel**

Tạo `kaggle/vulrepair_train/`:

`kernel-metadata.json`:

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

`train.py` (khung):

```python
# 1. clone repo (hoặc copy code vào kernel)
# 2. pip install -r requirements.txt (exact stack) hoặc modern stack
# 3. chạy vulrepair_main.py --do_train với batch 4, epochs 40, early stopping
# 4. lưu checkpoint-best-loss + log vào /kaggle/working
```

**P3.2. Train**

- Batch 4, lr 2e-5, seed 123456, encoder 512, decoder 256.
- Ưu tiên **early stopping patience 10–15**; nếu đủ giờ, chạy 75 epoch.
- Lưu:
  - `saved_models/checkpoint-best-loss/model.bin`
  - `train.log`
  - `loss-curve.png`
  - `env.txt`

**P3.3. Test checkpoint**

Trong cùng kernel hoặc kernel inference riêng:

```bash
python vulrepair_main.py \
  --output_dir=./saved_models \
  --model_name=model.bin \
  --tokenizer_name=Salesforce/codet5-base \
  --model_name_or_path=Salesforce/codet5-base \
  --do_test \
  --encoder_block_size 512 \
  --decoder_block_size 256 \
  --num_beams=50 \
  --eval_batch_size 1
```

**P3.4. So sánh & chẩn đoán**

| Nếu %PP | Chẩn đoán | Hành động |
|---|---|---|
| 42–46% | Tốt | Ghi nhận, tiếp tục |
| 35–42% | Lệch vừa | Kiểm tra checkpoint epoch, split, version; chạy thêm epoch |
| <35% | Lệch lớn | Xem issue #4; thử exact stack; kiểm tra data loader; có thể retrain với seed khác |
| >46% | Nghi ngờ leakage/overlap | Kiểm tra test set, đảm bảo không dùng test trong train |

**P3.5. Lưu trữ checkpoint**

- Download output: `kaggle kernels output tdwuyn/vulrepair-ck57-train -p artifacts/training/`.
- Upload checkpoint thành Kaggle Dataset private để dùng lại:
  ```bash
  kaggle datasets create -p artifacts/training/dataset --dir-mode zip
  ```
- Không commit checkpoint vào git.

**DoD:** checkpoint + log + test %PP + bảng so sánh paper.

**Rủi ro:** 12 h session. **Xử lý:** early stop; checkpoint mỗi epoch; chia session; dùng 2 GPU nếu patch được.

---

### P4 — Ablations (2–3 ngày)

**Ưu tiên inference-only** với checkpoint có sẵn (Google Drive):

| Model | Kỳ vọng | Script |
|---|---:|---|
| M2 CodeBERT | 31% | `M2_CodeBERT_PL-NL/codebert_main.py` |
| M3 (no pretrain + BPE) | 30% | `M3_T5_no_pretrain_subword/t5_no_pretraining_main.py` |
| M7 (word-level) | 35% | `M7_CodeT5_word_level/codet5_wordlevel_main.py` |
| M10 (no pretrain + word) | 1% | `M10_T5_no_pretrain_word_level/t5_no_pretraining_wordlevel_main.py` |

**Quy trình mỗi model:**

1. Đọc README của folder.
2. `gdown` checkpoint vào `saved_models/checkpoint-best-loss/model.bin`.
3. Chạy đúng lệnh test.
4. Lưu log + %PP.

**Nếu checkpoint không tải được:**

- Chỉ train M3/M7 nếu còn quota; nếu không, ghi rõ “không tái hiện được do checkpoint không truy cập”.
- Không bịa số.

**DoD:** bảng RQ1/RQ4:

| Model | Paper | Self-run | Delta | Ghi chú |
|---|---:|---:|---:|---|
| M1 | 44% | ? | ? | |
| M2 | 31% | ? | ? | |
| M3 | 30% | ? | ? | |
| M7 | 35% | ? | ? | |

---

### P5 — Analysis & pros/cons (2 ngày)

**Bắt buộc:**

1. **Per-CWE:** top 10 CWE + rare CWE; so với Table 2 paper.
2. **Length:** %PP theo function length (<100, 101–200, …, 500+) và repair length.
3. **Complexity:** %PP theo CC range (0–10, 11–20, …, >40).
4. **OOV:** bao nhiêu test có token mới; %PP trên nhóm OOV.
5. **Error analysis:** 20–30 mẫu sai, phân loại:
   - truncation >512
   - rare CWE
   - multi-line/large patch
   - token mới/identifier mới
   - syntax/format
   - ground truth nhiễu
6. **Ưu/nhược:**
   - Ưu: pretraining + BPE + T5; cải thiện rõ so baseline; sinh được token mới.
   - Nhược: exact match; leakage; 512 window; rare CWE; cost beam 50; không có test case; phụ thuộc dữ liệu.
7. **So sánh baseline** nếu có số.

**Output:**

- `artifacts/analysis/per-cwe.csv`
- `artifacts/analysis/length.csv`
- `artifacts/analysis/complexity.csv`
- `artifacts/analysis/oov.md`
- `artifacts/analysis/error-taxonomy.md`
- `artifacts/analysis/figures/` (3–5 figure)

**DoD:** mỗi nhận xét có số liệu/dẫn chứng; không có câu “theo paper” mà không có self-run.

---

### P6 — Bonus (2–4 ngày)

**Chọn tối thiểu 2 hướng:**

#### A. Dedup evaluation (khuyến nghị)

1. Load train/test HF.
2. `train_pairs = {(source,target)}`.
3. `clean_test = [r for r in test if (r.source,r.target) not in train_pairs]`.
4. Chạy inference trên `clean_test` (hoặc lọc kết quả có sẵn).
5. Tính %PP; so với 44%.

**Kỳ vọng:** giảm mạnh (theo ACSAC 2024, ~9–13% tùy cách dedup). Nếu số của nhóm khác, giải thích cách dedup.

#### B. CVE/project-disjoint evaluation

1. Lấy `cve_id` train/test.
2. Giữ test sample có `cve_id` không xuất hiện trong train.
3. Đánh giá %PP.
4. Làm tương tự với project (tách từ `project_and_commit_id`).

#### C. Demo + error taxonomy

- CLI/UI; 3 sample; backup video.
- Có thể kết hợp A/B.

**Output:**

- `artifacts/bonus/dedup.md`
- `artifacts/bonus/cve-disjoint.md`
- `artifacts/bonus/summary.md`

**DoD:** có bảng trước/sau, kết luận, liên hệ rubric “thực nghiệm bổ sung trên kịch bản/dữ liệu mới”.

---

### P7 — Demo (2 ngày)

**Demo tối thiểu (CLI):**

```bash
python demo/demo.py \
  --model MickyMike/VulRepair \
  --input demo/samples/cve-2016-9533.txt \
  --cwe CWE-787 \
  --beams 5
```

**Output:**

```text
Input: ...
Candidate 1: <S2SV_ModStart> ... 
Ground truth: <S2SV_ModStart> ...
Match: YES/NO
```

**Yêu cầu:**

- Chạy được trên máy local (GPU 4 GB) với beam 5; hoặc CPU (chấp nhận chậm).
- Có 3 sample: đúng, sai, ngoài dataset.
- Có backup video quay màn hình.
- Không phụ thuộc Internet khi demo (cache model local).

**DoD:** demo chạy 3 lần liên tiếp không lỗi; video backup; thời lượng demo ≤4 phút.

---

### P8 — Slides, report, rehearsal (3–4 ngày)

**Slide 15 phút (theo rubric):**

1. Motivation & problem (2 phút).
2. Method: BPE, CodeT5, T5, beam (3 phút).
3. Data & results paper (2 phút).
4. Demo (2 phút).
5. Self-run results + pros/cons + leakage (4 phút).
6. Conclusion & future work (2 phút).

**Report (nếu yêu cầu):**

- Abstract, Introduction, Related Work, Method, Dataset, Experiments, Results, Discussion/Threats, Conclusion, References.
- Tái sử dụng research doc, nhưng viết lại theo văn phong báo cáo.
- Đính kèm link artifact/commit.

**Rehearsal:**

- 2 lần bấm giờ; lần 1 được quá 1–2 phút, lần 2 phải ≤15 phút.
- Phân công người nói; Q&A ai trả lời mảng nào.
- Chuẩn bị backup: PDF slide, video demo, notebook đã chạy, checkpoint.

**DoD:** slide PDF + script nói + video + Q&A sheet.

---

### P9 — Presentation & cleanup (1 ngày)

- Trình bày đúng 15 phút + 5 phút Q&A.
- Ghi lại câu hỏi & câu trả lời để cải thiện.
- Dọn dẹp:
  - Xóa file tạm, checkpoint không cần.
  - Giữ artifact + script + log.
  - Cập nhật `AGENTS.md` nếu quy trình thay đổi.
  - Không commit dữ liệu/checkpoint lớn.

---

## 4. Lịch 6 tuần (gợi ý, chỉnh theo deadline chính thức)

| Tuần | Ngày (gợi ý) | Việc chính | Mốc |
|---|---|---|---|
| W1 | 10–16/11/2026 | P0, P1, P2 | M0, M1, M2 |
| W2 | 17–23/11/2026 | P3 train + test | M3 |
| W3 | 24–30/11/2026 | P4 ablation, P5 analysis | M4, M5 |
| W4 | 01–07/12/2026 | P6 bonus, bắt đầu P7 demo | M6 |
| W5 | 08–14/12/2026 | P7 demo, P8 slide/report | M7 |
| W6 | 15–21/12/2026 | P8 rehearsal, buffer, P9 | M8 |
| — | Theo lịch lớp | Báo cáo | M9 |

**Buffer:** nếu P3 lệch hoặc Kaggle hết quota, dùng W4–W5 để xử lý; không dồn vào tuần cuối.

---

## 5. Kaggle workflow chi tiết

### 5.1. Chuẩn bị

- Đăng nhập Kaggle, xác thực phone để bật GPU/Internet.
- `~/.kaggle/access_token` đã có (user `tdwuyn`).
- Kiểm tra:
  ```bash
  kaggle datasets list -m | head
  ```

### 5.2. Cấu trúc kernel

```text
kaggle/vulrepair_train/
├── kernel-metadata.json
└── train.py
```

### 5.3. Push & chạy nền

```bash
kaggle kernels push -p kaggle/vulrepair_train
kaggle kernels status tdwuyn/vulrepair-ck57-train
```

- `enable_gpu: true` → T4 x2.
- `enable_internet: true` → clone/pip/HF.
- `is_private: true` → không public code/dữ liệu.
- Session tối đa 12 h; nên chia nhỏ.

### 5.4. Lấy output

```bash
kaggle kernels output tdwuyn/vulrepair-ck57-train -p artifacts/training/
```

- Output nằm trong `/kaggle/working`; chỉ file trong đó được lưu.
- Giới hạn ~20 GB; chỉ giữ checkpoint tốt nhất + log.

### 5.5. Resume / checkpoint

Script gốc chỉ lưu `checkpoint-best-loss`; không resume optimizer. Nếu cần:

- Patch `train()` để lưu `optimizer.state_dict()`, `scheduler.state_dict()`, `epoch`, `best_loss`.
- Hoặc chấp nhận train lại từ đầu trong session mới (với early stopping ~35 epoch, chấp nhận được).

### 5.6. Dùng checkpoint ở kernel khác

Cách 1: upload thành Kaggle Dataset:

```bash
mkdir -p artifacts/training/dataset
cp artifacts/training/checkpoint-best-loss/model.bin artifacts/training/dataset/
cat > artifacts/training/dataset/dataset-metadata.json <<'JSON'
{
  "title": "vulrepair-ck57-checkpoint",
  "id": "tdwuyn/vulrepair-ck57-checkpoint",
  "licenses": [{"name": "unknown"}]
}
JSON
kaggle datasets create -p artifacts/training/dataset
```

Cách 2: để `dataset_sources: ["tdwuyn/vulrepair-ck57-checkpoint"]` trong metadata kernel inference.

### 5.7. Quota

- 30 h/tuần; theo dõi sau mỗi session.
- Ưu tiên: train (5–7 h) > inference (2–4 h) > ablation (2–4 h/model).
- Không dùng GPU cho việc đọc data/viết slide.

---

## 6. Artifact layout & quy ước

```text
artifacts/
├── repo-commit.txt
├── env.txt
├── data-audit/
│   ├── summary.md
│   ├── splits.csv
│   ├── leakage.csv
│   └── checksums.txt
├── inference/
│   ├── beam-1/
│   ├── beam-5/
│   ├── beam-50/
│   └── summary.md
├── training/
│   ├── checkpoint-best-loss/model.bin
│   ├── train.log
│   ├── loss-curve.png
│   └── test-result.md
├── ablations/
│   ├── M2/
│   ├── M3/
│   └── M7/
├── analysis/
│   ├── per-cwe.csv
│   ├── length.csv
│   ├── complexity.csv
│   ├── oov.md
│   ├── error-taxonomy.md
│   └── figures/
└── bonus/
    ├── dedup.md
    ├── cve-disjoint.md
    └── summary.md
```

**Quy ước tên file:** `<phase>-<model>-<beam>-<date>.log`; mọi bảng có cột `paper`, `self_run`, `delta`.

---

## 7. Risk register

| Rủi ro | Xác suất | Ảnh hưởng | Trigger | Mitigation | Owner |
|---|---|---|---|---|---|
| Retrain lệch 44% | Cao | Cao | %PP < 40% | Dùng released model cho RQ1; train chỉ là phần bổ sung; phân tích delta | MLOps |
| Kaggle hết quota | Trung bình | Cao | status báo quota | Ưu tiên inference; early stop; xin thêm quota/Colab fallback | MLOps |
| Session 12 h không đủ | Trung bình | Trung bình | log gần 12 h | Early stop 35 epoch; checkpoint; chia session | MLOps |
| Checkpoint Google Drive lỗi | Trung bình | Trung bình | gdown fail | Tải sớm; mirror; chỉ dùng M1/M3 | Data |
| Local OOM | Cao | Thấp | CUDA OOM | beam nhỏ; CPU; Kaggle | Data |
| Split mismatch | Cao | Cao | %PP lạ | Dùng HF test cho M1; ghi rõ | Data |
| Leakage bị bỏ qua | Cao | Cao | báo cáo chỉ 44% | Bắt buộc mục dedup/CVE-disjoint | Analysis |
| Demo lỗi khi báo cáo | Trung bình | Cao | demo fail | Video backup; cache model; test 3 lần | Demo |
| Quá giờ thuyết trình | Trung bình | Trung bình | rehearsal >15' | Cắt phần method/related work; tập 2 lần | Lead |
| Thành viên vắng | Thấp | Cao | — | Phân công backup; tài liệu hóa | Lead |

---

## 8. Mapping rubric → artifact

| Tiêu chí | Điểm | Artifact/Slide |
|---|---:|---|
| Hiểu bối cảnh, vấn đề, thuyết trình | 1 | Slide 1–3; motivation; số CVE/năm; workflow analyst |
| Phương pháp – kỹ thuật | 3 | Slide 4–7; sơ đồ kiến trúc; giải thích BPE/CodeT5/T5/beam; ablation |
| Tái hiện + ưu/nhược | 5 | `artifacts/inference/`, `artifacts/training/`, `artifacts/ablations/`, `artifacts/analysis/`; slide 8–12 |
| Bonus | 1 | `artifacts/bonus/`; slide 13 |
| Demo | — | `demo/`; video backup |

---

## 9. Checklist trước khi báo cáo

### Kỹ thuật

- [ ] Repo commit hash được ghi.
- [ ] Môi trường + version được ghi.
- [ ] Data audit tái tạo được.
- [ ] Inference beam 50 có kết quả + log.
- [ ] Train có checkpoint + test %PP.
- [ ] Ít nhất 1 ablation.
- [ ] Analysis có 3–5 figure/table.
- [ ] Bonus có số liệu trước/sau.
- [ ] Demo chạy 3 lần OK + video.
- [ ] Slide ≤15 phút.

### Nội dung

- [ ] Giải thích được vì sao 44% ≠ năng lực thực tế.
- [ ] Giải thích được BPE/pretraining/T5 đóng góp gì.
- [ ] Nêu được 3 hạn chế + 3 hướng phát triển.
- [ ] Có so sánh baseline.
- [ ] Có bài học rút ra.

### Q&A

- [ ] Ai trả lời phần method?
- [ ] Ai trả lời phần data/leakage?
- [ ] Ai trả lời phần training/GPU?
- [ ] Ai trả lời phần demo?
- [ ] Có slide backup cho câu hỏi khó?

---

## 10. Việc tiếp theo ngay sau khi đọc plan

1. Chốt ngày báo cáo chính thức + đếm ngược số tuần.
2. Tạo repo structure + `.gitignore`.
3. Clone repo, ghi commit hash.
4. Tạo `.venv` Python 3.10, cài dependencies.
5. Chạy data audit, đối chiếu bảng mục 4.3.
6. Chạy inference 1 sample; sau đó full beam 50.
7. Chỉ khi inference xong mới bắt đầu train Kaggle.

**Không làm ngay:** train 75 epoch, train cả 10 model, viết slide khi chưa có số.

---

## 11. Execution log (2026-12-03)

- **Bonus dedup/CVE-disjoint:** done, CPU-only. Results in `docs/results/bonus_splits.md`:
  full 43,73% → exact-dedup **25,41%**; leaked rows 64,62% vs clean 25,41%; CVE-disjoint 3,11%.
- **Training smoke:** 1 epoch on Kaggle T4 x2 = **1.160,7 s (19,35 phút/epoch)**, best val loss 0,3024,
  checkpoint 892 MB. Full 30 epochs estimated ~9,7 h.
- **Kaggle queue workaround:** script kernels were stuck in `KernelWorkerStatus.QUEUED`; notebook kernels
  (`kaggle/vulrepair_train_notebook`, `kaggle/vulrepair_ablation_notebook`) start normally.
- **RQ4 ablation:** M3/M7/M10 checkpoints downloaded locally (Google Drive blocked on Kaggle IP), uploaded
  as private dataset `tdwuyn/vulrepair-ck57-ablation-ckpts`; notebook kernel running sharded beam-50 eval.
- **Training:** notebook kernel queued behind the active GPU session; will start automatically.
- Check status with `./scripts/kaggle_status.sh`; download outputs with `--download`.

## 12. Execution log (2026-12-10)

- **Training:** done — 30 epoch, Kaggle T4 x2, 9,46 h, best val loss 0,1617; beam-50 HF test 867/1.706 = 50,82%,
  exact-dedup 235/909 = 25,85% (`docs/RESULTS.md` §8).
- **RQ4 ablation:** done — M3 29,66%, M7 35,11%, M10 34,76% (paper 30/35/1; `docs/RESULTS.md` §9).
- **Length analysis:** `eval/length_analysis.py` — 767/1.706 hàm > 512 token, %PP 29,2% vs 55,6%.
- **Presentation:** slide 21 trang + PDF (thêm 11C error analysis), video demo backup `docs/demo/demo.mp4`; còn dry-run 15 phút.
