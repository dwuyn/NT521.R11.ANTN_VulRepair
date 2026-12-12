# Kết quả tái hiện — VulRepair (M1)

> Tái hiện thí nghiệm của đồ án **NT521.R11.ANTN — CK57 VulRepair** (ESEC/FSE '22) bằng Kaggle CLI trên GPU Tesla T4 ×2.
> Số liệu dưới đây được kiểm chứng tự động bởi `eval/verify_results.py` — xem [`results/VERIFICATION.md`](results/VERIFICATION.md) (45/45 check PASS).

## 1. Môi trường thực thi

| Hạng mục | Giá trị |
|---|---|
| Nền tảng | Kaggle Kernels (`kaggle kernels push --accelerator NvidiaTeslaT4`) |
| GPU | 2 × NVIDIA Tesla T4 (15.360 MiB VRAM / GPU), Driver 580.178.04 |
| Python | 3.9.25 (dựng cô lập bằng `uv venv --python 3.9`) |
| PyTorch | `1.10.2+cu113` |
| Transformers / Tokenizers | `4.19.1` / `0.11.6` |
| Datasets / HuggingFace Hub | `2.0.0` / `0.8.1` |
| Checkpoint | `MickyMike/VulRepair` (CodeT5-base 220M fine-tuned) |
| Test split | `MickyMike/cvefixes_bigvul` (`test.csv`, 1.706 cặp hàm C) |
| Upstream code | `awsm-research/VulRepair` @ `dd5fc24` (2025-05-13, HEAD tại thời điểm chạy) |
| Tham số decode | `encoder_block_size=512`, `decoder_block_size=256`, `eval_batch_size=1`, `seed=42` |

## 2. Thí nghiệm chính — Perfect Prediction (Beam 50, RQ1)

| Chỉ số | Kết quả nhóm (T4) | Paper / Raw Preds (RTX 3090) | Độ lệch ($\Delta$) |
|---|---|---|---|
| **Số hàm sửa đúng / Tổng** | **746 / 1.706** | **745 / 1.706** | **+1 hàm** |
| **% Perfect Prediction (%PP)** | **43,73%** (`0.4373`) | **43,67%** (`0.4367`, làm tròn 44%) | **+0,06 điểm %** |
| Khớp nhãn đúng/sai từng dòng (1.706 dòng) | **99,94%** (1.705 / 1.706) | — | 1 dòng lệch |
| Khớp chuỗi dự đoán `raw_predictions` | **98,94%** (1.688 / 1.706) | — | 18 dòng khác chuỗi top-1 |

### Phân tích độ lệch (1 dòng lật nhãn)
- **Dòng lệch duy nhất:** `row=288` (`CWE-400`, `CVE-2011-2918`, hàm `handle_unaligned_access`).
  - Ground truth: `<S2SV_ModStart> , 1 , <S2SV_ModEnd> regs , address`
  - Nhóm (T4): tìm thấy đúng bản vá trong top-50 beam (`correctly_predicted = 1`).
  - Paper (RTX 3090): không lọt top-50 (`correctly_predicted = 0`, top-1 là `<S2SV_ModStart> PERF_COUNT_SW_ALIGNMENT_FAULTS, 1 <S2SV_ModEnd>, regs,`).
- **17 dòng còn lại trong 18 dòng khác chuỗi:** đều có `correctly_predicted = 0` ở cả hai bên (chỉ khác thứ tự xếp hạng ứng viên top-1 khi cả 50 beam đều sai). Không có dòng nào paper đúng mà nhóm sai (`ours=0, paper=1` bằng `0`).
- **Nguyên nhân kỹ thuật:** Phép nhân ma trận FP32 trên kiến trúc Turing (Tesla T4, `sm_75`) và Ampere (RTX 3090, `sm_86`) có thứ tự cộng dồn dấu chấm động khác nhau trong cuBLAS, tạo sai số cỡ $10^{-7}$ ở log-probability. Với các bản vá rất ngắn có nhiều ứng viên điểm sát nhau (near-tie) ở ranh giới beam thứ 50, thứ tự cắt beam thay đổi 1 vị trí.

> **Extension — self-trained M1:** beam-50 **867/1.706 = 50,82%**, nhưng exact-dedup chỉ **235/909 = 25,85%**; 72,9% số hit nằm ở cặp test trùng train. Headline cao hơn paper do leakage/overfit, không phải cải thiện thực chất. Chi tiết §8.

## 3. Khảo sát kích thước Beam (Beam Sweep — tái hiện Figure 8, Discussion 6.5)

| Beam Width ($\beta$) | Số hàm đúng (Nhóm) | %PP Nhóm (chính xác) | %PP Nhóm (làm tròn) | %PP Paper (Figure 8) | Độ lệch vs Paper | Thời gian chạy (4 shard, 2×T4) |
|---|---|---|---|---|---|---|
| **Beam 1** | 512 / 1.706 | 30,01% | **30%** | **30%** (513 / 1.706) | -0,06 điểm % (-1 hàm) | ~16 phút |
| **Beam 5** | 691 / 1.706 | 40,50% | **41%** | **41%** | ~0 điểm % | ~31 phút |
| **Beam 10** | 716 / 1.706 | 41,97% | **42%** | **42%** | ~0 điểm % | ~43 phút |
| **Beam 50** | 746 / 1.706 | 43,73% | **44%** | **44%** (745 / 1.706) | +0,06 điểm % (+1 hàm) | ~168 phút |

- Làm tròn đến phần trăm nguyên như biểu đồ Figure 8 của bài báo, cả 4 mốc $\beta \in \{1, 5, 10, 50\}$ khớp tuyệt đối **30% / 41% / 42% / 44%**.
- Tăng beam từ 1 lên 5 mang lại mức tăng lớn nhất (+10,49 điểm %); từ 10 lên 50 chỉ tăng thêm +1,76 điểm % nhưng thời gian suy luận tăng gấp ~3,9 lần.

## 4. Kết quả theo loại lỗ hổng CWE (Discussion 6.1)

### 4.1. Top-10 CWE nguy hiểm nhất (tái hiện Table 2 paper)

| Hạng | CWE | Tên lỗ hổng | Số hàm đúng / Tổng (Nhóm) | %PP Nhóm | Số hàm đúng / Tổng (Paper) | %PP Paper | Độ lệch |
|---|---|---|---|---|---|---|---|
| 1 | CWE-787 | Out-of-bounds Write | 16 / 53 | 30,2% (30%) | 16 / 53 | 30% | 0 |
| 2 | CWE-79 | Cross-site Scripting | 0 / 1 | 0,0% (0%) | 0 / 1 | 0% | 0 |
| 3 | CWE-125 | Out-of-bounds Read | 54 / 170 | 31,8% (32%) | 54 / 170 | 32% | 0 |
| 4 | CWE-20 | Improper Input Validation | 68 / 152 | 44,7% (45%) | 68 / 152 | 45% | 0 |
| 5 | CWE-78 | OS Command Injection | 1 / 3 | 33,3% (33%) | 1 / 3 | 33% | 0 |
| 6 | CWE-89 | SQL Injection | 1 / 5 | 20,0% (20%) | 1 / 5 | 20% | 0 |
| 7 | CWE-416 | Use After Free | 29 / 55 | 52,7% (53%) | 29 / 55 | 53% | 0 |
| 8 | CWE-22 | Path Traversal | 2 / 8 | 25,0% (25%) | 2 / 8 | 25% | 0 |
| 9 | CWE-352 | Cross-Site Request Forgery | 0 / 2 | 0,0% (0%) | 0 / 2 | 0% | 0 |
| 10 | CWE-434 | Unrestricted Upload of File | 0 / 0 | — | — | — | 0 |
| **Tổng** | | | **171 / 449** | **38,08% (38%)** | **171 / 449** | **38%** | **0** |

### 4.2. Top-15 CWE có nhiều mẫu nhất trong tập test (theo Beam Width)

| CWE | Số mẫu ($n$) | Beam 1 | Beam 5 | Beam 10 | Beam 50 (Nhóm) | Beam 50 (Paper) | $\Delta$ Beam 50 |
|---|---|---|---|---|---|---|---|
| CWE-119 | 386 | 96 (24,9%) | 127 (32,9%) | 134 (34,7%) | 141 (36,5%) | 141 (36,5%) | 0 |
| CWE-125 | 170 | 38 (22,4%) | 50 (29,4%) | 53 (31,2%) | 54 (31,8%) | 54 (31,8%) | 0 |
| CWE-20 | 152 | 53 (34,9%) | 65 (42,8%) | 68 (44,7%) | 68 (44,7%) | 68 (44,7%) | 0 |
| CWE-000 | 121 | 42 (34,7%) | 59 (48,8%) | 63 (52,1%) | 71 (58,7%) | 71 (58,7%) | 0 |
| CWE-264 | 71 | 24 (33,8%) | 35 (49,3%) | 34 (47,9%) | 36 (50,7%) | 36 (50,7%) | 0 |
| CWE-476 | 70 | 34 (48,6%) | 45 (64,3%) | 47 (67,1%) | 46 (65,7%) | 46 (65,7%) | 0 |
| CWE-200 | 64 | 29 (45,3%) | 35 (54,7%) | 38 (59,4%) | 39 (60,9%) | 39 (60,9%) | 0 |
| CWE-399 | 60 | 27 (45,0%) | 35 (58,3%) | 35 (58,3%) | 37 (61,7%) | 37 (61,7%) | 0 |
| CWE-190 | 59 | 26 (44,1%) | 29 (49,2%) | 29 (49,2%) | 31 (52,5%) | 31 (52,5%) | 0 |
| CWE-416 | 55 | 18 (32,7%) | 29 (52,7%) | 28 (50,9%) | 29 (52,7%) | 29 (52,7%) | 0 |
| CWE-362 | 54 | 18 (33,3%) | 23 (42,6%) | 23 (42,6%) | 23 (42,6%) | 23 (42,6%) | 0 |
| CWE-787 | 53 | 9 (17,0%) | 12 (22,6%) | 12 (22,6%) | 16 (30,2%) | 16 (30,2%) | 0 |
| CWE-189 | 44 | 16 (36,4%) | 23 (52,3%) | 23 (52,3%) | 23 (52,3%) | 23 (52,3%) | 0 |
| CWE-284 | 33 | 8 (24,2%) | 13 (39,4%) | 13 (39,4%) | 15 (45,5%) | 15 (45,5%) | 0 |
| CWE-400 | 32 | 9 (28,1%) | 13 (40,6%) | 15 (46,9%) | 15 (46,9%) | 14 (43,8%) | +1 |

### 4.3. %PP theo độ dài hàm / độ dài bản vá (Discussion 6.2, self-run)

`.eval/venv39/bin/python eval/length_analysis.py` đếm token BPE (tokenizer `MickyMike/VulRepair`) của `source`/`target` và chia predictions beam 50 theo khoảng của Table 3 paper → [`results/length_analysis.md`](results/length_analysis.md).

| Độ dài hàm (#token) | 0–100 | 101–200 | 201–300 | 301–400 | 401–500 | 500+ |
|---|---:|---:|---:|---:|---:|---:|
| n | 116 | 269 | 207 | 184 | 151 | 779 |
| %PP nhóm | 64,7% | 58,7% | 51,7% | 54,9% | 49,7% | **29,5%** |

| Độ dài bản vá (#token) | 0–10 | 11–20 | 21–30 | 31–40 | 41–50 | 50+ |
|---|---:|---:|---:|---:|---:|---:|
| n | 82 | 363 | 269 | 160 | 116 | 716 |
| %PP nhóm | 67,1% | 54,0% | 57,6% | 50,0% | 52,6% | **27,8%** |

- **767/1.706 hàm (45%) dài hơn cửa sổ encoder 512 token** và bị cắt: %PP **29,2%** so với **55,6%** ở hàm vừa cửa sổ.
- Cùng xu hướng với paper (hàng repair 0–10 token: 77/64/75/76/67/**32%**); paper chỉ báo cáo từng ô function × repair nên không so từng số.

### 4.4. Error analysis — vì sao 960 dòng sai (self-run)

`.eval/venv39/bin/python eval/error_analysis.py` → [`results/error_analysis.md`](results/error_analysis.md) (bảng tổng), [`results/error_analysis_review.md`](results/error_analysis_review.md) (30 mẫu đặt cạnh nhau), nhãn trong `eval/error_analysis_labels.json`. Với dòng sai, upstream chỉ lưu ứng viên top-1.

**Đặc trưng tự động trên cả 1.706 dòng:**

| Nhóm | n | %PP | so với nhóm còn lại |
|---|---:|---:|---:|
| Bản vá ≥2 đoạn sửa | 984 | **33,2%** | 58,0% (1 đoạn) |
| `<S2SV_StartBug>` nằm sau token 510 (model không thấy chỗ lỗi) | 261 | **18,8%** | 48,2% |
| CWE có <20 mẫu train | 78 | 28,2% | 44,5% |
| Bản vá có identifier/hằng số không có trong input | 1.175 | 41,5% | 48,6% |

**Gán nhãn 30 mẫu sai** (ngẫu nhiên phân tầng 15 leaked + 15 clean, seed 57; nhãn do trợ lý AI gán khi đọc code, cần nhóm kiểm tra lại):

| Nhãn chính | leaked | clean | tổng |
|---|---:|---:|---:|
| Bản vá nhiều đoạn, top-1 đúng một phần | 4 | 3 | 7 |
| Cần identifier/hằng số mới | 3 | 3 | 6 |
| Đúng vị trí, sai cách sửa | 1 | 5 | 6 |
| Chỗ lỗi bị cắt (sau token 510) | 3 | 2 | 5 |
| Gần đúng (tương đương ngữ nghĩa / lệch 1–2 token) | 3 | 1 | 4 |
| Sửa sai vị trí | 1 | 0 | 1 |
| Output suy biến (rỗng) | 0 | 1 | 1 |

- **4/30 "sai" thực ra gần đúng**: row 532 chỉ khác tên nhãn `goto`, row 1141 cùng câu lệnh chèn ở cùng chỗ nhưng lệch token ngữ cảnh → exact match đánh giá thấp model ở một phần ca sai.
- Lỗi trên cặp **clean** nghiêng về "sai cách sửa" (5/6), còn 3/4 ca gần đúng là cặp **leaked** — row 190 có chỗ lỗi bị cắt mà vẫn sinh check tương đương, dấu hiệu nhớ dữ liệu train.
- Bản vá lớn (row 457: 517 BPE, row 1572: 1.455 BPE) vượt giới hạn decoder 256 token, không thể sinh đủ.

## 5. Artifacts xuất ra trong repo

- [`docs/results/results_beam50.md`](results/results_beam50.md), [`docs/results/results_beam10.md`](results/results_beam10.md), [`docs/results/results_beam5.md`](results/results_beam5.md), [`docs/results/results_beam1.md`](results/results_beam1.md) — báo cáo tóm tắt từng cấu hình beam.
- `docs/results/vulrepair_predictions_beam{1,5,10,50}.csv` — toàn bộ 1.706 dự đoán kèm `cwe_id`, `cve_id`, `source`, `target`.
- [`docs/results/VERIFICATION.md`](results/VERIFICATION.md) — kết quả 45 check bất biến (rows, hits, CWE table, bảng Top-15 §4.2, row 288, duplication).
- [`docs/results/case_study.md`](results/case_study.md) + `case_study_raw.json` — PA-1: 5 hàm toy CWE-787/CWE-416; báo cáo hiện top-5 ứng viên mỗi hàm, JSON lưu top-10.
- [`kaggle/vulrepair_eval.py`](../kaggle/vulrepair_eval.py) — kernel chạy trên Kaggle T4 ×2.
- [`run_eval.sh`](../run_eval.sh) + [`eval/local_eval.py`](../eval/local_eval.py) — chạy offline trên máy local, chia shard và resume.
- [`eval/merge_results.py`](../eval/merge_results.py) — script gộp shard và đối chiếu với raw predictions của bài báo.
- [`eval/verify_results.py`](../eval/verify_results.py) — kiểm chứng các bảng kết quả đã commit.
- [`eval/case_study.py`](../eval/case_study.py) — chạy PA-1 case study.

## 6. Kiểm chứng và tái lập offline

### 6.1. Kiểm chứng tự động

`python eval/verify_results.py --out docs/results/VERIFICATION.md` kiểm tra 45 bất biến, tất cả **PASS**:

- 1.706 dòng liên tục `row = 0..1705`, không trùng, không cột index thừa.
- Hit count từng beam: **512 / 691 / 716 / 746**.
- Bảng CWE trong `results_beam*.md` khớp từng dòng với CSV.
- Bảng Top-15 CWE theo beam (§4.2 file này) khớp CSV từng beam, cả số hit lẫn phần trăm.
- Row 288 đúng `CWE-400`, `CVE-2011-2918`, `hit=1`.
- 9 dòng target chỉ chứa whitespace: 8 dòng (`285, 715, 980, 1013, 1202, 1235, 1506, 1680`) có dự đoán rỗng và được upstream tính đúng — paper cũng ghi `correctly_predicted=1`; dòng 934 có dự đoán không rỗng và bằng 0 ở cả nhóm lẫn paper.
- Test split có **91 nhóm `(source, target)` trùng = 182 dòng (10,7%)**; nhãn và dự đoán nhất quán trong từng nhóm.

### 6.2. Tái lập offline trên máy local

`run_eval.sh` dựng đúng pinned stack (Python 3.9.25, torch 1.10.2+cu113, transformers 4.19.1) và chạy lại upstream script với dataset giả lập từ `test.csv`:

| Kiểm tra | Máy local | Kết quả |
|---|---|---|
| Replay 20 dòng đầu, beam 5 | GTX 1650 (Turing `sm_75`, 4 GB) | **20/20 nhãn + 20/20 chuỗi dự đoán khớp** kết quả Kaggle T4 |
| Replay 1 dòng đầu, beam 1 | CPU | nhãn + chuỗi khớp |
| Beam 10 / 50 trên hàm dài 512 token | GTX 1650 4 GB | OOM; beam 5 chạy được |
| Full 1.706 dòng, beam 50 | Kaggle T4 16 GB | 168 phút, 746/1.706 |

Hai GPU Turing (`sm_75`) cho kết quả trùng khớp trên 20/20 dòng; khác biệt duy nhất đã biết vẫn là row 288 khi so với RTX 3090 (`sm_86`).

### 6.3. HF test split khác `data/fine_tune_data/test.csv`

Cả hai file đều có 1.706 dòng nhưng **chỉ 516 CVE trùng nhau**; repo CSV có 1.612 unique `(source, target)` key, HF có 1.615. Raw predictions của paper chỉ align với **HF test split** (0 key missing), nên phải dùng `MickyMike/cvefixes_bigvul` split `test`. Đây là hệ quả của việc dataset bị recombine/re-split (Issue #4) và là lý do `run_eval.sh` từ chối file test sai.

### 6.4. Data duplication và edge case

- Leakage chính là **train/test overlap**: 797/1.706 cặp test (46,7%) trùng HF train; bỏ các dòng này %PP giảm từ 43,73% xuống **25,41%** (§7). Yadav & Wilson (ACSAC 2024) cũng đo trên trùng lặp train/test (~9–13% với protocol của họ).
- Duplication nội bộ test: 91 nhóm / 182 dòng (10,7%) cùng `(source, target)`; bỏ phần này %PP lại **tăng** lên 45,08%, nên đây không phải nguồn thổi phồng chính.
- 9 dòng target whitespace: upstream `clean_tokens` biến target thành chuỗi rỗng; 8 dòng có beam rỗng khớp nên được tính đúng, dòng 934 thì không. Đây là edge case của metric, không phải lỗi merge.
- Row 288: dòng duy nhất lật nhãn so với paper, do khác thứ tự cộng FP32 giữa Turing và Ampere ở beam 50.

### 6.5. PA-1 case study beam 50 (Kaggle T4)

5 hàm toy (3× CWE-787, 2× CWE-416) chạy beam 50 trên T4, encoder/decoder 512/256, `max_length=256`:

- **0/5 exact match@50**, nhưng **2/5 top-1 đúng ngữ nghĩa**:
  - CWE-416 UAF: top-1 `return v` (dùng giá trị đã lưu trước `free`), chỉ khác dấu `;`/tag.
  - CWE-787 `strcpy`: top-1 `snprintf(buf, sizeof(buf), "%s", src)` — bounded copy, khác reference `strncpy`.
- CWE-787 `return a[n]`: beam 50 rơi vào degenerate repetition `<S2SV_StartBug>`, trong khi beam 10 (local) chỉ thêm guard `n < 0` rồi vẫn `a[n]` → **beam lớn không đơn điệu trên dữ liệu ngoài phân phối**.
- Double-free: top-1 sinh `get_node`/`rdp_protocol_error` — sai.

Chi tiết top-5 ứng viên mỗi hàm: [`results/case_study.md`](results/case_study.md); top-10 đầy đủ trong `case_study_raw.json` (metadata: Tesla T4, torch 1.10.2+cu113, transformers 4.19.1).

Đây là kiểm tra **định tính**: reference fix do nhóm tự viết, input OOD, chỉ 5 mẫu — không dùng 0/5 để suy ra %PP. Control preprocessing (padding động vs `max_length=512`, beam 5, 2 case) cho top-5 giống nhau; 3/4 ví dụ thật trong báo cáo đúng, phù hợp với 43,73% trên test set.

## 7. Bonus — dedup & disjoint splits (beam 50)

Chạy `python3 eval/bonus_splits.py` trên predictions beam 50 đã commit; script lọc test theo các định nghĩa leakage khác nhau và xuất [`results/bonus_splits.md`](results/bonus_splits.md) + `bonus_splits.csv`.

| Split | n | removed | hits | %PP | Δ vs full |
|---|---:|---:|---:|---:|---:|
| full | 1.706 | 0 | 746 | 43,73% | — |
| exact_dedup | 909 | 797 | 231 | **25,41%** | −18,32 điểm % |
| source_dedup | 908 | 798 | 231 | 25,44% | −18,29 điểm % |
| internal_dedup | 1.615 | 91 | 728 | 45,08% | +1,35 điểm % |
| exact_internal | 820 | 886 | 215 | 26,22% | −17,51 điểm % |
| cve_disjoint | 161 | 1.545 | 5 | **3,11%** | −40,62 điểm % |
| project_disjoint | 18 | 1.688 | 2 | 11,11% | −32,62 điểm % |

**Leakage breakdown:**

| Subset | n | hits | %PP |
|---|---:|---:|---:|
| Cặp test có trong train (leaked) | 797 | 515 | **64,62%** |
| Cặp test không có trong train (clean) | 909 | 231 | **25,41%** |

**Độ sụt theo beam (cùng 909 dòng clean):**

| Beam | Full %PP | Exact-dedup %PP | Chênh lệch |
|---|---:|---:|---:|
| 1 | 30,01% | 15,51% | −14,50 điểm % |
| 5 | 40,50% | 23,54% | −16,96 điểm % |
| 10 | 41,97% | 24,42% | −17,55 điểm % |
| 50 | 43,73% | 25,41% | −18,32 điểm % |

- 797 dòng leaked chiếm **46,7%** test set nhưng đóng góp **69,0%** số dự đoán đúng.
- Đây là **post-hoc filtering**, không train lại: model vẫn đã thấy các cặp leaked trong train. Vì vậy con số 25,41% là **cận trên lạc quan** so với một model train sạch hoàn toàn; không so trực tiếp với 9–13% của Yadav & Wilson (khác định nghĩa dedup/protocol).
- CVE-disjoint và project-disjoint còn rất ít mẫu (161 và 18), chỉ nên xem là tín hiệu định hướng, không phải ước lượng chính xác.
- Kết luận: phần lớn headline 44% đến từ các cặp test trùng train; generalization trên cặp chưa thấy giảm còn khoảng 25% (điều kiện test), và gần như sụp trên CVE/project chưa thấy.

Script tái tạo:

```bash
mkdir -p data/hf
curl -sL -o data/hf/train.csv \
  https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/resolve/main/train.csv
curl -sL -o data/hf/test.csv \
  https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/resolve/main/test.csv
python3 eval/bonus_splits.py --beam 50
```

## 8. Train lại M1 từ đầu — pipeline & smoke

**Mục tiêu:** fine-tune `Salesforce/codet5-base` trên đúng split train HF (6.776 dòng → 5.937 train / 839 val), batch 4, seed 123456, 30 epoch; test trên HF test 1.706 dòng.

**Kernel:** [`kaggle/vulrepair_train/train.py`](../kaggle/vulrepair_train/train.py) (script) và bản notebook [`kaggle/vulrepair_train_notebook/train.ipynb`](../kaggle/vulrepair_train_notebook/train.ipynb) do Kaggle CLI script kernel bị kẹt QUEUED.

- Stack pinned: Python 3.9.25, torch 1.10.2+cu113, transformers 4.19.1.
- Patch duy nhất: `args.n_gpu = torch.cuda.device_count()` để dùng DataParallel 2×T4; batch vẫn 4 (2/GPU), seed 123456.
- Smoke 1 epoch đã chạy xong: **1.160,7 s ≈ 19,35 phút/epoch**, best val loss **0.3024**, checkpoint 892 MB. 30 epoch ước tính **~9,7 h**.
- Smoke test sau train từng lỗi `'DataParallel' object has no attribute 'generate'`; đã sửa bằng cách chỉ expose 1 GPU (`CUDA_VISIBLE_DEVICES=0`) cho bước test. Full kernel dùng bản đã sửa.
- **Kiểm chứng local:** tải checkpoint smoke về máy, dựng lại pinned venv trong `.eval/`, chạy đúng upstream `vulrepair_main.py --do_test` trên 1 dòng test (beam 1, GTX 1650) → checkpoint load + generate + ghi CSV OK. Kết quả 1 dòng là 0/1 (checkpoint mới 1 epoch, chỉ để test đường ống, không phải kết quả cuối).

**Full run đã xong** (Kaggle T4 x2, 30 epoch):

| Chỉ số | Giá trị |
|---|---|
| Wall time | **34.046,7 s = 9,46 h** |
| Best validation loss | **0,1617** (author log: 0,2555) |
| Checkpoint | `checkpoint-best-loss/model.bin` (851 MiB / 892 MB) |
| Smoke test 5 dòng, beam 5 | OK (`smoke_test_ok: true`) |
| GPU / stack | Tesla T4 ×2, torch 1.10.2+cu113, transformers 4.19.1 |

Checkpoint đã upload thành private dataset `tdwuyn/vulrepair-ck57-trained`; full beam-50 eval trên HF test đã chạy xong (4 shard `kaggle/vulrepair_eval_shard*`, kết quả bên dưới).

**Top-1 trên HF test (local, GTX 1650, beam 1, đủ 1.706 dòng):**

| Model | Hits | %PP |
|---|---:|---:|
| Paper VulRepair, beam 1 | 513 / 1.706 | 30,07% |
| **Self-trained M1, beam 1** | **715 / 1.706** | **41,91%** |

Self-trained top-1 cao hơn paper top-1 ~11,8 điểm % (41,91% vs 30,07%), phù hợp với giả thuyết overfit/leakage (best val loss 0,1617 vs author 0,2555).

**Full beam-50:** lần chạy đầu lỗi `size mismatch shared.weight: 32105 vs 32100` vì base config ghi vocab 32.100 trong khi checkpoint có 32.105 (5 S2SV token). Đã sửa `eval_trained.py` set `config.vocab_size=32105` trước khi load. Bản beam-5 local bị OOM ở 1.068/1.706 trên GTX 1650 4 GB (không dùng làm kết quả). Do queue GPU, beam-50 chạy thành 4 shard:

| Shard | Hits / rows | %PP |
|---|---:|---:|
| 0–427 | 259 / 427 | **60,66%** |
| 427–854 | 237 / 427 | **55,50%** |
| 854–1281 | 222 / 427 | **51,99%** |
| 1281–1706 | 149 / 425 | **35,06%** |
| **Full 1.706** | **867 / 1.706** | **50,82%** |

Self-trained beam-50 **cao hơn paper +7,15 điểm %** (50,82% vs 43,67%), nhưng phân bố rất không đều: shard đầu 60,66% giảm còn 35,06% ở shard cuối. Đây là dấu hiệu overfit/leakage hơn là năng lực sửa tốt hơn.

**Kiểm tra leakage cho self-trained beam-50** (cùng protocol `eval/bonus_splits.py`, `docs/results/bonus_splits_trained.md`):

| Split | n | Hits | %PP | So full |
|---|---:|---:|---:|---:|
| Full | 1.706 | 867 | **50,82%** | — |
| Exact dedup (bỏ 797 cặp trùng HF train) | 909 | 235 | **25,85%** | −24,97 |
| Exact + internal dedup | 820 | 220 | **26,83%** | −23,99 |
| CVE-disjoint | 161 | 8 | **4,97%** | −45,85 |
| Project-disjoint | 18 | 2 | **11,11%** | −39,71 |

- **72,9%** số dự đoán đúng của self-trained nằm ở các cặp test trùng train (`(867−235)/867`).
- Sau exact-dedup: self-trained **25,85%** vs released **25,41%** — chỉ hơn **0,44 điểm %**, không phải cải thiện thực chất.
- CVE-disjoint self-trained **4,97%** vs released **3,11%** — vẫn rất thấp.
- Kết luận: headline 50,82% không nên trình bày như "tốt hơn paper"; nó phản ánh leakage/overfit của checkpoint tự train. Con số tái hiện sạch vẫn là **43,73%** trên checkpoint release.

Artifact:

- `docs/results/trained_M1_beam50_full.csv` — 1.706 dòng, `raw_predictions` + `correctly_predicted`.
- `docs/results/trained_M1_beam50_preds.csv` — kèm metadata test để chạy `bonus_splits`.
- `docs/results/bonus_splits_trained.md` / `.csv` — dedup/CVE/project cho self-trained.

Chạy lại eval (4 shard) và phân tích leakage:

```bash
for i in 0 1 2 3; do kaggle kernels push -p kaggle/vulrepair_eval_shard$i; done
for i in 0 1 2 3; do
  kaggle kernels output tdwuyn/vulrepair-ck57-eval-shard$i -p kaggle-output/eval-shard$i
done
python3 eval/merge_results.py --preds kaggle-output/eval-shard{0,1,2,3}/preds \
  --test data/hf/test.csv --beams 50 --out /tmp/trained          # 867/1.706
python3 eval/bonus_splits.py --beam 50 --preds /tmp/trained/vulrepair_predictions_beam50.csv \
  --model "self-trained M1 checkpoint (CodeT5-base fine-tuned 30 epochs on HF train, Kaggle T4 x2)" \
  --out docs/results/bonus_splits_trained.md --csv docs/results/bonus_splits_trained.csv
```

## 9. RQ4 ablation — pipeline

**Kernel:** [`kaggle/vulrepair_ablation/ablation_eval.py`](../kaggle/vulrepair_ablation/ablation_eval.py), chạy M3/M7/M10 trên `data/fine_tune_data/test.csv` (1.706 dòng), beam 50, 4 shard × 427 dòng, 2 shard song song trên 2 GPU.

| Model | Cấu hình | Paper %PP | Self-run | Delta |
|---|---|---:|---:|---:|
| M3 | T5, no pretrain, BPE | 30% | **29,66%** (506/1.706) | −0,34 điểm % |
| M7 | CodeT5, pretrain, word-level | 35% | **35,11%** (599/1.706) | +0,11 điểm % |
| M10 | T5, no pretrain, word-level | 1% | **34,76%** (593/1.706) | **+33,76 điểm %** |

- M3 và M7 tái hiện rất sát paper; M10 lệch lớn.
- **Kiểm tra M10:** so `shared.weight` với CodeT5 base: cosine ≈ **−0,0002** (random init, đúng là no-pretrain), trong khi M7 cosine ≈ **0,9987** (pretrained). Vậy M10 không phải bị load nhầm M7/M3. Nhiều khả năng checkpoint M10 release khác cấu hình/huấn luyện so với paper, hoặc paper's 1% là lỗi protocol; cần nêu rõ là discrepancy thay vì "sửa" số.
- Test set dùng `data/fine_tune_data/test.csv` (repo split) cho cả 3 model, đúng theo README upstream; không dùng HF test của M1.
- **Leakage trong repo split** (678/1.706 test pair trùng repo train): M3 leaked 53,83% / clean 13,72%; M7 leaked 57,67% / clean 20,23%; M10 leaked 64,75% / clean **14,98%**. Vậy M10 full 34,76% phần lớn là memorization do leakage, nhưng clean vẫn ~15%, không phải 1% như paper.

Checkpoint gốc nằm trên Google Drive; Kaggle IP bị chặn/quota nên nhóm tải local rồi upload thành private dataset `tdwuyn/vulrepair-ck57-ablation-ckpts` (M3/M7/M10, mỗi file 892 MB). Kernel mount dataset tại `/kaggle/input/datasets/...` và fallback gdown.

**Trạng thái:** đã chạy xong cả 3 model trên Kaggle T4 x2 (4 shard × 427 dòng, beam 50). Artifact:

- `kaggle-output/ablation/ablation/summary.md`
- `kaggle-output/ablation/ablation/M3/results_M3.md` + `predictions_M3.csv`
- `kaggle-output/ablation/ablation/M7/results_M7.md` + `predictions_M7.csv`
- `kaggle-output/ablation/ablation/M10/results_M10.md` + `predictions_M10.csv`
- Bản commit trong `docs/results/ablation/` (SUMMARY + 3 model + predictions); `python3 eval/verify_ablation.py` → **18/18 check PASS** (`docs/results/ablation/VERIFICATION.md`).

Chạy lại:

```bash
kaggle kernels push -p kaggle/vulrepair_ablation_notebook
kaggle kernels status tdwuyn/vulrepair-ck57-ablation-notebook
```
