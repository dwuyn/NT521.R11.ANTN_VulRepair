---
marp: true
theme: default
paginate: true
title: "VulRepair — NT521.R11.ANTN"
style: |
  section { font-size: 21px; padding: 36px 56px; }
  section h1 { font-size: 34px; margin-bottom: 12px; }
  table { font-size: 17px; }
  pre, code { font-size: 15px; }
  blockquote { font-size: 18px; }
---

# VulRepair: T5-based Automated Vulnerability Repair

**Tái hiện thực nghiệm ESEC/FSE '22**

NT521.R11.ANTN — CK57 · HK1 2026–2027

<!--
15 phút. Mục tiêu: problem (1'), contributions (2'), method (5'),
reproduction + demo (5'), ưu/nhược + PA-1 (2').
-->

---

# 1. Vấn đề: AVR ≠ APR

- **APR**: patch phải qua test suite → plausible patch.
- **AVR**: dataset lỗ hổng (CVEFixes, Big-Vul) **không có test case**.
- Paper định nghĩa AVR là NMT: `X_i` (hàm lỗi) → `Y_i` (bản vá), tối ưu `p(Y_i | X_i)`.
- Metric: **Perfect Prediction** — top-K beam khớp **chính xác** bản vá người viết.

> NVD: ~4k CVE/năm (2011) → 20k+/năm (2021). Analyst vẫn phải sửa tay.

<!--
Nhấn: exact match không đồng nghĩa patch an toàn. Đây là hạn chế lớn nhất,
sẽ quay lại ở slide ưu/nhược và case study.
-->

---

# 2. Đóng góp của paper

| # | Claim |
|---|---|
| 1 | VulRepair = T5 + BPE + pretrain PL/NL, khắc phục 3 hạn chế VRepair |
| 2 | So sánh VRepair (23%) và CodeBERT (31%) |
| 3 | Đo tác động pre-training (RQ2) |
| 4 | Đo tác động tokenization (RQ3) |
| 5 | Ablation từng thành phần (RQ4) |

**Headline: 44% Perfect Prediction (745/1.706), beam 50.**
+21 điểm % so với VRepair, +13 điểm % so với CodeBERT.

---

# 3. Pipeline

```text
CVE/commit ──► cặp (hàm lỗi, hàm vá)
                     │
                     ▼
      "CWE-787 " + hàm, vùng lỗi bọc
      <S2SV_StartBug> … <S2SV_EndBug>
                     │
                     ▼
      CodeT5 BPE (vocab 32k) → encoder 512
                     │
                     ▼
      T5-base (220M) fine-tune 75 epochs
                     │
                     ▼
      beam 50 → top-50 <S2SV_ModStart> … <S2SV_ModEnd>
                     │
                     ▼
      exact match với target → %PP
```

> Output là **các đoạn vá**, không phải toàn bộ hàm. `<S2SV_blank>` thay space trong string literal.

---

# 3A. Tokenization: BPE + tag đặc biệt

- Tokenizer CodeT5: byte-level **BPE**, 32.000 subword + 100 sentinel `<extra_id_*>` (học trên CodeSearchNet + C/C#).
- BPE gộp dần cặp ký hiệu hay gặp nhất → token hiếm được tách thành subword đã biết: **không có OOV**.
- Identifier mới trong bản vá vẫn **sinh được** bằng cách ghép subword; VRepair (word-level + copy) chỉ copy được token đã có ở input.
- 5 tag `<S2SV_StartBug>`, `<S2SV_EndBug>`, `<S2SV_ModStart>`, `<S2SV_ModEnd>`, `<S2SV_blank>` được `add_tokens` + `resize_token_embeddings` → ID 32100–32104, **không bị cắt** thành subword.
- Vocab cuối: **32.105**; encoder 512 token, decoder 256 token (dài hơn bị cắt).

<!--
627/1.706 cặp test (37%) có token chỉ xuất hiện trong bản vá → word-level + copy
không thể sửa đúng các cặp này; VulRepair sửa đúng 37% trong số đó.
-->

---

# 3B. Pretraining CodeT5 (PL/NL)

CodeT5-base: encoder–decoder 12 + 12 lớp, `d_model` 768, 12 head, ~220M tham số. Pretrain trên **8,35 triệu hàm / 8 ngôn ngữ** (CodeSearchNet + C/C#).

| Objective | Model học gì |
|---|---|
| Masked Span Prediction | Che ~15% token theo span → sinh lại span bị che |
| Identifier Tagging | Đoán token nào là identifier do người viết đặt |
| Masked Identifier Prediction | Che **mọi** lần xuất hiện của cùng identifier bằng cùng sentinel → học ngữ nghĩa biến |
| Bimodal Dual Generation | NL → PL và PL → NL (docstring ↔ code) |

VulRepair **không pretrain thêm**: chỉ fine-tune cross-entropy trên cặp (hàm lỗi, bản vá), giữ checkpoint có val loss thấp nhất.

---

# 3C. T5 relative position

- VRepair: Transformer gốc + **absolute** positional encoding → vector gắn theo vị trí tuyệt đối.
- VulRepair (theo paper, Shaw et al. 2018): attention nhận thêm biểu diễn **khoảng cách** `P` giữa hai token:

  `Attention(Q, K, V) = softmax( Q (K + P)ᵀ / √d_k ) (V + P)`

- Cài đặt HF T5 thực tế: mỗi head học một **bias vô hướng** theo khoảng cách, cộng vào attention logit; `relative_attention_num_buckets = 32` (encoder: 16 bucket mỗi chiều, 8 bucket khoảng cách chính xác, còn lại log tới 128).
- Ý nghĩa với code: quan hệ "biến ↔ chỗ dùng cách vài token" giữ nguyên khi đoạn code bị dịch chỗ → attention ít bị lệch.

---

# 3D. Beam search → Perfect Prediction

- Decoder sinh từng token; mỗi bước giữ **k chuỗi** có tổng log-prob cao nhất, dừng ở `</s>`.
- Upstream gọi `model.generate(num_beams=k, num_return_sequences=k, do_sample=False)` → trả về **k ứng viên**.
- **Perfect Prediction@k** = hàm được tính đúng nếu **ít nhất 1 trong k** ứng viên trùng chính xác bản vá người viết (sau `clean_tokens`).
- Paper dùng k = 50 để so với VRepair; top-1 chỉ 30%.
- Hệ quả: exact match bỏ qua bản vá đúng ngữ nghĩa nhưng khác chữ (xem slide "PA-1 — Case study"); analyst phải duyệt tới 50 ứng viên.

---

# 4. RQ4 — đóng góp từng thành phần

| Biến thể | Pretrain | Token | Paper | Self-run |
|---|---|---|---:|---:|
| M1 Pre+BPE+T5 (VulRepair) | ✓ | BPE | **44%** | **43,73%** |
| M7 Pre+Word+T5 | ✓ | word | 35% | 35,11% |
| M3 NoPre+BPE+T5 | ✗ | BPE | 30% | 29,66% |
| M10 NoPre+Word+T5 | ✗ | word | 1% | 34,76% ⚠ |

- Bỏ pretrain (giữ BPE): 44 → **30** = pretrain đóng góp **14 điểm %**; đổi BPE → word: 44 → **35** = **9 điểm %**.
- Chỉ khi bỏ **cả hai** mới còn **1%** (paper); bản self-run M10 không tái hiện được số này (slide "RQ4 ablation — self-run").
- RQ2: cùng pretrain PL/NL, T5 44% vs BERT (CodeBERT) 31%; PL/NL so với NL-only: +38 điểm % (T5), +30 (BERT).
- BPE xử lý OOV: 627/1.706 cặp (37%) có token mới trong bản vá; VulRepair sửa đúng 37% subset này, VRepair copy mechanism: **0%**.

> Self-run M1 trên HF test split; M3/M7/M10 trên `data/fine_tune_data/test.csv` của repo (đúng split của checkpoint).

---

# 5. Dataset & split

| Mục | Giá trị |
|---|---|
| Nguồn | CVEFixes + Big-Vul |
| Số cặp | 8.482 |
| Test | **1.706** hàm C |
| CWE | 180+ |
| Split | 70/10/20 |

**Caveat phải nói:** **797/1.706 cặp test (46,7%) trùng nguyên văn với train** → bỏ đi, %PP còn **25,41%** (slide "Bonus — bỏ leakage"). Yadav & Wilson (ACSAC 2024) đo trùng lặp train/test theo protocol khác: ~9–13%; chính repo paper đã dán cảnh báo. Ngoài ra test có 91 nhóm trùng nội bộ = 182 dòng (10,7%).

> Lưu ý kỹ thuật: `data/fine_tune_data/test.csv` trong repo **khác** HF split (chỉ 516 CVE trùng). Phải dùng `MickyMike/cvefixes_bigvul` split `test` mới align được raw predictions.

---

# 6. Tái hiện: setup

- Kaggle T4 ×2 (16 GB/GPU), 4 shard × 427 dòng.
- Mỗi GPU chạy **tuần tự**; overlap 2 shard cùng GPU gây CUDA OOM.
- Stack pinned: Python 3.9.25, torch 1.10.2+cu113, transformers 4.19.1, datasets 2.0.0.
- Mock `datasets.load_dataset` bằng CSV; symlink checkpoint; offline HF.
- Beam 50: **168 phút**; beam 1/5/10: 16/31/43 phút.

**Offline local:** `./run_eval.sh --limit 20 --beams 5` → replay 20 dòng beam 5 trên GTX 1650 khớp **20/20 nhãn + 20/20 chuỗi** với Kaggle T4.

---

# 7. RQ1 — Perfect Prediction (beam 50)

| | Ours (T4) | Paper (RTX 3090) | Δ |
|---|---|---|---|
| Đúng / tổng | **746 / 1.706** | **745 / 1.706** | +1 |
| %PP | **43,73%** | **43,67%** (làm tròn 44%) | +0,06 điểm % |
| Khớp nhãn từng dòng | **99,94%** (1.705/1.706) | — | 1 dòng |
| Khớp chuỗi dự đoán | **98,94%** (1.688/1.706) | — | 18 dòng |

**Dòng lệch duy nhất:** `row=288`, `CWE-400`, `CVE-2011-2918`.
- T4: tìm thấy patch đúng trong top-50.
- RTX 3090: không lọt top-50.
- Nguyên nhân: FP32 summation khác nhau giữa Turing (`sm_75`) và Ampere (`sm_86`) → near-tie ở beam 50.
- Không có dòng nào `ours=0, paper=1`.

> ⚠ 797/1.706 cặp test (46,7%) trùng nguyên văn train → bỏ đi, %PP còn **25,41%** (slide "Bonus — bỏ leakage").

---

# 8. Beam sweep (Fig. 8)

| Beam | Ours | Paper | Δ |
|---|---|---|---|
| 1 | 512/1.706 = **30,01%** | 513/1.706 = 30,07% | -1 hàm |
| 5 | 691 = **40,50%** | 41% | ~0 |
| 10 | 716 = **41,97%** | 42% | ~0 |
| 50 | 746 = **43,73%** | 43,67% | +1 hàm |

Làm tròn: **30% / 41% / 42% / 44%** — khớp tuyệt đối Figure 8.
Beam 1→5 tăng mạnh nhất (+10,5 điểm %); 10→50 chỉ +1,76 điểm % nhưng chậm gấp ~3,9×.

---

# 9. CWE breakdown (Table 2)

| CWE | Ours | Paper |
|---|---|---|
| CWE-787 OOB Write | 16/53 = **30,2%** | 30% |
| CWE-125 OOB Read | 54/170 = **31,8%** | 32% |
| CWE-20 Input Validation | 68/152 = **44,7%** | 45% |
| CWE-416 Use After Free | 29/55 = **52,7%** | 53% |
| **Top-10 total** | **171/449 = 38,08%** | 38% |

- CWE-416 (UAF) là nhóm sửa tốt nhất trong Top-10.
- CWE-787 chỉ ~30% — case study PA-1 chọn đúng nhóm yếu.
- CWE hiếm (<5 mẫu): paper nêu vài CWE 0% (CWE-639/354/522); self-run cả nhóm 38 CWE / 71 dòng đạt **21/71 = 29,6%** (21 CWE 0%, 8 CWE 100%).

---

# 10. PA-1 — Case study ngoài dataset

**Subset thật (beam 50):** CWE-787 30,2% · CWE-416 52,7%.

**5 hàm toy (3× CWE-787, 2× CWE-416), beam 50 trên Kaggle T4 (16 GB):**

| Kết quả | Số case |
|---|---|
| Exact match@50 | **0/5** |
| Top-1 đúng ngữ nghĩa | **2/5** |

- UAF: top-1 `return v` — đúng ngữ nghĩa, chỉ khác dấu `;`/tag → exact match 0.
- `strcpy` → `snprintf(buf, sizeof(buf), "%s", src)` — đúng ngữ nghĩa, khác reference `strncpy`.
- Off-by-one loop: top-1 thêm guard `if (i >= n) break;` — an toàn hơn nhưng đổi control flow.
- Off-by-one `a[n]`: beam 50 rơi vào degenerate repetition `<S2SV_StartBug>`; beam 10 (local) chỉ thêm guard `n < 0` rồi vẫn OOB → beam lớn không đơn điệu trên OOD.
- Double-free: top-1 gọi `get_node`/`rdp_protocol_error` — sai.

> Bài học: **exact match phạt bản vá đúng ngữ nghĩa**. Đây là minh chứng định tính cho hạn chế paper tự thừa nhận.

---

# 11. Ưu / nhược

**Ưu**
- 44% vs 23% (VRepair) / 31% (CodeBERT) — cùng test set, beam 50.
- BPE xử lý OOV; pretrain +30–38 điểm %.
- Artifact mở: weights HF, dataset, raw predictions, train log.

**Nhược**
- Exact match ≠ patch an toàn; không compile/test.
- Function-level; không xử lý multi-file/multi-hunk.
- Cửa sổ 512 token: **767/1.706 hàm (45%)** bị cắt → %PP **29,2%** vs 55,6% ở hàm vừa cửa sổ (self-run; paper: 32% với hàm >500 token).
- Data duplication: post-hoc clean còn **25,4%**; ACSAC 2024 (protocol khác) ~9–13%.
- Beam 50: analyst phải xem 50 ứng viên; top-1 chỉ 30%.
- Train lại nhạy split/seed: Issue #4 ghi nhận 44% → 29,5%.

---

# 11C. Vì sao sai? — error analysis (self-run)

| Nhóm (cả 1.706 dòng) | n | %PP |
|---|---:|---:|
| Bản vá 1 đoạn / ≥2 đoạn | 722 / 984 | 58,0% / **33,2%** |
| Chỗ lỗi trong cửa sổ / sau token 510 | 1.445 / 261 | 48,2% / **18,8%** |

**30 mẫu sai đọc tay** (15 leaked + 15 clean): 7 thiếu một phần bản vá nhiều đoạn · 6 cần identifier/hằng số mới · 6 đúng chỗ nhưng sai cách sửa · 5 chỗ lỗi bị cắt · **4 gần đúng** · 1 sửa sai chỗ · 1 rỗng.

- Row 532: chỉ khác tên nhãn `goto` (`parse_scheme_end` vs `softfail`) → bị tính sai.
- Clean sai chủ yếu do **sai cách sửa** (5/6); gần đúng phần lớn là cặp leaked (3/4) → nhớ train.

<!--
Nhãn do trợ lý AI gán khi đọc code; nhóm cần kiểm tra lại: docs/results/error_analysis_review.md.
Chỉ có top-1 cho dòng sai (upstream không lưu 50 ứng viên).
-->

---

# 11A. Bonus — bỏ leakage

| Split | n | %PP |
|---|---:|---:|
| Full | 1.706 | 43,73% |
| Exact-dedup (bỏ 797 cặp trùng train) | 909 | **25,41%** |
| CVE-disjoint | 161 | 3,11% |
| Project-disjoint | 18 | 11,11% |

- 797 dòng leaked = 46,7% test nhưng đóng góp **69,0%** số dự đoán đúng.
- Leaked: **64,62%** đúng; clean: **25,41%** đúng.
- Post-hoc filtering, chưa train lại → 25,41% là cận trên lạc quan; không so trực tiếp 9–13% của ACSAC.

---

# 11B. RQ4 ablation — self-run

| Model | Paper | Self-run | Δ |
|---|---:|---:|---:|
| M3 (no pretrain + BPE) | 30% | **29,66%** | −0,34 |
| M7 (pretrain + word-level) | 35% | **35,11%** | +0,11 |
| M10 (no pretrain + word-level) | 1% | **34,76%** | **+33,76** |

- M3/M7 tái hiện sát paper.
- M10 lệch lớn: `shared.weight` cosine với CodeT5 base ≈ **0** (random init), nên không phải load nhầm pretrained; nhiều khả năng checkpoint release/paper protocol khác.
- Bỏ 678 cặp test trùng repo train: M3 **13,72%**, M7 **20,23%**, M10 **14,98%** → phần lớn điểm M10 full là memorization; nhưng clean vẫn ≠ 1%.
- Đây là discrepancy cần nêu, không "sửa" số.

---

# 12. Demo & trạng thái

```bash
# 1) kiểm chứng số liệu đã commit
python eval/verify_results.py --out docs/results/VERIFICATION.md

# 2) replay offline (smoke)
./run_eval.sh --limit 5 --beams 1

# 3) case study toy
.eval/venv39/bin/python eval/case_study.py --beams 50
```

- Verification: **45/45 check PASS**; ablation **18/18 check PASS**.
- Offline replay: 20/20 dòng khớp Kaggle T4.
- Case study: `docs/results/case_study.md` (beam 50 trên Kaggle T4).
- Train lại M1: 30 epoch, T4 ×2, **9,46 h**, best val loss **0,1617**; top-1 local **41,91%** (715/1.706) vs paper 30,07%.
- Beam-50 full: **50,82%** (867/1.706) — cao hơn paper +7,15 điểm %, nhưng exact-dedup chỉ **25,85%**; **72,9%** hit nằm ở cặp test trùng train.
- So released model sau dedup: **25,85% vs 25,41%** (+0,44 điểm %) → không phải cải thiện thực chất; headline cao là leakage/overfit.
- RQ4: M3 **29,66%**, M7 **35,11%**, M10 **34,76%** (paper 30/35/1; M10 lệch — xem slide "RQ4 ablation — self-run").
- Video demo backup: `docs/demo/demo.mp4` (`scripts/demo_walkthrough.sh`).

---

# 13. Kết luận

- Tái hiện **thành công** RQ1 (43,73% vs 43,67%) + beam sweep + CWE Table 2 trên checkpoint chính thức; nhưng chỉ **25,41%** trên cặp test không trùng train.
- Train lại M1 từ đầu: 30 epoch, 9,46 h, best val 0,1617; beam-50 full 50,82% nhưng exact-dedup 25,85% → headline cao do leakage/overfit.
- RQ4: M3/M7 khớp paper; M10 lệch lớn (release/paper discrepancy, đã kiểm tra weight).
- Đóng góp thêm: verification 45/45 + 18/18, replay offline, case study CWE-787/416, bonus dedup.
- Hạn chế cần nói thẳng: exact match, data duplication, cửa sổ 512 token.

**Q&A:** xem `docs/NT521-RESEARCH.md` A10 (15 câu) + `docs/results/VERIFICATION.md`.
