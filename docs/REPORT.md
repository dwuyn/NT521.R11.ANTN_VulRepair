# Báo cáo đồ án CK57 — Tái hiện VulRepair: A T5-Based Automated Software Vulnerability Repair

- **Môn:** Lập trình an toàn và khai thác lỗ hổng phần mềm (NT521.R11.ANTN), HK1 2026–2027
- **Bài báo:** M. Fu, C. Tantithamthavorn, T. Le, V. Nguyen, D. Phung. *VulRepair: A T5-Based Automated Software Vulnerability Repair.* ESEC/FSE 2022. DOI [10.1145/3540250.3549098](https://doi.org/10.1145/3540250.3549098)
- **Mã nguồn tái hiện:** repo này (`eval/`, `kaggle/`, `run_eval.sh`, `demo.sh`); số liệu gốc trong `docs/results/`.

> Quy ước: **paper** = số do tác giả công bố; **self-run** = số nhóm tự đo. Mọi số self-run trong báo cáo được kiểm chứng tự động bởi `eval/verify_results.py` (45/45 check) và `eval/verify_ablation.py` (18/18 check).

## 1. Bối cảnh và bài toán

Số CVE công bố tăng từ khoảng 4.000/năm (2011) lên hơn 20.000/năm (2021), trong khi việc vá vẫn phải làm thủ công. Khác với Automated Program Repair (APR), các dataset lỗ hổng (CVEFixes, Big-Vul) **không có test case**, nên paper định nghĩa Automated Vulnerability Repair (AVR) là bài toán dịch máy code → code: cho hàm C chứa lỗ hổng $X_i$ (vùng lỗi bọc bởi `<S2SV_StartBug> … <S2SV_EndBug>`, có tiền tố CWE), sinh bản vá $Y_i$ (các đoạn `<S2SV_ModStart> … <S2SV_ModEnd>`), tối ưu $p(Y_i \mid X_i)$.

**Metric — %Perfect Prediction (%PP):** một hàm được tính đúng nếu ít nhất một trong $k$ ứng viên beam search trùng **chính xác** bản vá do người viết; thí nghiệm chính dùng $k = 50$.

## 2. Phương pháp VulRepair

VulRepair khắc phục ba hạn chế của baseline VRepair (Transformer gốc, word-level + copy mechanism, corpus pretrain nhỏ):

1. **BPE subword tokenization** (tokenizer CodeT5, 32.000 subword + 100 sentinel). Token hiếm được tách thành subword đã biết nên không có OOV; identifier mới trong bản vá vẫn sinh được. Năm tag `S2SV` được thêm vào vocab (`add_tokens` + `resize_token_embeddings`, ID 32100–32104) để không bị cắt; vocab cuối 32.105.
2. **Pretraining PL/NL** — khởi tạo từ CodeT5-base (12 + 12 lớp, `d_model` 768, ~220M tham số) đã pretrain trên 8,35 triệu hàm / 8 ngôn ngữ với các objective masked span prediction, identifier tagging, masked identifier prediction và bimodal dual generation. VulRepair chỉ fine-tune cross-entropy trên tập train, chọn checkpoint có validation loss thấp nhất.
3. **T5 relative position** — attention dùng thông tin khoảng cách tương đối giữa token (paper trình bày theo Shaw et al.: $\mathrm{softmax}(Q(K+P)^\top/\sqrt{d_k})(V+P)$; cài đặt HF T5 dùng bias vô hướng theo 32 bucket khoảng cách) thay cho absolute positional encoding của VRepair.
4. **Decoding** — beam search, `num_beams = num_return_sequences = k`, encoder 512 token, decoder 256 token.

Kết quả paper: VulRepair 44%, CodeBERT 31%, VRepair 23% (RQ1). RQ4 (ablation, paper): Pre+BPE+T5 44%, Pre+Word+T5 35%, NoPre+BPE+T5 30%, NoPre+Word+T5 1% → pretrain đóng góp 14 điểm %, BPE 9 điểm %.

## 3. Thiết lập tái hiện

| Hạng mục | Giá trị |
|---|---|
| Phần cứng | Kaggle 2 × Tesla T4 16 GB (eval, train); GTX 1650 4 GB (smoke/demo local) |
| Stack | Python 3.9.25, torch 1.10.2+cu113, transformers 4.19.1, tokenizers 0.11.6, datasets 2.0.0 (đúng `requirements.txt` của paper) |
| Upstream | `awsm-research/VulRepair` @ `dd5fc24`; checkpoint `MickyMike/VulRepair` |
| Test split | HF `MickyMike/cvefixes_bigvul` split `test` (1.706 hàm) |
| Decode | beam 1/5/10/50, `eval_batch_size=1`, encoder/decoder 512/256 |

Quy trình: kernel Kaggle chạy nguyên `vulrepair_main.py --do_test` theo 4 shard × 427 dòng (mỗi GPU một shard tại một thời điểm), `eval/merge_results.py` gộp shard và căn từng dòng với raw predictions của paper, `eval/verify_results.py` kiểm tra bất biến. `run_eval.sh` tái lập cùng pipeline offline trên máy local.

**Lưu ý dữ liệu quan trọng:** `data/fine_tune_data/test.csv` trong repo upstream là split khác HF (chỉ 477/1.706 cặp trùng, 516 CVE trùng). Raw predictions của paper chỉ căn được với HF test, nên mọi kết quả M1 dùng HF test.

## 4. Kết quả tái hiện

### 4.1. RQ1 — %Perfect Prediction (beam 50)

| | Self-run (T4) | Paper (RTX 3090) | Δ |
|---|---:|---:|---:|
| Hàm sửa đúng | **746 / 1.706** | 745 / 1.706 | +1 |
| %PP | **43,73%** | 43,67% (44%) | +0,06 điểm % |
| Khớp nhãn từng dòng | 1.705 / 1.706 (99,94%) | — | 1 dòng |

Dòng lệch duy nhất là row 288 (CWE-400, CVE-2011-2918): T4 tìm thấy bản vá trong top-50, RTX 3090 thì không. Nguyên nhân là near-tie ở beam 50 do thứ tự cộng FP32 khác nhau giữa Turing và Ampere; không có dòng nào nhóm sai mà paper đúng.

### 4.2. Beam sweep (Figure 8)

| Beam | Self-run | Paper |
|---:|---:|---:|
| 1 | 512 / 1.706 = 30,01% | 513 / 1.706 = 30,07% |
| 5 | 691 = 40,50% | 41% |
| 10 | 716 = 41,97% | 42% |
| 50 | 746 = 43,73% | 44% |

Làm tròn khớp hoàn toàn 30/41/42/44%. Tăng beam từ 1 lên 5 thêm 10,5 điểm %, từ 10 lên 50 chỉ thêm 1,76 điểm % nhưng chậm gấp ~3,9 lần.

### 4.3. Theo CWE (Table 2) và độ dài (Discussion 6.2)

Top-10 CWE nguy hiểm nhất: self-run **171/449 = 38,08%** (paper 38%); ví dụ CWE-787 16/53 = 30,2%, CWE-125 54/170 = 31,8%, CWE-20 68/152 = 44,7%, CWE-416 29/55 = 52,7%, đều khớp paper sau làm tròn. Bảng Top-15 theo từng beam: `docs/RESULTS.md` §4.2.

Độ dài (self-run, `eval/length_analysis.py`, token BPE): **767/1.706 hàm (45%) dài hơn cửa sổ encoder 512 token** và bị cắt, %PP chỉ **29,2%** so với **55,6%** ở hàm vừa cửa sổ; bản vá dài hơn 50 token đạt 27,8%. Xu hướng khớp paper (hàm 500+ token: 32%).

### 4.4. RQ4 — Ablation với checkpoint release

Chạy inference beam 50 với các checkpoint release của tác giả trên test CSV của repo (split mà các checkpoint này dùng):

| Biến thể | Paper | Self-run | Δ |
|---|---:|---:|---:|
| M3 NoPre+BPE+T5 | 30% | 29,66% (506/1.706) | −0,34 |
| M7 Pre+Word+T5 | 35% | 35,11% (599/1.706) | +0,11 |
| M10 NoPre+Word+T5 | 1% | 34,76% (593/1.706) | **+33,76** |

M3 và M7 khớp paper. M10 lệch lớn: embedding `shared.weight` của M10 có cosine ≈ 0 với CodeT5 (đúng là khởi tạo ngẫu nhiên), nên không phải nạp nhầm checkpoint. Bỏ 678 cặp test trùng train của repo split, M10 còn 14,98% — vẫn không phải 1%. Nhóm ghi nhận đây là bất nhất giữa checkpoint release và số trong paper, không "sửa" số.

### 4.5. Train lại M1 từ đầu

Fine-tune `Salesforce/codet5-base` trên HF train (5.937 train / 839 val), batch 4, seed 123456, 30 epoch trên 2 × T4: **9,46 h**, best validation loss **0,1617** (log của tác giả: 0,2555).

| | Self-trained | Paper |
|---|---:|---:|
| Top-1 (beam 1) | 715 / 1.706 = 41,91% | 30,07% |
| Beam 50 | 867 / 1.706 = **50,82%** | 43,67% |
| Beam 50, exact-dedup | 235 / 909 = **25,85%** | — (release: 25,41%) |

Con số 50,82% **không** phải cải thiện thực chất: 72,9% số hit nằm ở cặp test trùng train, và trên cặp sạch model tự train chỉ hơn checkpoint release 0,44 điểm %.

## 5. Thực nghiệm bổ sung — đánh giá lại khi bỏ leakage

Audit dữ liệu: 8.482 dòng nhưng chỉ 6.004 cặp `(source, target)` duy nhất (2.478 dòng trùng); **797/1.706 cặp test (46,7%) xuất hiện nguyên văn trong HF train**. `eval/bonus_splits.py` lọc test theo nhiều định nghĩa và tính lại %PP từ predictions beam 50 đã commit (không train lại):

| Split | n | Hits | %PP |
|---|---:|---:|---:|
| Full | 1.706 | 746 | 43,73% |
| Exact-dedup (bỏ cặp trùng train) | 909 | 231 | **25,41%** |
| Bỏ trùng nội bộ test (91 nhóm / 182 dòng) | 1.615 | 728 | 45,08% |
| CVE-disjoint | 161 | 5 | 3,11% |
| Project-disjoint | 18 | 2 | 11,11% |

- Cặp leaked đạt 64,62%, cặp sạch 25,41%; 797 dòng leaked (46,7% test) đóng góp 69,0% số hit.
- Trùng lặp nội bộ test không phải nguồn thổi phồng (bỏ đi %PP còn tăng); nguồn chính là trùng train/test.
- Đây là lọc hậu kiểm trên model đã thấy dữ liệu trùng, nên 25,41% là cận trên lạc quan. Yadav & Wilson (ACSAC 2024) với protocol dedup và train lại riêng báo cáo ~9–13%; hai con số không so trực tiếp.

## 6. Case study ngoài dataset (CWE-787 / CWE-416)

Năm hàm toy tự viết (3 × CWE-787, 2 × CWE-416), beam 50 trên T4: **0/5 exact match** nhưng **2/5 ứng viên top-1 đúng ngữ nghĩa**. Bản vá use-after-free trả về giá trị đã lưu (`return v`), bản vá `strcpy` dùng `snprintf(buf, sizeof(buf), "%s", src)` thay cho `strncpy` của reference. Một ca off-by-one thêm guard an toàn hơn nhưng đổi control flow; ca `a[n]` rơi vào lặp tag suy biến ở beam 50; ca double-free sinh code sai. Kết luận định tính: exact match phạt cả bản vá đúng ngữ nghĩa và không cho biết bản vá sai có còn lỗ hổng hay không.

## 7. Ưu điểm và hạn chế

**Ưu điểm (có bằng chứng tự đo):**

- Kết quả paper tái hiện được gần như tuyệt đối với checkpoint release: 746 vs 745 hàm, beam sweep và Table 2 khớp.
- Artifact mở đầy đủ (weights, dataset, raw predictions, log) — đủ để kiểm chứng từng dòng.
- BPE + pretrain hiệu quả: M3/M7 khớp ablation paper (bỏ pretrain −14, bỏ BPE −9 điểm %).

**Hạn chế:**

- **Leakage:** 46,7% cặp test trùng train; trên cặp sạch chỉ còn 25,41%, trên CVE chưa thấy 3,11%.
- **Exact match ≠ bản vá an toàn:** không compile, không test; case study cho thấy metric vừa phạt bản vá đúng vừa không phát hiện bản vá sai.
- **Cửa sổ 512 token:** 45% hàm test bị cắt và chỉ đạt 29,2%.
- **Thực dụng:** top-1 chỉ 30%; beam 50 buộc analyst duyệt 50 ứng viên.
- **Vì sao sai (self-run, `eval/error_analysis.py`):** bản vá ≥2 đoạn chỉ đạt 33,2% (1 đoạn: 58,0%); 261 hàm có chỗ lỗi nằm sau token 510 chỉ đạt 18,8%. Trong 30 mẫu sai đọc tay: 7 thiếu một phần bản vá nhiều đoạn, 6 cần identifier mới, 6 đúng vị trí nhưng sai cách sửa, 5 chỗ lỗi bị cắt, 4 thực ra gần đúng (exact match đánh giá thấp).
- **Tái lập khi train lại:** kết quả train nhạy split/seed (Issue #4 của repo: 29,5%; nhóm: 50,82% do leakage); checkpoint M10 không khớp số 1% của paper.

## 8. Kết luận

Nhóm tái hiện thành công thí nghiệm chính của VulRepair (43,73% so với 43,67%), beam sweep, bảng CWE và hai trong ba biến thể ablation, đồng thời train lại M1 trên Kaggle. Phân tích bổ sung cho thấy phần lớn con số 44% đến từ cặp test trùng train: năng lực sửa trên dữ liệu chưa thấy khoảng 25% và gần như sụp trên CVE mới. Điều này không phủ nhận đóng góp kỹ thuật (BPE, pretrain), nhưng nghĩa là con số headline cần được đọc kèm caveat leakage.

## 9. Tái lập

```bash
python3 eval/verify_results.py --out docs/results/VERIFICATION.md       # 45/45 PASS
python3 eval/verify_ablation.py --out docs/results/ablation/VERIFICATION.md   # 18/18 PASS
./run_eval.sh --limit 5 --beams 1                                       # inference offline local
python3 eval/bonus_splits.py --beam 50                                  # dedup / disjoint
.eval/venv39/bin/python eval/length_analysis.py                         # độ dài hàm / bản vá
./demo.sh                                                               # demo 3 bước
```

Video demo dự phòng: `docs/demo/demo.mp4`. Chi tiết từng thí nghiệm và lệnh Kaggle: `docs/RESULTS.md`.

## Tài liệu tham khảo

1. M. Fu et al. VulRepair: A T5-Based Automated Software Vulnerability Repair. ESEC/FSE 2022. https://doi.org/10.1145/3540250.3549098
2. Replication package: https://github.com/awsm-research/VulRepair ; checkpoint https://huggingface.co/MickyMike/VulRepair ; dataset https://huggingface.co/datasets/MickyMike/cvefixes_bigvul
3. Y. Wang et al. CodeT5: Identifier-aware Unified Pre-trained Encoder-Decoder Models for Code Understanding and Generation. EMNLP 2021.
4. Z. Chen, S. Kommrusch, M. Monperrus. Neural Transfer Learning for Repairing Security Vulnerabilities in C Code (VRepair). IEEE Transactions on Software Engineering, 2023. arXiv:2104.08308.
5. P. Shaw, J. Uszkoreit, A. Vaswani. Self-Attention with Relative Position Representations. NAACL 2018.
6. A. Yadav, J. Wilson. R+R: Security Vulnerability Dataset Quality Is Critical. ACSAC 2024. https://arxiv.org/abs/2503.06387
