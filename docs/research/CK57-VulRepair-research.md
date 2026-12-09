# CK57 — VulRepair: Hồ sơ nghiên cứu & tái hiện

**Trạng thái:** research hoàn tất ngày 2026-11-10; tái hiện, train lại M1, ablation RQ4 và bonus hoàn tất 2026-12 — số liệu tự đo xem [`../RESULTS.md`](../RESULTS.md).
**Phạm vi:** bài báo, replication package, dữ liệu, môi trường, quy trình bắt đầu, rủi ro, hướng điểm cộng.
**Nguồn sự thật của nhóm:** tài liệu này + [`work-plan.md`](work-plan.md) + [`../../AGENTS.md`](../../AGENTS.md).

> Cách đọc nhanh:
> - Mục 0–1: chốt đề tài và rubric.
> - Mục 2–5: hiểu paper để thuyết trình.
> - Mục 6–8: bắt tay làm, chạy lệnh.
> - Mục 9–11: bẫy kỹ thuật + hướng điểm cộng.
> - Mục 12–14: demo, checklist, nguồn.

---

## 0. TL;DR

| Hạng mục | Kết luận |
|---|---|
| Mã đề tài | **CK57** — “VulRepair: a T5-based automated software vulnerability repair” |
| Công bố | ESEC/FSE 2022, DOI `10.1145/3540250.3549098`, 13 trang |
| Bài toán | Sửa lỗ hổng tự động ở mức function C: vulnerable function → repaired function |
| Mô hình | CodeT5-base (T5 encoder–decoder, 12+12 layer, 768 hidden, 12 head) + BPE |
| Dữ liệu | CVEfixes + BigVul, 8.482 dòng (nhưng chỉ **6.004 cặp source–target duy nhất**) |
| Metric | `%Perfect Prediction` = exact match với ground truth trong top-k beam |
| Kết quả headline | **44%** (745/1.706) với beam 50; VRepair 23%, CodeBERT 31% |
| Tài nguyên công khai | Repo GitHub, model HF `MickyMike/VulRepair` (892 MB), dataset HF, Zenodo |
| Rubric | 1đ bối cảnh + 3đ phương pháp + **5đ tái hiện & phân tích** + 1đ bonus |
| Hình thức | 15 phút thuyết trình + demo, 5 phút Q&A, không quá giờ |
| Máy local | GTX 1650 **4 GB** → không đủ train; chỉ đủ smoke/demo |
| GPU đề xuất | Kaggle **T4 x2 16 GB**, 30 h/tuần, session tối đa 12 h |
| Thời gian train | 75 epoch ≈ 5,8 h trên RTX 3090; **best val loss ở epoch ~23**, có thể early-stop ~35 epoch |
| Rủi ro lớn nhất | Dataset leakage + split mismatch + retrain variance (xem mục 9) |
| Thứ tự làm | Inference tái hiện → train → ablation → phân tích → bonus → demo/slide |

**Chiến lược ngắn gọn:** đừng train ngay. Chạy inference với model đã release để chứng minh pipeline và tái hiện 44% trước; sau đó mới train trên Kaggle. Cách này giảm rủi ro nhất và vẫn đáp ứng đúng rubric “tái hiện các thí nghiệm trong bài báo”.

---

## 1. Đề tài & tiêu chí đánh giá

### 1.1. Định danh đề tài

| Trường | Giá trị |
|---|---|
| STT / Mã đề tài | 57 / **CK57** |
| Tên đề tài | VulRepair: a T5-based automated software vulnerability repair |
| Link paper | https://dl.acm.org/doi/abs/10.1145/3540250.3549098 |
| Link code | https://github.com/awsm-research/VulRepair |
| Chủ đề trong danh sách | Code Repairing |
| Paper PDF local | `docs/3540250.3549098.pdf` |
| Tác giả | Michael Fu, Chakkrit Tantithamthavorn, Trung Le, Van Nguyen, Dinh Phung |
| Hội nghị | ESEC/FSE ’22, Singapore, 14–18/11/2022 |

### 1.2. Rubric đồ án cuối kì

Theo file danh sách đề tài của lớp NT521:

| STT | Tiêu chí | Điểm | Hệ quả cho nhóm CK57 |
|---|---|---:|---|
| 1 | Hiểu rõ ngữ cảnh, vai trò, vấn đề của bài toán & kỹ năng thuyết trình | 1 | Phải mở đầu bằng motivation: tại sao AVR cần thiết, ai dùng, metric đo gì |
| 2 | Nắm bắt và giải thích được phương pháp – kỹ thuật | 3 | Phải giải thích được BPE, CodeT5 pretraining, T5 relative position, beam search, exact match |
| 3 | Hiện thực và demo (bài báo **có** mã nguồn công khai): tái hiện thí nghiệm + biện luận ưu/nhược | 5 | Bắt buộc chạy lại được ít nhất RQ1; nên thêm 1 ablation; phải có phân tích ưu/nhược và số liệu |
| 4 | Điểm cộng xuất sắc: thực nghiệm bổ sung trên kịch bản/dữ liệu mới, hoặc cải tiến phương pháp | 1 | Dedup split, CVE/project-disjoint evaluation, reranking, hoặc LLM baseline |

**Hình thức báo cáo:** mỗi nhóm 15 phút (thuyết trình + demo), không được vượt thời gian; sau đó Q&A 5 phút. Vắng buổi báo cáo = 0 điểm đồ án.

**Kết luận về mức độ ưu tiên:**

1. Tái hiện được **RQ1 (44%)** — đây là mốc “sống còn” của 5 điểm.
2. Tái hiện thêm **RQ4 ablation** (44 / 35 / 30 / 1) hoặc ít nhất một nhánh (BPE hoặc pretraining) — tăng độ tin cậy.
3. Có **phân tích ưu/nhược + số liệu tự đo**, không chỉ đọc số trong paper.
4. Bonus nên chọn hướng **rẻ, có số liệu, gắn với phát hiện của nhóm** (dedup / CVE-disjoint), không chọn hướng train thêm model lớn nếu thời gian hạn chế.

---

## 2. Bài toán: Automated Vulnerability Repair (AVR)

### 2.1. Định nghĩa

Cho một function C đang chứa lỗ hổng (đã được khoanh vùng bởi `<S2SV_StartBug>…<S2SV_EndBug>`), sinh ra phiên bản đã sửa (ground truth được bao bởi `<S2SV_ModStart>…<S2SV_ModEnd>`).

Đây là bài toán **Neural Machine Translation (NMT)** dạng `code → code`:

$$
f_\theta: X_i \rightarrow Y_i
$$

Trong đó $X_i = [x_1,\dots,x_n]$ là chuỗi token của function lỗ hổng, $Y_i = [y_1,\dots,y_m]$ là chuỗi token của bản sửa. Mục tiêu huấn luyện là cực đại hóa:

$$
\prod_{i=1}^{m} p(y_i \mid H, y_1,\dots,y_{i-1})
$$

với $H$ là hidden state của encoder.

### 2.2. Input/output thực tế trong repo

Một dòng dữ liệu có 7 cột:

```text
cwe_id, source, target, project_and_commit_id, cve_id, original_address, time
```

Ví dụ rút gọn (CVE-2016-9533, CWE-787):

```c
// source (đã rút gọn)
CWE-787 int TIFFFlushData1 ( TIFF * tif ) {
  ...
  if ( ! TIFFAppendToStrip ( ... ) )
    <S2SV_StartBug> return ( 0 ) ; <S2SV_EndBug>
  ...
}

// target (đã rút gọn)
<S2SV_ModStart> tif_rawcc ) ) { ... <S2SV_ModStart> 0 ) ; }
```

Lưu ý: paper in ra các tag minh họa `<StartLoc>`, `<EndLoc>`, `<ModStart>`, `<ModEnd>`; **code và dữ liệu thật dùng** `<S2SV_StartBug>`, `<S2SV_EndBug>`, `<S2SV_ModStart>`, `<S2SV_ModEnd>`, `<S2SV_blank>`. Khi thuyết trình nên nói rõ đây là các special token được thêm vào tokenizer để không bị BPE tách nhỏ.

### 2.3. Metric: %Perfect Prediction

Với mỗi function test, model sinh ra $k$ candidate bằng beam search. Một function được tính là **perfect** nếu **có ít nhất một** candidate trùng **chính xác từng token/chuỗi** với ground truth.

$$
\%PP = \frac{\#\{\text{function có ít nhất 1 candidate đúng}\}}{\#\{\text{function test}\}}
$$

Trong paper:

- Beam width $\beta = 50$ → 50 candidate/function.
- Test set: **1.706 function**.
- 44% ⇒ **745 function** được sửa đúng (745/1706 = 43,67%).
- Top-1 (beam 1): 30% (513 function); top-5: 41%; top-50: 44%.

**Điểm yếu của metric:** exact match không chứng minh patch đúng ngữ nghĩa. Dataset không có test case, nên paper không đo “plausible patch” hay “semantically correct patch”. Đây là một luận điểm quan trọng khi phân tích ưu/nhược.

### 2.4. Vì sao bài toán khó

- Code có cấu trúc, phụ thuộc ngữ cảnh, không như ngôn ngữ tự nhiên.
- Function dài (>512 token) bị T5 cắt bớt.
- Nhiều lỗ hổng hiếm (rare CWE), ít mẫu.
- Patch có thể cần token mới không xuất hiện trong source (OOV).
- Không có test case để xác nhận patch chạy đúng.
- Dữ liệu có nhiễu nhãn và trùng lặp (xem mục 4.4).

---

## 3. Phương pháp VulRepair

### 3.1. Kiến trúc tổng thể

```mermaid
flowchart LR
    A["Vulnerable C function<br/>(+ CWE, bug markers)"] --> B["BPE tokenizer<br/>(CodeT5, subword)"]
    B --> C["Token IDs<br/>max 512"]
    C --> D["CodeT5 encoder<br/>12 layers, relative position"]
    D --> E["CodeT5 decoder<br/>12 layers, masked self-attention"]
    E --> F["Linear + softmax<br/>vocab distribution"]
    F --> G["Beam search<br/>β = 50"]
    G --> H["50 repair candidates"]
    H --> I["Exact-match evaluation<br/>%Perfect Prediction"]
```

### 3.2. BPE tokenization (thay cho word-level + copy)

- Dùng tokenizer của CodeT5, học BPE trên CodeSearchNet + C/C# (8 ngôn ngữ, 8,35 triệu function).
- Token hiếm được tách thành các subword có nghĩa; token phổ biến được giữ nguyên.
- Ví dụ: `IsValidSize` → `["IsValid", "Size"]`.
- Thêm 5 special token: `<S2SV_StartBug>`, `<S2SV_EndBug>`, `<S2SV_blank>`, `<S2SV_ModStart>`, `<S2SV_ModEnd>`; `resize_token_embeddings` để model học embedding cho chúng.
- Vì sao quan trọng: VRepair dùng word-level + copy mechanism; copy không thể sinh token **không có trong source**. BPE có thể ghép subword mới → xử lý OOV tốt hơn.
- Bằng chứng ablation: BPE +9 điểm %PP (44% vs 35%) trên cùng CodeT5.

### 3.3. CodeT5 pretraining

- CodeT5-base được pretrain trên **CodeSearchNet + C/C#**: 8,35 triệu function, 8 ngôn ngữ (Ruby, JavaScript, Go, Python, Java, PHP, C, C#).
- Pretraining giúp encoder/decoder có biểu diễn code tốt hơn nhiều so với train from scratch trên 23.607 function của VRepair.
- Ablation: pretraining đóng góp **+14 điểm %PP** (44% vs 30% khi bỏ pretraining, vẫn giữ BPE+T5).
- Đây là thành phần quan trọng nhất trong 3 thành phần (pretraining, BPE, T5).

### 3.4. T5 encoder–decoder với relative position

- 12 encoder block + 12 decoder block.
- `d_model = 768`, `d_ff = 3072`, `num_heads = 12`, `d_kv = 64`.
- Mỗi block: LayerNorm → self-attention → residual → LayerNorm → FFN → residual.
- Decoder có thêm **masked self-attention** (chỉ nhìn về trước) và **encoder–decoder cross-attention**.
- Khác VRepair (vanilla Transformer, absolute position): VulRepair dùng **relative position encoding** trong self-attention. Công thức:

$$
\text{Attention}(Q,K,V) = \text{softmax}\left(\frac{Q(K+P)^T}{\sqrt{d_k}}\right)(V+P)
$$

với $P$ là biểu diễn vị trí tương đối giữa cặp token. Cách này giúp model học quan hệ khoảng cách giữa các token tốt hơn.

- Multi-head:

$$
\text{MultiHead}(Q,K,V) = \text{Concat}(\text{head}_1,\dots,\text{head}_h)W^O
$$

### 3.5. Huấn luyện

| Siêu tham số | Giá trị |
|---|---|
| Base model | `Salesforce/codet5-base` |
| Loss | Cross-entropy trên từng vị trí token |
| Optimizer | AdamW |
| Learning rate | `2e-5`, linear schedule |
| Warmup | 20% tổng steps (`max_steps // 5`) |
| Max grad norm | `1.0` |
| Epochs | 75 |
| Train batch size | **4** (theo `train.log` và issue #4; M1 README ghi 8 — xem mục 9) |
| Eval batch size | 4 |
| Encoder max length | 512 |
| Decoder max length | 256 |
| Seed | `123456` |
| Chọn checkpoint | Eval loss thấp nhất trên validation set (không dùng test) |
| Phần cứng paper | NVIDIA RTX 3090, ~5 h |

**Điểm rất quan trọng khi lập kế hoạch:** trong `train.log` của tác giả, validation loss đạt tốt nhất **0.2555 ở epoch ~23**; 51 epoch sau đó không cải thiện (overfit). Vì vậy:

- Chạy đủ 75 epoch để trung thành paper là tốt, nhưng **không bắt buộc** để lấy checkpoint tốt.
- Có thể dùng **early stopping** (patience 10–15) quanh epoch 35, tiết kiệm ~50% thời gian GPU.
- Nếu chạy đủ 75 epoch, phải giữ checkpoint tốt nhất, không lấy epoch cuối.

### 3.6. Inference

- Beam search với `num_beams = 50`, `num_return_sequences = 50`, `max_length = 256`.
- Với mỗi function, so sánh từng candidate với ground truth sau khi `clean_tokens` (bỏ `<pad>`, `<s>`, `</s>`, strip).
- Nếu có candidate trùng → đánh dấu đúng; ngược lại lấy candidate đầu làm raw prediction.
- Thời gian inference lớn vì beam 50 × 1.706 function; nên chạy trên GPU, batch 1.

### 3.7. So sánh với baseline

| Thành phần | VRepair | CodeBERT | VulRepair |
|---|---|---|---|
| Tokenization | Word-level + copy | BPE | BPE |
| Pretraining | Bug-fix corpus nhỏ (23.607 function) | CodeSearchNet (PL/NL) | CodeSearchNet + C/C# (8,35M function) |
| Architecture | Vanilla Transformer (absolute position) | Encoder-only BERT + decoder | T5 encoder–decoder (relative position) |
| %PP (paper) | 23% | 31% | **44%** |

Lưu ý: README của repo ghi VRepair 21% trong bảng RQ1, còn paper ghi 23%. Khi báo cáo nên dùng số paper và ghi chú discrepancy.

---

## 4. Dữ liệu

### 4.1. Nguồn

- **CVEfixes** — Bhandari et al., 2021: tự động thu thập vulnerability + fix từ open-source software.
- **BigVul** — Fan et al., 2020: C/C++ vulnerability dataset với code changes và CVE summaries.
- Hai dataset được **Chen et al. (VRepair)** tiền xử lý thành cặp `source` (vulnerable function) / `target` (fixed function).
- VulRepair dùng phiên bản đã qua tiền xử lý của VRepair, gộp lại và chia split.

### 4.2. Thống kê paper

| Thuộc tính | Giá trị |
|---|---|
| Số vulnerability fixes | 8.482 |
| Số project | 1.754 |
| Số CWE | 180+ |
| Khoảng thời gian | 1999–2021 |
| Function length (token) | Q1 138 / median 280 / Q3 593 / avg 586 |
| Repair length (token) | Q1 12 / median 24 / Q3 48 / avg 55 |
| Cyclomatic complexity | Q1 3 / median 8 / Q3 19 / avg 23 |
| Split paper | 70% train / 10% validation / 20% test |
| Test set | **1.706** function |

### 4.3. Audit dữ liệu thực tế (nhóm tự chạy)

Các số dưới đây được kiểm tra trực tiếp từ CSV trong repo và dataset HF ngày 2026-11-10:

| Kiểm tra | Kết quả |
|---|---|
| Tổng số dòng `whole.csv` | 8.482 |
| Số cặp `(source, target)` duy nhất | **6.004** |
| Số dòng dư do trùng cặp | **2.478** (29,2% số dòng) |
| Split repo `data/fine_tune_data/` | 5.937 train / 839 val / 1.706 test |
| Split HF `MickyMike/cvefixes_bigvul` | 6.776 train / 1.706 test |
| Test set HF trùng cặp với train HF | **797 / 1.706 = 46,7%** |
| Test set repo trùng cặp với train repo | **678 / 1.706 = 39,7%** |
| Số CWE trong test HF | 74 (38 CWE có <5 mẫu) |
| CWE nhiều nhất trong test HF | CWE-119 (386), CWE-125 (170), CWE-20 (152), CWE-000 (121), CWE-264 (71) |
| Giao giữa test repo và test HF | chỉ **477 / 1.706 cặp** |

**Phát hiện quan trọng:** repo có 2 bộ test khác nhau:

1. `data/fine_tune_data/test.csv` — split cũ, dùng cho các script đọc file CSV (M7, M8, M9, M10…).
2. Dataset HF `MickyMike/cvefixes_bigvul` split `test` — split mới, được `vulrepair_main.py` (M1) nạp trực tiếp.

Hai bộ này chỉ trùng 477 cặp. Khi đánh giá M1, **phải dùng đúng bộ test mà code M1 nạp** (HF split `test`), nếu không sẽ so sánh sai. Nhóm đã kiểm tra: multiset `(source, target)` của file raw predictions chính thức trùng khớp với **HF test** (không phải `data/fine_tune_data/test.csv`). Vì vậy:

> **Kết luận:** con số 44% trong paper tương ứng với **HF test split hiện tại** (1.706 dòng). `data/fine_tune_data/test.csv` là split cũ/dùng cho các model khác, không dùng để đối chiếu M1.

### 4.4. Vấn đề chất lượng dữ liệu (rất quan trọng)

Repo có cảnh báo “Data Duplication Alert” trỏ đến nghiên cứu ACSAC 2024 của Yadav & Wilson:

- Khi loại bỏ duplicate khỏi test (so với train), độ chính xác của VulRepair giảm từ **44% xuống ~9%**.
- Khi loại bỏ duplicate khỏi train (so với test), độ chính xác còn **~13%**.
- Trong phân tích top-10 CWE nguy hiểm: **56% mẫu bị gán nhãn sai**, **44% mẫu không đầy đủ**, chỉ **31%** vừa đúng nhãn vừa đầy đủ.

Nhóm tự xác nhận mức độ leakage: **797/1.706 (46,7%)** cặp test HF có bản sao chính xác trong train HF. Đây không phải lỗi nhỏ; nó giải thích phần lớn khoảng cách giữa “44%” và hiệu năng thực tế trên lỗ hổng chưa thấy.

**Hệ quả cho đồ án:**

- Không được chỉ báo cáo “44%” như một thành tích. Phải trình bày **cả bối cảnh leakage** và, nếu có thể, **đo lại trên tập dedup**.
- Đây là hướng bonus mạnh nhất, tốn ít GPU: đánh giá model đã release trên test set đã loại các cặp trùng train.
- Cũng là câu trả lời cho câu hỏi Q&A kiểu “tại sao 44% nhưng thực tế kém?”.

### 4.5. Các file dữ liệu trong repo

| File | Kích thước | Vai trò |
|---|---:|---|
| `data/fine_tune_data/train.csv` | 21,1 MB | 5.937 dòng train (split cũ) |
| `data/fine_tune_data/val.csv` | 2,8 MB | 839 dòng validation |
| `data/fine_tune_data/test.csv` | 5,8 MB | 1.706 dòng test (split cũ) |
| `data/fine_tune_data/whole.csv` | 29,7 MB | 8.482 dòng gộp |
| `data/VulRepair_raw_predictions/vulrepair_raw_preds_for_cve_fixes_test.csv` | 6,5 MB | raw predictions chính thức, 1.706 dòng, 745 correct |
| `data/cyclomatic_complexity/cve_fixes_whole_wt_cc.csv` | 29,8 MB | whole + nhãn CC do Joern tính |
| `data/descriptive_statistics/descriptive_stat.py` | — | script thống kê mô tả |

---

## 5. Kết quả trong paper

### 5.1. RQ1 — Accuracy

| Approach | %Perfect Prediction |
|---|---:|
| **VulRepair** | **44%** |
| CodeBERT | 31% |
| VRepair | 23% |

VulRepair hơn CodeBERT 13 điểm, hơn VRepair 21 điểm. Paper cũng nói “91% accuracy improvement” so với VRepair (tính theo tỷ lệ tương đối 44/23).

### 5.2. RQ2 — Pretraining

| Model | Pretraining corpus | %PP |
|---|---|---:|
| T5 | PL/NL (VulRepair) | **44%** |
| T5 | No pretraining | 30% |
| T5 | NL only | 6% |
| BERT | PL/NL (CodeBERT) | 31% |
| BERT | No pretraining | 29% |
| BERT | NL only | 1% |

Kết luận: pretraining trên code (PL/NL) cải thiện 30–38 điểm %PP; T5 tốt hơn BERT 13 điểm khi cùng pretraining.

### 5.3. RQ3 — Tokenization

| Model | Subword (BPE) | Word-level |
|---|---:|---:|
| VulRepair (CodeT5) | **44%** | 35% |
| VRepair (vanilla Transformer) | 34% | 23% |
| CodeBERT | 31% | 17% |

Kết luận: BPE cải thiện 9–14 điểm %PP tùy kiến trúc.

### 5.4. RQ4 — Ablation các thành phần

| Variant | %PP |
|---|---:|
| Pre-training + BPE + T5 (VulRepair) | **44%** |
| Pre-training + Word-level + T5 | 35% |
| No pre-training + BPE + T5 | 30% |
| No pre-training + Word-level + T5 | **1%** |

Kết luận: pretraining là thành phần quan trọng nhất (+14 điểm); BPE +9 điểm; nếu thiết kế T5 không đúng, hiệu năng sụp còn 1%.

### 5.5. Phân tích bổ sung

| Phân tích | Kết quả |
|---|---|
| Top-10 CWE nguy hiểm | 38% (171/449); CWE-416 53%, CWE-20 45%, CWE-78 33% |
| Toàn bộ test | 745/1.706 = 44% |
| Function <500 token | 64–77% |
| Function >500 token | 32% (do T5 window 512) |
| Repair <10 token | 63–77% |
| Repair >10 token | <60% |
| Cyclomatic complexity <20 | 53% / 46% |
| Cyclomatic complexity >20 | 29% / 24% / 13% |
| OOV (có token mới trong target) | 627/1.706 = 37% |
| OOV được sửa đúng | 37% trong nhóm OOV; VRepair 0% |
| Beam 1 / 5 / 50 | 30% / 41% / 44% |

---

## 6. Replication package

### 6.1. Cấu trúc repo

```text
VulRepair/
├── M1_VulRepair_PL-NL/          # VulRepair: BPE + PL/NL pretrain + T5
│   ├── vulrepair_main.py
│   ├── train.log
│   └── vulrepair_raw_predictions/
├── M2_CodeBERT_PL-NL/           # CodeBERT baseline
├── M3_T5_no_pretrain_subword/   # T5, no pretrain, BPE
├── M4_T5_base_NL/               # T5, NL pretrain, BPE
├── M5_BERT_no_pretrain_subword/ # BERT, no pretrain, BPE
├── M6_BERT_base_NL/             # BERT, NL pretrain, BPE
├── M7_CodeT5_word_level/        # CodeT5, PL/NL, word-level
├── M8_VRepair_subword/          # vanilla Transformer + BPE
├── M9_CodeBERT_word_level/      # CodeBERT, word-level
├── M10_T5_no_pretrain_word_level/ # T5, no pretrain, word-level
├── data/
│   ├── fine_tune_data/          # train/val/test/whole CSV
│   ├── VulRepair_raw_predictions/
│   ├── cyclomatic_complexity/
│   └── descriptive_statistics/
└── requirements.txt
```

### 6.2. Mapping model ↔ RQ

| Model | Thành phần | RQ |
|---|---|---|
| **M1 (VulRepair)** | BPE + PL/NL pretrain + T5 | RQ1–RQ4 |
| M2 (CodeBERT) | BPE + PL/NL pretrain + BERT | RQ1–RQ3 |
| M3 | BPE + no pretrain + T5 | RQ2, RQ4 |
| M4 | BPE + NL pretrain + T5 | RQ2 |
| M5 | BPE + no pretrain + BERT | RQ2 |
| M6 | BPE + NL pretrain + BERT | RQ2 |
| M7 | word-level + PL/NL + T5 | RQ3, RQ4 |
| M8 | BPE + vanilla Transformer | RQ3 |
| M9 | word-level + PL/NL + BERT | RQ3 |
| M10 | word-level + no pretrain + T5 | RQ4 |

### 6.3. Tài nguyên công khai

| Tài nguyên | Link | Ghi chú |
|---|---|---|
| Code | https://github.com/awsm-research/VulRepair | MIT license |
| Model M1 | https://huggingface.co/MickyMike/VulRepair | `pytorch_model.bin` **892 MB** |
| Dataset | https://huggingface.co/datasets/MickyMike/cvefixes_bigvul | 8.482 dòng, 2 split |
| Zenodo | https://doi.org/10.5281/zenodo.7080271 | zip 35 MB |
| Checkpoint M2–M10 | Google Drive folder (trong README) | dùng `gdown` |
| Raw predictions | `M1_.../vulrepair_raw_predictions/` | 745 correct |

### 6.4. Lệnh inference M1 (inference-only)

```bash
git clone https://github.com/awsm-research/VulRepair.git
cd VulRepair/M1_VulRepair_PL-NL
mkdir -p raw_predictions          # script ghi file vào đây, repo không có sẵn thư mục
python vulrepair_main.py \
  --output_dir=./saved_models \
  --model_name=model.bin \
  --tokenizer_name=MickyMike/VulRepair \
  --model_name_or_path=MickyMike/VulRepair \
  --do_test \
  --encoder_block_size 512 \
  --decoder_block_size 256 \
  --num_beams=50 \
  --eval_batch_size 1
```

Kỳ vọng: log `Test Accuracy: 0.4367` (≈ 44%), file `raw_predictions/VulRepair_raw_preds.csv`, 1.706 dòng.

**Lưu ý:** script dùng `datasets.load_dataset("MickyMike/cvefixes_bigvul", split="test")` — cần Internet lần đầu. Nếu HuggingFace bị chặn, tải `test.csv`/`train.csv` từ HF và patch loader.

### 6.5. Lệnh train M1

```bash
cd VulRepair/M1_VulRepair_PL-NL
python vulrepair_main.py \
  --model_name=model.bin \
  --output_dir=./saved_models \
  --tokenizer_name=Salesforce/codet5-base \
  --model_name_or_path=Salesforce/codet5-base \
  --do_train \
  --epochs 75 \
  --encoder_block_size 512 \
  --decoder_block_size 256 \
  --train_batch_size 4 \
  --eval_batch_size 4 \
  --learning_rate 2e-5 \
  --max_grad_norm 1.0 \
  --evaluate_during_training \
  --seed 123456 2>&1 | tee train.log
```

Sau khi train, chạy inference với `--model_name_or_path=Salesforce/codet5-base` để script load `saved_models/checkpoint-best-loss/model.bin`.

### 6.6. Các điểm lệch giữa README, code và paper

| Điểm | README | Code / log | Kết luận |
|---|---|---|---|
| Train batch size | M1 README ghi 8; root README ghi 4 | `train.log`: 1.485 step/epoch với 5.937 mẫu ⇒ batch 4 | Dùng **4**; issue #4 tác giả cũng xác nhận 4 |
| Test set | README nói chạy M1 | Code nạp HF split `test` | Dùng **HF test**, không dùng `data/fine_tune_data/test.csv` |
| VRepair %PP | README bảng RQ1 ghi 21% | Paper ghi 23% | Báo cáo theo paper, ghi chú README |
| Số mẫu | Paper nói 8.482 fixes | Thực tế 8.482 dòng, 6.004 cặp unique | Nêu rõ trong phần dataset |
| Output dir | README không nhắc | Code ghi `./raw_predictions/...` | Phải `mkdir -p raw_predictions` |
| Test loader | M1 code hard-code HF dataset | Các model khác đọc CSV | Không dùng chung test file giữa M1 và M7–M10 |

---

## 7. Môi trường & hạ tầng

### 7.1. Máy local hiện tại

| Thành phần | Giá trị |
|---|---|
| GPU | NVIDIA GeForce GTX 1650, **4 GB VRAM** |
| Driver / CUDA | 595.104.02 / CUDA 13.2 |
| Python hệ thống | **3.14.7** (quá mới cho stack pin của paper) |
| `uv` | có sẵn tại `~/.local/bin/uv` |
| Disk trống | ~72 GB |
| Kaggle CLI | 2.2.5, đã auth user `tdwuyn` |

**Kết luận:**

- Không train trên máy local (4 GB < 8 GB khuyến nghị, và 75 epoch sẽ rất chậm).
- Có thể dùng local cho **smoke test inference** với batch 1, beam nhỏ (1–5), fp16; hoặc demo CPU (chậm).
- Nên tạo môi trường Python 3.9/3.10 bằng `uv`, không dùng Python 3.14.

### 7.2. Kaggle

| Thành phần | Giá trị |
|---|---|
| GPU | T4 x2 (16 GB mỗi GPU) hoặc P100 (16 GB) |
| RAM | ~29 GB |
| GPU quota | ~30 h/tuần (có thể thay đổi) |
| Session tối đa | 12 h (GPU), TPU 9 h |
| Output | `/kaggle/working`, tối đa ~20 GB |
| Internet | phải bật `enable_internet: true` |
| CLI | `kaggle kernels push/status/output` |

**Khuyến nghị:** dùng **T4 x2**; nếu code chưa hỗ trợ 2 GPU, vẫn dùng 1 T4 và early-stop ~35 epoch (ước tính 6–10 h), hoặc patch `DataParallel` để dùng 2 GPU.

### 7.3. Hai lựa chọn môi trường

| | Exact stack (ưu tiên tái hiện) | Modern stack (ưu tiên tốc độ) |
|---|---|---|
| Python | 3.9.7 | 3.10/3.11 |
| PyTorch | 1.10.2+cu113 | 2.x + CUDA 12 |
| Transformers | 4.19.1 | 4.4x |
| Datasets | 2.0.0 | 2.x/3.x |
| Ưu điểm | Giống paper/repo nhất | Cài nhanh, hỗ trợ AMP, ít lỗi wheel |
| Nhược điểm | Wheel cũ, Python 3.9, có thể lỗi driver | Có thể lệch số liệu nhỏ |
| Dùng khi | Chạy headline reproduction | Train/thử nghiệm, demo |

**Quy tắc:** nếu dùng modern stack, phải chạy **inference với model released** và đối chiếu %PP với 44% trước khi tin kết quả train. Nếu lệch lớn, quay lại exact stack.

### 7.4. Ước lượng tài nguyên

| Việc | RTX 3090 (paper) | T4 x1 (ước tính) | T4 x2 (ước tính) |
|---|---:|---:|---:|
| Train 75 epoch | ~5 h (paper; author log ~5,8 h) | ~20–25 h (quá 12 h) | ~10–13 h (sát giới hạn) |
| Train ~35 epoch (early stop) | ~2,7 h | ~9–12 h | ~5–7 h |
| Inference beam 50, 1.706 mẫu | ~1–2 h | ~2–4 h | ~2–4 h (1 GPU) |
| Ablation inference (M3/M7) | ~1–2 h/model | ~2–4 h/model | ~2–4 h/model |

**Chiến lược budget:**

- Session 1: train ~35–40 epoch với early stopping (5–7 h trên T4 x2), lưu checkpoint.
- Session 2: inference test (2–4 h) + có thể chạy ablation inference.
- Tổng ~10–12 h/tuần, nằm trong quota 30 h.

---

## 8. Quy trình bắt đầu — “mọi người thường làm thế nào”

Đây là playbook thực tế cho một paper có code công khai. Thứ tự được thiết kế để **luôn có kết quả sớm** và giảm rủi ro.

### Bước 0 — Đọc và chốt phạm vi (0,5 ngày)

- Đọc paper 1 lần, ghi lại 4 RQ + metric + 3 thành phần.
- Đọc README, M1 README, `vulrepair_main.py`.
- Chốt phạm vi tối thiểu: **RQ1 + RQ4**; phạm vi mong muốn: RQ1–RQ4 nếu kịp.
- Tạo bảng “paper claim ↔ cách kiểm chứng ↔ artifact”.

### Bước 1 — Setup repo & môi trường (0,5 ngày)

```bash
cd /home/dwyn/Documents/proj/pwn-proj
git clone https://github.com/awsm-research/VulRepair.git upstream/VulRepair
uv python install 3.10
uv venv --python 3.10 .venv
source .venv/bin/activate
# exact stack (nếu chọn):
pip install -r upstream/VulRepair/requirements.txt
# hoặc modern stack:
pip install torch transformers datasets pandas scikit-learn tqdm tensorboard
```

**Definition of Done:** import được `torch`, `transformers`; `torch.cuda.is_available()` đúng; model `MickyMike/VulRepair` load được.

### Bước 2 — Data audit (0,5 ngày)

- Tải 4 CSV trong `data/fine_tune_data/`.
- Đếm dòng, cột, split.
- Đếm unique `(source,target)`, duplicate, leakage test↔train.
- Đối chiếu HF test với repo test; xác nhận M1 dùng HF test.
- Lưu kết quả vào `artifacts/data-audit/`.

**Definition of Done:** tái tạo được bảng ở mục 4.3 bằng một script duy nhất; có checksum file.

### Bước 3 — Inference reproduction (1–2 ngày)

- Chạy M1 inference với model released, beam 50, trên test HF.
- Kỳ vọng 44% (745/1.706). Nếu lệch:
  - Kiểm tra đúng test split.
  - Kiểm tra tokenizer added tokens và `resize_token_embeddings`.
  - Kiểm tra `clean_tokens`/whitespace.
  - Kiểm tra version transformers/torch.
- Chạy beam 1, 5, 10, 50 để tái hiện Figure 8.
- So sánh raw predictions với file chính thức (đếm correct, không so chuỗi thô).

**Definition of Done:** có log + CSV + bảng %PP theo beam; chênh lệch so với paper ≤1–2 điểm.

### Bước 4 — Training reproduction (3–5 ngày, chạy nền)

- Đưa code lên Kaggle kernel (script + metadata).
- Train với batch 4, lr 2e-5, seed 123456; early stopping patience 10–15 hoặc 75 epoch nếu đủ giờ.
- Lưu `checkpoint-best-loss/model.bin` + log + loss curve.
- Test checkpoint trên HF test.
- So sánh với 44%; ghi lại thời gian, GPU, version.

**Definition of Done:** có checkpoint tự train + test %PP; nếu lệch, có phân tích nguyên nhân (split, version, seed, thời gian train).

### Bước 5 — Ablation (2–3 ngày)

Ưu tiên **inference-only** với checkpoint có sẵn trên Google Drive:

- M2 (CodeBERT) → 31%
- M3 (no pretrain + BPE + T5) → 30%
- M7 (word-level + T5) → 35%
- M10 (no pretrain + word-level + T5) → 1%

Nếu checkpoint tải được, chạy đúng script của từng model; nếu không, chỉ train M3/M7 nếu còn quota.

**Definition of Done:** bảng RQ1/RQ4 có cột “paper”, “self-run”, “delta”; nhận xét.

### Bước 6 — Phân tích & ưu/nhược (1–2 ngày)

- Per-CWE %PP (top 10 + rare CWE).
- %PP theo độ dài function/repair, cyclomatic complexity.
- OOV analysis: bao nhiêu % test có token mới; model sửa được bao nhiêu.
- Error analysis: lấy 20–30 mẫu sai, phân loại lỗi (truncation, rare CWE, multi-line, token mới, syntax).
- So sánh với baseline (VRepair/CodeBERT) nếu có số.
- Viết ưu/nhược: BPE, pretraining, T5, exact match, data leakage, 512 window, cost.

**Definition of Done:** 3–5 figure/table + 1 trang nhận xét có dẫn chứng.

### Bước 7 — Bonus (2–4 ngày, optional nhưng nên làm)

Xem mục 10. Ưu tiên hướng không cần train:

- Dedup test set → đánh giá lại model released.
- CVE/project-disjoint test → đánh giá generalization.
- Demo CLI/UI + error taxonomy.

**Definition of Done:** có một thực nghiệm mới, số liệu trước/sau, kết luận rõ.

### Bước 8 — Demo, slide, báo cáo (3–5 ngày)

- Demo CLI: input function + CWE → top-k repair; so sánh ground truth.
- Slide 15 phút theo rubric.
- Tập dượt 2 lần, quay video backup.
- Chuẩn bị Q&A (xem mục 11.4).

**Definition of Done:** demo chạy được trên máy đã chuẩn bị; slide khớp thời gian; có backup.

---

## 9. Rủi ro & bẫy kỹ thuật

| # | Rủi ro | Bằng chứng / triệu chứng | Mức độ | Cách xử lý |
|---|---|---|---|---|
| 1 | Train lại không đạt 44% | Issue #4: retrain M1 được 29,48% | Cao | Dùng đúng split/seed/batch 4; ưu tiên inference model released; nếu retrain lệch, báo cáo trung thực + phân tích |
| 2 | Dùng sai test set | Repo test và HF test chỉ trùng 477 cặp | Cao | M1 dùng HF test; M7–M10 dùng CSV; ghi rõ trong báo cáo |
| 3 | Data leakage | 797/1.706 test HF trùng train; 678/1.706 test repo trùng train | Cao | Đo lại trên dedup; không overclaim 44% |
| 4 | Python 3.14 local | Stack pin cần Python 3.9 | Trung bình | Dùng `uv` tạo 3.9/3.10 |
| 5 | GPU local 4 GB | T5-base + beam 50 dễ OOM | Trung bình | Local chỉ smoke/demo; train trên Kaggle |
| 6 | Kaggle 12 h/session | 75 epoch có thể vượt | Trung bình | Early stopping ~35 epoch; checkpoint; chia session |
| 7 | Beam 50 rất chậm | 1.706 × 50 candidates | Trung bình | Chạy nền; batch 1; chỉ beam 50 cho headline, beam 5 cho demo |
| 8 | Exact-match whitespace | Raw predictions: 320/745 khớp chuỗi thô, 741/745 khớp sau khi bỏ whitespace | Trung bình | Dùng `correctly_predicted` hoặc so token IDs; không tự chấm lại bằng string equality |
| 9 | Thiếu thư mục `raw_predictions` | Script ghi file cuối test | Thấp | `mkdir -p raw_predictions` |
| 10 | `transformers.AdamW` bị remove | Modern stack | Thấp | Đổi sang `torch.optim.AdamW` |
| 11 | `torch.load` mặc định `weights_only=True` | PyTorch ≥2.6 | Thấp | `torch.load(..., weights_only=False)` |
| 12 | HF dataset load lỗi mạng | Kaggle/local | Thấp | Tải CSV về local, patch loader |
| 13 | Multi-GPU không hoạt động | Code hard-code `args.n_gpu = 1` | Thấp | Patch `torch.cuda.device_count()` hoặc dùng 1 GPU |
| 14 | Kết quả ablation không tải được | Google Drive hết quota/khóa | Trung bình | Tải sớm; mirror lên Kaggle Dataset |
| 15 | Nhãn CWE sai/nhiễu | ACSAC 2024: 56% mislabeled | Cao | Phân tích lỗi; không dùng CWE như chân lý tuyệt đối |

### 9.1. Về retrain variance

Issue #4 trên GitHub cho thấy một người retrain M1 chỉ đạt 29,48% (so với 44%). Tác giả trả lời: cập nhật code, dùng batch 4, và “thử chia lại split”. Điều này cho thấy:

- Kết quả phụ thuộc mạnh vào **split**, **seed**, **thời điểm checkpoint**, và **version thư viện**.
- Muốn tái hiện tốt nhất: dùng đúng code hiện tại (batch 4, `train_test_split(..., test_size=0.1238, random_state=42)`), đúng HF dataset, đúng seed 123456, và chọn checkpoint theo validation loss.
- Nếu vẫn lệch, **không giấu**. Báo cáo delta và phân tích. Giảng viên đánh giá quá trình + hiểu biết, không chỉ con số.

### 9.2. Về metric exact match

- Script so sánh chuỗi sau `clean_tokens`; tokenizer decode có thể thêm/bớt khoảng trắng.
- File raw predictions chính thức: nếu so thô chỉ 320/745 correct khớp; bỏ toàn bộ whitespace thì 741/745 khớp. 4 mẫu còn lệch có thể do candidate không được lưu.
- Khi tự đánh giá, nên so **token IDs** hoặc dùng cùng hàm `clean_tokens` như script; đừng tự normalize kiểu khác rồi kết luận model sai.

---

## 10. Hướng điểm cộng (bonus 1đ)

| Hướng | Việc làm | Chi phí | Kết quả kỳ vọng | Mức độ phù hợp |
|---|---|---|---|---|
| **A. Dedup evaluation** | Loại khỏi test các cặp `(source,target)` trùng train; đánh giá model released trên tập còn lại | Thấp (chỉ inference) | %PP giảm mạnh (paper ACSAC: ~9–13%); chứng minh leakage | ⭐⭐⭐⭐⭐ |
| **B. CVE/project-disjoint** | Chỉ giữ test sample có `cve_id`/project không xuất hiện trong train; đánh giá | Thấp | Đo generalization thực tế | ⭐⭐⭐⭐⭐ |
| **C. Retrain trên dedup** | Dedup toàn bộ, train lại M1, test trên dedup test | Cao (GPU) | Đường cong học sạch; so sánh với 44% | ⭐⭐⭐⭐ |
| **D. Reranking** | Sinh beam 50, rerank bằng static check (compile, CodeQL, pattern) hoặc retrieval | Trung bình | Cải thiện top-1 %PP | ⭐⭐⭐ |
| **E. LLM baseline** | So sánh với Qwen2.5-Coder-1.5B/7B hoặc CodeLlama trên cùng test | Cao (GPU) | Baseline hiện đại | ⭐⭐⭐ |
| **F. Demo UI + error taxonomy** | Gradio/CLI + phân loại lỗi | Thấp | Demo tốt, phân tích sâu | ⭐⭐⭐⭐ |

**Khuyến nghị:** làm **A + B + F** trước (không cần train, có số liệu mạnh). Nếu còn thời gian, làm **C** hoặc **D**.

### 10.1. Cách làm A (dedup) — chi tiết

1. Load train và test HF.
2. Tạo tập `train_pairs = {(source, target)}`.
3. Lọc test: bỏ các dòng có cặp nằm trong `train_pairs`.
4. Chạy inference trên tập đã lọc (hoặc lọc kết quả dự đoán có sẵn theo index).
5. Tính %PP trên tập sạch; so sánh với 44% trên tập gốc.

Kỳ vọng: %PP giảm rõ rệt. Đây là kết quả “đắt giá” vì nó kiểm chứng cảnh báo của repo và cho thấy nhóm hiểu dữ liệu.

### 10.2. Cách làm B (CVE/project-disjoint) — chi tiết

1. Lấy `cve_id` của train và test.
2. Giữ test sample có `cve_id` không có trong train.
3. Đánh giá %PP trên tập này.
4. Có thể làm tương tự theo `project_and_commit_id` (hoặc project name tách từ commit id).

Kỳ vọng: thấp hơn 44%; đo mức độ “học thuộc” của model.

---

## 11. Demo & thuyết trình

### 11.1. Cấu trúc 15 phút

| Phút | Nội dung | Rubric |
|---|---|---|
| 0–2 | Motivation: AVR là gì, vì sao cần, chi phí sửa lỗ hổng | 1đ |
| 2–5 | Bài toán, input/output, metric %PP, thách thức | 1đ + 3đ |
| 5–8 | Kiến trúc VulRepair: BPE, CodeT5 pretraining, T5 relative position, beam | 3đ |
| 8–10 | Dataset + kết quả paper (RQ1–RQ4) + baseline | 3đ + 5đ |
| 10–12 | **Demo**: nhập function lỗ hổng → top-k repair; so ground truth | 5đ |
| 12–14 | Tái hiện của nhóm: số %PP, delta, ablation; ưu/nhược; leakage | 5đ |
| 14–15 | Kết luận, bài học, hướng phát triển | 1đ |
| 15–20 | Q&A | — |

### 11.2. Demo tối thiểu

- CLI `demo.py`:
  - Input: một function C + CWE + markers (hoặc sample từ test set).
  - Load model released.
  - Sinh top-k (beam 5 cho nhanh, beam 50 nếu đủ thời gian).
  - In 3 candidate đầu + ground truth (nếu có).
  - Highlight khác biệt.
- Chuẩn bị 3 sample:
  1. Một sample model sửa đúng (dễ).
  2. Một sample model sửa sai (để phân tích).
  3. Một sample ngoài dataset (CVE mới hoặc function tự viết) — thể hiện giới hạn/generalization.
- Backup: video quay trước + notebook đã chạy sẵn.

### 11.3. Demo sample gợi ý

Từ test HF:

- CWE-787, CVE-2016-9533, source 552 ký tự, target 119 ký tự — sample nhỏ, dễ trình bày.
- CWE-20, CVE-2013-1798 — sample trung bình, minh họa multi-line patch.
- CWE-190, CVE-2016-5770 — sample có `<S2SV_blank>` trong string literal.

### 11.4. Câu hỏi Q&A thường gặp

| Câu hỏi | Trả lời ngắn |
|---|---|
| Vì sao dùng T5 mà không dùng GPT/CodeBERT? | T5 là encoder–decoder phù hợp `code→code`; CodeBERT encoder-only thiên về hiểu; ablation cho thấy T5 + PL/NL tốt hơn BERT 13 điểm |
| BPE giúp gì? | Giảm vocab, xử lý OOV; sinh được token mới không có trong source; +9 điểm |
| 44% có đáng tin? | Chỉ trên split có leakage; dedup còn ~9–13%; cần test case/mới dataset |
| Exact match có phản ánh đúng? | Không; patch có thể đúng ngữ nghĩa nhưng khác chuỗi; dataset không có test case |
| Tại sao function dài kém? | T5 window 512; phần >512 bị cắt |
| Beam 50 có thực tế? | Không; top-1 chỉ 30%; beam 50 cần analyst duyệt 50 candidate |
| Train mất bao lâu? | ~5,8 h trên 3090; best checkpoint ~epoch 23; có thể early-stop |
| Có thể áp dụng cho C++/Java? | Chưa; paper chỉ C; cần dataset và tokenizer phù hợp |
| Rủi ro đạo đức? | Đây là repair (defensive); không sinh exploit; chỉ dùng trên mã nguồn được phép |

---

## 12. Checklist nghiệm thu

### 12.1. Tái hiện

- [x] Clone repo, ghi lại commit hash (`dd5fc24`, `docs/RESULTS.md` §1).
- [x] Môi trường được tài liệu hóa (Python, torch, transformers, GPU).
- [x] Data audit tái tạo được (8.482 dòng, 6.004 unique, 797 leaked).
- [x] Inference M1 beam 50 → 746/1.706 = 43,73%, có CSV + verification.
- [x] Beam curve 1/5/10/50 → 30/41/42/44%.
- [x] Train M1 → checkpoint + test %PP (50,82%, dedup 25,85%); ghi delta so với paper.
- [x] Ablation M3/M7/M10 → 29,66/35,11/34,76%; ghi delta.
- [x] Phân tích per-CWE và độ dài hàm/bản vá (self-run). Complexity, OOV: chỉ trích paper.
- [ ] Error analysis 20–30 mẫu — chưa làm; có case study 5 hàm toy + 4 ví dụ thật (`docs/results/case_study.md`).

### 12.2. Bonus

- [x] Dedup evaluation → %PP trước/sau (43,73% → 25,41%).
- [x] CVE/project-disjoint evaluation → %PP (3,11% / 11,11%).
- [x] Demo CLI chạy được (`demo.sh`, `scripts/demo_walkthrough.sh`).
- [x] Kết luận trước/sau có số liệu.

### 12.3. Trình bày

- [x] Slide 15 phút, khớp rubric (`docs/SLIDES.md`, PDF `docs/SLIDES.pdf`).
- [x] Demo + backup video (`docs/demo/demo.mp4`).
- [ ] Tập dượt 2 lần, không quá giờ.
- [x] Q&A prep (`docs/NT521-RESEARCH.md` A10, 15 câu).
- [ ] Tài liệu tham khảo đầy đủ.

---

## 13. Nguồn tham khảo

### 13.1. Paper & artifact

1. Fu, M., Tantithamthavorn, C., Le, T., Nguyen, V., Phung, D. **VulRepair: A T5-Based Automated Software Vulnerability Repair.** ESEC/FSE 2022. DOI: https://doi.org/10.1145/3540250.3549098. PDF local: `docs/3540250.3549098.pdf`.
2. Replication repo: https://github.com/awsm-research/VulRepair.
3. Model: https://huggingface.co/MickyMike/VulRepair.
4. Dataset: https://huggingface.co/datasets/MickyMike/cvefixes_bigvul.
5. Zenodo artifact: https://doi.org/10.5281/zenodo.7080271.
6. Repo issues (retrain discrepancy, missing CSV): https://github.com/awsm-research/VulRepair/issues/4, `/issues/7`.
7. Data duplication alert: https://github.com/awsm-research/VulRepair#data-duplication-alert.

### 13.2. Dataset gốc

8. Bhandari, G., Naseer, A., Moonen, L. **CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from Open-Source Software.** PROMISE 2021. DOI: https://doi.org/10.1145/3475960.3475985. Repo: https://github.com/secureIT-project/CVEfixes.
9. Fan, J., Li, Y., Wang, S., Nguyen, T. N. **A C/C++ Code Vulnerability Dataset with Code Changes and CVE Summaries.** MSR 2020. DOI: https://doi.org/10.1145/3379597.3387501. Repo: https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset.

### 13.3. Baseline & nền tảng

10. Chen, Z., Kommrusch, S., Monperrus, M. **Neural Transfer Learning for Repairing Security Vulnerabilities in C Code.** IEEE TSE 2022. Repo: https://github.com/ASSERT-KTH/Vrepair. arXiv: https://arxiv.org/abs/2104.08308.
11. Feng, Z. et al. **CodeBERT: A Pre-Trained Model for Programming and Natural Languages.** EMNLP 2020. arXiv: https://arxiv.org/abs/2002.08155.
12. Wang, Y., Wang, W., Joty, S., Hoi, S. C. H. **CodeT5: Identifier-aware Unified Pre-trained Encoder-Decoder Models for Code Understanding and Generation.** EMNLP 2021. arXiv: https://arxiv.org/abs/2109.00859. HF: https://huggingface.co/Salesforce/codet5-base.
13. Raffel, C. et al. **Exploring the Limits of Transfer Learning with a Unified Text-to-Text Transformer (T5).** JMLR 2020. arXiv: https://arxiv.org/abs/1910.10683.
14. Vaswani, A. et al. **Attention Is All You Need.** NeurIPS 2017. arXiv: https://arxiv.org/abs/1706.03762.
15. Sennrich, R., Haddow, B., Birch, A. **Neural Machine Translation of Rare Words with Subword Units (BPE).** ACL 2016. arXiv: https://arxiv.org/abs/1508.07909.
16. Shaw, P., Uszkoreit, J., Vaswani, A. **Self-Attention with Relative Position Representations.** NAACL 2018. arXiv: https://arxiv.org/abs/1803.02155.

### 13.4. Phân tích độc lập & công cụ

17. Yadav, A. S., Wilson, J. N. **R+R: Security Vulnerability Dataset Quality Is Critical.** arXiv: https://arxiv.org/abs/2503.06387 (ACSAC 2024). Kết quả: VulRepair 44% → ~9%/13% sau dedup.
18. Joern — phân tích code property graph, dùng tính cyclomatic complexity: https://github.com/joernio/joern.
19. HuggingFace Transformers docs: https://huggingface.co/docs/transformers.
20. Kaggle GPU docs: https://www.kaggle.com/docs/efficient-gpu-usage.
21. Kaggle CLI docs: https://github.com/Kaggle/kaggle-api.

### 13.5. Ghi chú truy cập

- Paper PDF: đã có local.
- Repo/model/dataset: kiểm tra ngày **2026-11-10**.
- Số liệu audit dữ liệu: tự chạy trên CSV tải từ repo/HF ngày **2026-11-10**.
- Các con số paper: lấy từ PDF gốc, không phải từ blog/tóm tắt.

---

## 14. Phụ lục

### 14.1. Glossary

| Thuật ngữ | Nghĩa |
|---|---|
| AVR | Automated Vulnerability Repair — sửa lỗ hổng tự động |
| APR | Automated Program Repair — sửa bug tự động (tổng quát hơn) |
| NMT | Neural Machine Translation |
| BPE | Byte Pair Encoding — tokenization subword |
| OOV | Out-Of-Vocabulary — token không có trong vocab/source |
| %PP | %Perfect Prediction — tỷ lệ function có ít nhất 1 candidate exact match |
| CWE | Common Weakness Enumeration — phân loại điểm yếu |
| CVE | Common Vulnerabilities and Exposures — mã lỗ hổng cụ thể |
| Beam search | Tìm kiếm top-k chuỗi có xác suất cao |
| CodeT5 | Pretrained encoder–decoder cho code |
| Leakage | Dữ liệu test trùng/liên quan train, làm điểm cao giả |

### 14.2. File map sau khi hoàn tất (dự kiến)

```text
pwn-proj/
├── AGENTS.md
├── docs/
│   ├── 3540250.3549098.pdf
│   └── research/
│       ├── CK57-VulRepair-research.md
│       └── work-plan.md
├── upstream/VulRepair/          # clone, không commit
├── artifacts/
│   ├── data-audit/
│   ├── inference/
│   ├── training/
│   ├── ablations/
│   └── bonus/
├── demo/
└── scripts/
```

### 14.3. Lệnh kiểm tra nhanh dữ liệu

```python
import csv, collections

def load(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return list(csv.DictReader(f))

whole = load("data/fine_tune_data/whole.csv")
pairs = [(r["source"], r["target"]) for r in whole]
print("rows:", len(whole))
print("unique pairs:", len(set(pairs)))
print("duplicate rows:", len(pairs) - len(set(pairs)))

train = {(r["source"], r["target"]) for r in load("data/fine_tune_data/train.csv")}
test = load("data/fine_tune_data/test.csv")
leaked = sum(1 for r in test if (r["source"], r["target"]) in train)
print("test rows:", len(test), "leaked:", leaked, f"{leaked/len(test):.2%}")
```

### 14.4. Ba câu chốt để mở đầu báo cáo

1. “Mỗi năm có hơn 20.000 CVE mới; phân tích viên không đủ thời gian sửa tay từng function.”
2. “VulRepair biến bài toán sửa lỗ hổng thành bài toán dịch code→code, dùng CodeT5 pretrained và BPE, đạt 44% exact match trên 1.706 function.”
3. “Nhưng 44% đó được đo trên split có ~47% cặp test trùng train; nhóm chúng tôi tái hiện, đo lại trên tập sạch, và chỉ ra khoảng cách giữa con số paper và năng lực thực tế.”
