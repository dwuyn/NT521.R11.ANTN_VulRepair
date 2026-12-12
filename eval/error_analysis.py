#!/usr/bin/env python3
"""Error analysis of VulRepair beam-50 misses (released checkpoint, HF test).

1. Automatic features for all 1,706 rows (CodeT5 BPE tokenizer):
   bug location past the 512-token encoder window, number of hunks in the
   reference patch, tokens in the patch that never occur in the input,
   training frequency of the CWE.
2. A stratified random sample of misses (half leaked, half clean;
   `leaked_exact` from docs/results/bonus_splits.csv), dumped side by side
   for manual labelling into eval/error_analysis_labels.json.
3. Summary report docs/results/error_analysis.md (+ sample CSV).

For misses the upstream script stores only the top-1 beam, so labels judge
top-1 against the reference.

    .eval/venv39/bin/python eval/error_analysis.py
"""

import argparse
import difflib
import json
import os
import re

import pandas as pd
from transformers import RobertaTokenizer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTENT_TOKENS = 510  # encoder_block_size 512 minus <s> and </s>
TAGS = {"<S2SV_StartBug>", "<S2SV_EndBug>", "<S2SV_ModStart>", "<S2SV_ModEnd>",
        "<S2SV_blank>"}
C_KEYWORDS = set("""auto break case char const continue default do double else enum
extern float for goto if inline int long register restrict return short signed sizeof
static struct switch typedef union unsigned void volatile while bool true false NULL""".split())
# identifiers, numbers and string/char literals; operators and keywords are not "new"
NAME_OR_LITERAL = re.compile(r'^([A-Za-z_]\w*|\d[\w.]*|".*"|\'.*\')$')
LABELS = {
    "truncated": "chỗ lỗi nằm sau token 510, model không thấy",
    "multi_hunk_partial": "bản vá nhiều đoạn, top-1 thiếu/sai một phần",
    "new_tokens": "bản vá cần identifier/hằng số không có trong input",
    "near_miss": "gần đúng: tương đương ngữ nghĩa hoặc chỉ lệch 1–2 token / ranh giới đoạn",
    "wrong_strategy": "đúng vị trí nhưng sửa sai cách / sai điều kiện",
    "wrong_location": "sửa chỗ khác với bản vá đúng",
    "degenerate": "output suy biến: lặp, rỗng, cụt",
    "noisy_target": "bản vá đúng là refactor/thay đổi không suy ra được từ input",
}


def path(*p):
    return os.path.join(ROOT, *p)


def features(df, tok, train_cwe):
    rows = []
    for r in df.itertuples(index=False):
        src_tok = tok.tokenize(r.source)
        tgt_tok = tok.tokenize(r.target)
        bug_pos = src_tok.index("<S2SV_StartBug>") if "<S2SV_StartBug>" in src_tok else -1
        src_words = set(r.source.split())
        new = sorted({w for w in r.target.split()
                      if w not in src_words and w not in C_KEYWORDS
                      and not w.startswith("<S2SV_") and NAME_OR_LITERAL.match(w)})
        pred = "".join(r.raw_predictions.split())
        ref = "".join(r.target.split())
        rows.append({
            "row": r.row,
            "func_bpe": len(src_tok),
            "bug_pos": bug_pos,
            "bug_truncated": bug_pos >= CONTENT_TOKENS,
            "n_hunks": r.target.count("<S2SV_ModStart>"),
            "target_bpe": len(tgt_tok),
            "new_tokens": " ".join(new),
            "n_new_tokens": len(new),
            "cwe_train_n": int(train_cwe.get(r.cwe_id, 0)),
            "char_similarity": round(difflib.SequenceMatcher(None, pred, ref).ratio(), 3),
        })
    return pd.DataFrame(rows)


def pp_by(df, mask, name_true, name_false):
    out = []
    for name, m in ((name_true, mask), (name_false, ~mask)):
        sub = df[m]
        out.append(f"| {name} | {len(sub):,} | {int(sub.correctly_predicted.sum()):,} | "
                   f"{sub.correctly_predicted.mean():.1%} | {int((sub.correctly_predicted == 0).sum()):,} |")
    return out


def window(source, radius=400):
    i = source.find("<S2SV_StartBug>")
    j = source.find("<S2SV_EndBug>", max(i, 0))
    if i < 0:
        return source[:2 * radius] + (" …" if len(source) > 2 * radius else "")
    j = len(source) if j < 0 else j + len("<S2SV_EndBug>")
    lo, hi = max(0, i - radius), min(len(source), j + radius)
    return ("… " if lo else "") + source[lo:hi] + (" …" if hi < len(source) else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", default=path("docs/results/vulrepair_predictions_beam50.csv"))
    ap.add_argument("--splits", default=path("docs/results/bonus_splits.csv"))
    ap.add_argument("--train", default=path("data/hf/train.csv"))
    ap.add_argument("--tokenizer", default=path(".eval/assets/checkpoint"))
    ap.add_argument("--labels", default=path("eval/error_analysis_labels.json"))
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=57)
    ap.add_argument("--out", default=path("docs/results/error_analysis.md"))
    ap.add_argument("--samples-csv", default=path("docs/results/error_analysis_samples.csv"))
    ap.add_argument("--review", default=path("docs/results/error_analysis_review.md"))
    args = ap.parse_args()

    df = pd.read_csv(args.preds, keep_default_na=False)
    leaked = pd.read_csv(args.splits)[["row", "leaked_exact"]]
    if not (leaked["row"] == df["row"]).all():
        raise SystemExit("bonus_splits.csv row order differs from predictions")
    train_cwe = pd.read_csv(args.train, keep_default_na=False)["cwe_id"].value_counts()
    tok = RobertaTokenizer.from_pretrained(args.tokenizer)
    df = df.merge(leaked, on="row").merge(features(df, tok, train_cwe), on="row")

    miss = df[df.correctly_predicted == 0]
    half = args.n // 2
    sample = pd.concat([
        miss[miss.leaked_exact].sample(half, random_state=args.seed),
        miss[~miss.leaked_exact].sample(args.n - half, random_state=args.seed),
    ]).sort_values("row")

    labels = {}
    if os.path.exists(args.labels):
        with open(args.labels, encoding="utf-8") as fh:
            labels = {int(k): v for k, v in json.load(fh).items()}
    unknown = {v["label"] for v in labels.values()} - set(LABELS)
    if unknown:
        raise SystemExit(f"unknown labels: {sorted(unknown)}")
    missing = sorted(set(sample.row) - set(labels))
    sample["label"] = [labels.get(r, {}).get("label", "") for r in sample.row]
    sample["note"] = [labels.get(r, {}).get("note", "") for r in sample.row]

    cols = ["row", "cwe_id", "cve_id", "leaked_exact", "func_bpe", "bug_pos",
            "bug_truncated", "n_hunks", "target_bpe", "n_new_tokens", "new_tokens",
            "cwe_train_n", "char_similarity", "label", "note"]
    sample[cols].to_csv(args.samples_csv, index=False)

    review = [f"# Error analysis — {len(sample)} mẫu sai (seed {args.seed})", "",
              "Mỗi mẫu: đoạn hàm quanh `<S2SV_StartBug>`, bản vá đúng, top-1 của model "
              "(beam 50), đặc trưng tự động và nhãn.", ""]
    for r in sample.itertuples(index=False):
        review += [
            f"## row {r.row} — {r.cwe_id} {r.cve_id} — {'leaked' if r.leaked_exact else 'clean'}",
            "",
            f"func {r.func_bpe} BPE, bug tại token {r.bug_pos}"
            f"{' (**bị cắt**)' if r.bug_truncated else ''}, {r.n_hunks} đoạn sửa, "
            f"target {r.target_bpe} BPE, token mới: `{r.new_tokens or '—'}`, "
            f"CWE trong train: {r.cwe_train_n}, giống ký tự: {r.char_similarity}",
            "",
            f"**Nhãn:** `{r.label or '?'}` — {r.note}",
            "",
            "```c", window(r.source), "```", "",
            "Bản vá đúng:", "", "```", r.target.strip(), "```", "",
            "Top-1:", "", "```", r.raw_predictions.strip() or "(rỗng)", "```", "",
        ]
    with open(args.review, "w", encoding="utf-8") as fh:
        fh.write("\n".join(review))

    total = len(df)
    lines = [
        "# Error analysis — VulRepair beam 50 (self-run)", "",
        f"Generated by `eval/error_analysis.py` from `{os.path.relpath(args.preds, ROOT)}`: "
        f"{int(df.correctly_predicted.sum())}/{total} đúng, {len(miss)} sai. "
        "Với dòng sai, upstream chỉ lưu ứng viên top-1, nên phần gán nhãn so top-1 với bản vá đúng.", "",
        "## 1. Đặc trưng tự động trên toàn bộ 1.706 dòng", "",
        "| Nhóm | n | đúng | %PP | số dòng sai |", "|---|---:|---:|---:|---:|",
        *pp_by(df, df.n_hunks == 1, "Bản vá 1 đoạn", "Bản vá ≥2 đoạn"),
        *pp_by(df, df.bug_truncated, "Chỗ lỗi sau token 510 (bị cắt)", "Chỗ lỗi trong cửa sổ"),
        *pp_by(df, df.n_new_tokens > 0, "Bản vá có token không có trong input", "Không có token mới"),
        *pp_by(df, df.cwe_train_n < 20, "CWE có <20 mẫu train", "CWE có ≥20 mẫu train"),
        "",
        "Token mới = từ (tách theo khoảng trắng) trong bản vá không xuất hiện trong hàm lỗi; "
        "định nghĩa thô hơn OOV của paper (627 cặp).", "",
        f"## 2. Gán nhãn thủ công {len(sample)} mẫu sai", "",
        f"Mẫu ngẫu nhiên phân tầng: {half} leaked + {args.n - half} clean, seed {args.seed}. "
        "Mỗi mẫu một nhãn chính. Nhãn do trợ lý AI gán khi đọc code; nhóm cần kiểm tra lại "
        "(xem `error_analysis_review.md`).", "",
    ]
    if missing:
        lines += [f"**Chưa gán nhãn:** {len(missing)} mẫu ({', '.join(map(str, missing))}).", ""]
    labelled = sample[sample.label != ""]
    lines += ["| Nhãn | Ý nghĩa | leaked | clean | tổng |", "|---|---|---:|---:|---:|"]
    for key, desc in LABELS.items():
        sub = labelled[labelled.label == key]
        if len(sub):
            lines.append(f"| `{key}` | {desc} | {int(sub.leaked_exact.sum())} | "
                         f"{int((~sub.leaked_exact).sum())} | **{len(sub)}** |")
    lines += [f"| | | {int(labelled.leaked_exact.sum())} | {int((~labelled.leaked_exact).sum())} | "
              f"{len(labelled)} |", "",
              "| row | CWE | leaked | nhãn | ghi chú |", "|---:|---|---|---|---|"]
    for r in labelled.itertuples(index=False):
        lines.append(f"| {r.row} | {r.cwe_id} | {'✓' if r.leaked_exact else ''} | `{r.label}` | {r.note} |")
    lines.append("")
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print("\n".join(lines))
    print(f"wrote {args.out}, {args.samples_csv}, {args.review}")


if __name__ == "__main__":
    main()
