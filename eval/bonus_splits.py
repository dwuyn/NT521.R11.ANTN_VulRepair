#!/usr/bin/env python3
"""Post-hoc bonus evaluation on deduplicated / disjoint VulRepair test splits.

Uses the committed beam-50 predictions, so no GPU is required.  The
released checkpoint was trained on the original (duplicated) training
split; filtering the test set measures how much of the headline 44% comes
from pairs that also occur in training, not a retrained clean model.

Splits:
  full                 original 1,706 rows
  exact_dedup          remove test rows whose (source, target) occurs in train
  source_dedup         remove test rows whose source occurs in train
  internal_dedup       keep one row per duplicated (source, target) in test
  exact_internal       exact_dedup + internal_dedup
  cve_disjoint         remove rows whose cve_id occurs in train
  project_disjoint     remove rows whose project occurs in train

Example:
    python3 eval/bonus_splits.py \
      --preds docs/results/vulrepair_predictions_beam50.csv \
      --test data/hf/test.csv --train data/hf/train.csv \
      --out docs/results/bonus_splits.md \
      --csv docs/results/bonus_splits.csv
"""

import argparse
import os
import sys

import pandas as pd

DEFAULT_PREDS = "docs/results/vulrepair_predictions_beam50.csv"
DEFAULT_TEST = "data/hf/test.csv"
DEFAULT_TRAIN = "data/hf/train.csv"
DEFAULT_OUT = "docs/results/bonus_splits.md"
DEFAULT_CSV = "docs/results/bonus_splits.csv"


def load_csv(path):
    if not os.path.exists(path):
        sys.exit(f"missing file: {path}\n"
                 "Download HF train/test CSV first, e.g.:\n"
                 "  mkdir -p data/hf\n"
                 "  curl -sL -o data/hf/train.csv "
                 "https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/"
                 "resolve/main/train.csv\n"
                 "  curl -sL -o data/hf/test.csv "
                 "https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/"
                 "resolve/main/test.csv")
    df = pd.read_csv(path, keep_default_na=False)
    return df.drop(columns=[c for c in df.columns if c.startswith("Unnamed:")])


def project_of(value):
    """'owner@repo/commit' -> 'owner@repo'."""
    return value.split("/", 1)[0] if "/" in value else value


def metric(df, mask=None):
    part = df if mask is None else df[mask]
    n = len(part)
    hits = int(part["correctly_predicted"].sum())
    return n, hits, (hits / n if n else float("nan"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", default=DEFAULT_PREDS)
    ap.add_argument("--test", default=DEFAULT_TEST)
    ap.add_argument("--train", default=DEFAULT_TRAIN)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--csv", default=DEFAULT_CSV)
    ap.add_argument("--beam", type=int, default=50)
    ap.add_argument("--model", default="released checkpoint `MickyMike/VulRepair`",
                    help="model description written into the report header")
    args = ap.parse_args()

    pred = load_csv(args.preds)
    test = load_csv(args.test)
    train = load_csv(args.train)

    if len(pred) != len(test):
        sys.exit(f"row count mismatch: preds={len(pred)} test={len(test)}")
    if not (pred["row"].astype(int).values == test.index.values).all():
        sys.exit("preds row ids do not match test.csv row order")
    # The prediction CSV carries source/target; assert they match test.csv.
    for col in ("source", "target", "cwe_id", "cve_id"):
        if not (pred[col].astype(str).values ==
                test[col].astype(str).values).all():
            sys.exit(f"column {col} differs between predictions and test.csv")

    df = pred.copy()
    df = df.assign(
        row=df["row"].astype(int),
        correctly_predicted=df["correctly_predicted"].astype(int),
        project=test["project_and_commit_id"].map(project_of),
        cve_id=test["cve_id"].fillna("").astype(str),
        cwe_id=test["cwe_id"].fillna("").astype(str),
        source=test["source"].astype(str),
        target=test["target"].astype(str),
    )

    train_pairs = set(zip(train["source"].astype(str),
                          train["target"].astype(str)))
    train_sources = set(train["source"].astype(str))
    train_cves = set(train["cve_id"].fillna("").astype(str)) - {""}
    train_projects = set(train["project_and_commit_id"].map(project_of))

    pair = list(zip(df["source"], df["target"]))
    dup_mask = pd.Series(pair, index=df.index).duplicated(keep="first")
    df = df.assign(
        leaked_exact=[p in train_pairs for p in pair],
        leaked_source=df["source"].isin(train_sources),
        leaked_cve=df["cve_id"].isin(train_cves),
        leaked_project=df["project"].isin(train_projects),
        internal_dup_removed=dup_mask,
    )

    masks = {
        "full": pd.Series(True, index=df.index),
        "exact_dedup": ~df["leaked_exact"],
        "source_dedup": ~df["leaked_source"],
        "internal_dedup": ~df["internal_dup_removed"],
        "exact_internal": (~df["leaked_exact"]) & (~df["internal_dup_removed"]),
        "cve_disjoint": ~df["leaked_cve"],
        "project_disjoint": ~df["leaked_project"],
    }

    full_n, full_hits, full_pp = metric(df)
    rows = []
    for name, mask in masks.items():
        n, hits, pp = metric(df, mask)
        rows.append({
            "split": name,
            "n": n,
            "removed": len(df) - n,
            "hits": hits,
            "pp": pp,
            "delta_pp": pp - full_pp,
        })
    summary = pd.DataFrame(rows)

    # Leakage vs clean breakdown for the exact-pair definition.
    leak_n, leak_hits, leak_pp = metric(df, df["leaked_exact"])
    clean_n, clean_hits, clean_pp = metric(df, ~df["leaked_exact"])

    # Per-CWE on the exact-dedup split (top 10 by n).
    clean = df[~df["leaked_exact"]]
    cwe = (clean.groupby("cwe_id")["correctly_predicted"]
           .agg(n="size", hits="sum").reset_index())
    cwe = cwe.assign(pp=cwe["hits"] / cwe["n"])
    cwe = cwe.sort_values("n", ascending=False).head(10)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.csv) or ".", exist_ok=True)
    out_cols = ["row", "cwe_id", "cve_id", "project", "correctly_predicted",
                "leaked_exact", "leaked_source", "leaked_cve",
                "leaked_project", "internal_dup_removed"]
    df[out_cols].to_csv(args.csv, index=False)

    lines = [
        f"# Bonus splits — VulRepair M1 (beam {args.beam})",
        "",
        f"Post-hoc evaluation of the {args.model} on filtered test "
        "sets. No retraining: the model saw the original training split, "
        "including duplicated pairs. These numbers measure how much of the "
        "headline score survives when leaked / overlapping rows are removed.",
        "",
        "## Summary",
        "",
        "| Split | n | removed | hits | %PP | Δ vs full |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['split']}` | {r['n']:,} | {r['removed']:,} | "
            f"{r['hits']:,} | {r['pp']:.2%} | {r['delta_pp']:+.2%} |")
    lines += [
        "",
        f"Full: **{full_hits:,}/{full_n:,} = {full_pp:.2%}**.",
        "",
        "## Exact-pair leakage breakdown",
        "",
        "| Subset | n | hits | %PP |",
        "|---|---:|---:|---:|",
        f"| leaked (pair in train) | {leak_n:,} | {leak_hits:,} | {leak_pp:.2%} |",
        f"| clean (pair not in train) | {clean_n:,} | {clean_hits:,} | {clean_pp:.2%} |",
        "",
        f"Leaked rows are **{leak_n / full_n:.1%}** of the test set; they "
        f"account for **{leak_hits / full_hits:.1%}** of all correct "
        "predictions." if full_hits else "",
        "",
        "## Top CWEs on the exact-dedup split",
        "",
        "| CWE | n | hits | %PP |",
        "|---|---:|---:|---:|",
    ]
    for r in cwe.itertuples(index=False):
        lines.append(f"| {r.cwe_id} | {r.n:,} | {r.hits:,} | {r.pp:.2%} |")
    lines += [
        "",
        "## Method & caveats",
        "",
        "- **exact_dedup**: remove test rows whose `(source, target)` appears "
        "in the HF train split.",
        "- **source_dedup**: stricter; remove any test row whose `source` "
        "appears in train (even with a different target).",
        "- **internal_dedup**: collapse duplicate `(source, target)` rows "
        "inside the test split, keeping the first.",
        "- **cve_disjoint / project_disjoint**: remove test rows whose "
        "`cve_id` / project (`owner@repo`) appears in train.",
        "- The model is **not retrained on deduplicated data**; this is a test-set filtering "
        "study. A fully clean model would also deduplicate the training set "
        "and retrain.",
        f"- Prediction flags come from `{os.path.relpath(args.preds)}`; "
        "row order is checked against HF `test.csv`.",
        "",
    ]
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(summary.to_string(index=False))
    print(f"\nwrote {args.out} and {args.csv}")


if __name__ == "__main__":
    main()
