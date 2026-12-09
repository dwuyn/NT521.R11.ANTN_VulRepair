#!/usr/bin/env python3
"""Verify committed VulRepair prediction CSVs against documented invariants.

Checks row geometry, hit counts, per-CWE tables in ``results_beam*.md``,
the known row-288 hardware divergence, and dataset duplication. Exits
non-zero on the first failed check.

Example:
    python eval/verify_results.py --out docs/results/VERIFICATION.md
"""

import argparse
import hashlib
import os
import re
import sys

import pandas as pd

COLUMNS = ["row", "raw_predictions", "correctly_predicted", "cwe_id",
           "cve_id", "source", "target"]
EXPECTED_HITS = {1: 512, 5: 691, 10: 716, 50: 746}
N_ROWS = 1706
DUP_GROUPS = 91
DUP_ROWS = 182
ROW_288 = (288, "CWE-400", "CVE-2011-2918", 1)
# Nine test rows have a whitespace-only target. Upstream clean_tokens reduces
# the target to ""; eight of them also get an empty beam and count as correct
# (paper does the same). Row 934 gets a non-empty prediction and is 0 in both.
EMPTY_ROWS = {285, 715, 980, 1013, 1202, 1235, 1506, 1680}
REPORT_ROW = re.compile(r"^\|\s*(CWE-\d+)\s*\|\s*(\d+)\s*\|" +
                        r"\s*(\d+) \(([\d,]+)%\)\s*\|" * 4)


class Checker:
    def __init__(self):
        self.failures = []
        self.checks = []

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), detail))
        if not ok:
            self.failures.append(name)
        return ok


def load(path):
    df = pd.read_csv(path, keep_default_na=False)
    return df


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]


def parse_result_table(path):
    rows = {}
    pattern = re.compile(r"^\|\s*(CWE-[0-9]+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")
    for line in open(path, encoding="utf-8"):
        m = pattern.match(line)
        if m:
            rows[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="docs/results")
    ap.add_argument("--report", default="docs/RESULTS.md",
                    help="report whose per-beam Top-15 CWE table is checked")
    ap.add_argument("--beams", default="1,5,10,50")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    beams = [int(b) for b in args.beams.split(",") if b]
    c = Checker()
    frames = {}
    digests = {}

    for beam in beams:
        path = os.path.join(args.results,
                            f"vulrepair_predictions_beam{beam}.csv")
        if not c.check(f"beam{beam}: file exists", os.path.exists(path), path):
            continue
        df = load(path)
        frames[beam] = df
        digests[beam] = sha256(path)

        c.check(f"beam{beam}: columns", list(df.columns) == COLUMNS,
                str(list(df.columns)))
        c.check(f"beam{beam}: 1,706 rows", len(df) == N_ROWS, str(len(df)))
        if len(df) != N_ROWS:
            continue
        c.check(f"beam{beam}: row ids 0..1705 contiguous",
                list(df["row"]) == list(range(N_ROWS)),
                f"{df['row'].min()}..{df['row'].max()}")
        c.check(f"beam{beam}: row ids unique", df["row"].is_unique,
                str(df["row"].duplicated().sum()) + " duplicates")
        c.check(f"beam{beam}: labels binary",
                set(df["correctly_predicted"].unique()) <= {0, 1},
                str(sorted(int(v) for v in
                           df["correctly_predicted"].unique())))
        empty_rows = set(df.loc[df["raw_predictions"].astype(str).str.len()
                                == 0, "row"])
        empty_ok = empty_rows == EMPTY_ROWS and all(
            df.loc[df["row"].isin(empty_rows), "correctly_predicted"] == 1)
        c.check(f"beam{beam}: empty predictions only on whitespace-target rows",
                empty_ok, f"{sorted(empty_rows)}")
        hits = int(df["correctly_predicted"].sum())
        c.check(f"beam{beam}: hits == {EXPECTED_HITS.get(beam, hits)}",
                hits == EXPECTED_HITS.get(beam, hits), f"{hits}/{len(df)}")

        table = os.path.join(args.results, f"results_beam{beam}.md")
        if os.path.exists(table):
            reported = parse_result_table(table)
            grouped = df.groupby("cwe_id")["correctly_predicted"].agg(
                n="size", hits="sum")
            bad = []
            for cwe, (n, h) in reported.items():
                if cwe not in grouped.index:
                    bad.append(f"{cwe} missing")
                elif (int(grouped.loc[cwe, "n"]),
                      int(grouped.loc[cwe, "hits"])) != (n, h):
                    bad.append(f"{cwe}: csv={tuple(grouped.loc[cwe].astype(int))}"
                               f" md=({n},{h})")
            c.check(f"beam{beam}: CWE table matches markdown",
                    not bad, "; ".join(bad) or f"{len(reported)} rows")

    if len(frames) > 1:
        ref = frames[min(frames)]
        for beam, df in frames.items():
            if beam == min(frames):
                continue
            c.check(f"beam{beam}: source/target/cwe/cve align with beam{min(frames)}",
                    df[["source", "target", "cwe_id", "cve_id"]].equals(
                        ref[["source", "target", "cwe_id", "cve_id"]]))

    report_beams = (1, 5, 10, 50)
    if all(b in frames for b in report_beams) and os.path.exists(args.report):
        grouped = {b: frames[b].groupby("cwe_id")["correctly_predicted"].agg(
            n="size", hits="sum") for b in report_beams}
        bad, seen = [], 0
        for line in open(args.report, encoding="utf-8"):
            m = REPORT_ROW.match(line)
            if not m:
                continue
            seen += 1
            cwe, n = m.group(1), int(m.group(2))
            for i, b in enumerate(report_beams):
                hits, pct = int(m.group(3 + 2 * i)), m.group(4 + 2 * i)
                g = grouped[b]
                if cwe not in g.index:
                    bad.append(f"{cwe} missing")
                    break
                exp_n, exp_h = int(g.loc[cwe, "n"]), int(g.loc[cwe, "hits"])
                exp_pct = f"{exp_h / exp_n:.1%}".rstrip("%").replace(".", ",")
                if (n, hits, pct) != (exp_n, exp_h, exp_pct):
                    bad.append(f"{cwe} beam{b}: md=({n},{hits},{pct}%) "
                               f"csv=({exp_n},{exp_h},{exp_pct}%)")
        c.check(f"{os.path.basename(args.report)}: per-beam CWE table matches CSVs",
                seen > 0 and not bad, "; ".join(bad) or f"{seen} rows")

    dup_detail = "n/a"
    if 50 in frames:
        df = frames[50]
        groups = df.groupby(["source", "target"]).size()
        dup_groups = int((groups > 1).sum())
        dup_rows = int(groups[groups > 1].sum())
        dup_detail = f"{dup_groups} groups / {dup_rows} rows"
        c.check(f"test split duplication == {DUP_GROUPS} groups",
                dup_groups == DUP_GROUPS, dup_detail)
        c.check(f"test split duplication == {DUP_ROWS} rows",
                dup_rows == DUP_ROWS, dup_detail)
        bad_labels = int((df.groupby(["source", "target"])
                          ["correctly_predicted"].nunique() > 1).sum())
        bad_raw = int((df.groupby(["source", "target"])
                       ["raw_predictions"].nunique() > 1).sum())
        c.check("duplicate groups have consistent labels", bad_labels == 0,
                str(bad_labels))
        c.check("duplicate groups have consistent predictions", bad_raw == 0,
                str(bad_raw))

        row = df[df["row"] == ROW_288[0]]
        detail = "missing"
        if len(row) == 1:
            r = row.iloc[0]
            detail = f"{r['cwe_id']}, {r['cve_id']}, hit={int(r['correctly_predicted'])}"
            c.check("row 288 is the documented T4/Ampere divergence",
                    (r["cwe_id"], r["cve_id"], int(r["correctly_predicted"]))
                    == ROW_288[1:], detail)

    lines = ["# Verification — committed VulRepair results", "",
             "Generated by `eval/verify_results.py`.", "",
             "| check | result | detail |", "|---|---|---|"]
    for name, ok, detail in c.checks:
        lines.append(f"| {name} | {'PASS' if ok else 'FAIL'} | {detail} |")
    lines += ["", "## Artifact digests", "",
              "| beam | sha256 (first 16 hex) |", "|---|---|"]
    for beam in sorted(digests):
        lines.append(f"| {beam} | `{digests[beam]}` |")
    if dup_detail != "n/a":
        lines += ["", f"Dataset duplication in the HF test split: **{dup_detail}** "
                  f"({DUP_ROWS / N_ROWS:.1%} of rows). This is the leakage caveat "
                  "discussed in `NT521-RESEARCH.md` A4."]
    text = "\n".join(lines) + "\n"

    if args.out:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.out}")
    print(text)

    if c.failures:
        print(f"FAILED: {len(c.failures)} check(s): {', '.join(c.failures)}")
        return 1
    print(f"OK: {len(c.checks)} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
