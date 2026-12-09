#!/usr/bin/env python3
"""Run the VulRepair M1 evaluation locally, offline after the first setup.

This mirrors ``kaggle/vulrepair_eval.py`` but uses local paths and supports
resumable shards. The upstream script hardcodes

    datasets.load_dataset("MickyMike/cvefixes_bigvul", split="test")

so each run writes a small driver that slices ``.eval/assets/test.csv`` and
monkeypatches ``datasets.load_dataset`` with a dict-backed object.

Usage (via ``run_eval.sh``, which creates the pinned venv):
    ./run_eval.sh --limit 5 --beams 1        # smoke test
    ./run_eval.sh                            # full 1,706 rows, beam 50
    ./run_eval.sh --device cpu --limit 20    # CPU fallback
"""

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".eval"
REPO = WORK / "VulRepair"
ASSETS = WORK / "assets"
CKPT = ASSETS / "checkpoint"
TEST_CSV = ASSETS / "test.csv"
PRED_DIR = WORK / "preds"
SCRIPT = REPO / "M1_VulRepair_PL-NL" / "vulrepair_main.py"
PAPER_CSV = (REPO / "data" / "VulRepair_raw_predictions"
             / "vulrepair_raw_preds_for_cve_fixes_test.csv")
HF = "https://huggingface.co/MickyMike/VulRepair/resolve/main"
TEST_URL = ("https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/"
            "resolve/main/test.csv")
CKPT_FILES = ["config.json", "pytorch_model.bin", "vocab.json", "merges.txt",
              "tokenizer_config.json", "special_tokens_map.json",
              "added_tokens.json"]
N_ROWS = 1706
T0 = time.time()


def log(msg):
    print(f"[{time.time() - T0:7.1f}s] {msg}", flush=True)


def run(cmd, cwd=None, env=None):
    log("+ " + " ".join(str(c) for c in cmd))
    started = time.time()
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)
    log(f"  done in {time.time() - started:.1f}s")


def download(url, dest):
    if dest.exists() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    run(["curl", "-sSL", "--fail", "-o", tmp, url])
    if tmp.stat().st_size == 0:
        sys.exit(f"empty download: {dest}")
    tmp.replace(dest)


def ensure_repo():
    if not REPO.is_dir():
        run(["git", "clone", "--depth", "1",
             "https://github.com/awsm-research/VulRepair", REPO])


def ensure_assets():
    if not TEST_CSV.exists():
        download(TEST_URL, TEST_CSV)

    test = pd.read_csv(TEST_CSV, keep_default_na=False)
    if "Unnamed: 0" in test.columns:
        test = test.drop(columns=["Unnamed: 0"])
    if len(test) != N_ROWS:
        sys.exit(f"test.csv has {len(test)} rows, expected {N_ROWS}")

    # The repo's data/fine_tune_data/test.csv is a *different* split from the
    # HF test split used for the paper (only ~516 CVEs overlap). Guard against
    # silently evaluating the wrong file.
    if PAPER_CSV.exists():
        paper = pd.read_csv(PAPER_CSV, keep_default_na=False)
        ours = pd.MultiIndex.from_frame(test[["source", "target"]])
        theirs = pd.MultiIndex.from_frame(paper[["source", "target"]])
        missing = len(theirs.difference(ours))
        extra = len(ours.difference(theirs))
        if missing or extra:
            sys.exit(f"test.csv does not match the paper raw predictions "
                     f"({missing} paper keys missing, {extra} extra); "
                     f"use the HF test split")

    for name in CKPT_FILES:
        path = CKPT / name
        download(f"{HF}/{name}", path)
        min_size = 1_000_000 if name == "pytorch_model.bin" else 1
        if path.stat().st_size < min_size:
            sys.exit(f"suspicious checkpoint file: {path}")
    log(f"assets ready: {TEST_CSV} ({len(test)} rows), {CKPT}")


def write_driver(run_dir, start, end, beams):
    driver = run_dir / "drive.py"
    driver.write_text(f'''
import runpy
import sys

import datasets
import pandas as pd

df = pd.read_csv("{TEST_CSV}", keep_default_na=False).iloc[{start}:{end}]
print("shard rows:", len(df), flush=True)


class _Split:
    def __init__(self, frame):
        self.d = {{"source": frame["source"].tolist(),
                   "target": frame["target"].tolist()}}

    def __getitem__(self, key):
        return self.d[key]


datasets.load_dataset = lambda *a, **k: _Split(df)
sys.argv = ["vulrepair_main.py",
    "--output_dir=./saved_models", "--model_name=model.bin",
    "--tokenizer_name={CKPT}", "--model_name_or_path={CKPT}",
    "--do_test", "--encoder_block_size", "512", "--decoder_block_size", "256",
    "--num_beams", "{beams}", "--eval_batch_size", "1"]
runpy.run_path("{SCRIPT}", run_name="__main__")
''')
    return driver


def run_shard(start, end, beams, env):
    tag = f"beam{beams}_{start}_{end}"
    run_dir = WORK / "runs" / tag
    (run_dir / "raw_predictions").mkdir(parents=True, exist_ok=True)
    (run_dir / "saved_models" / "checkpoint-best-loss").mkdir(
        parents=True, exist_ok=True)

    link = run_dir / "saved_models" / "checkpoint-best-loss" / "model.bin"
    if not link.exists():
        os.symlink(CKPT / "pytorch_model.bin", link)

    driver = write_driver(run_dir, start, end, beams)
    started = time.time()
    run([sys.executable, driver], cwd=run_dir, env=env)
    src = run_dir / "raw_predictions" / "VulRepair_raw_preds.csv"
    if not src.exists():
        raise RuntimeError(f"missing output: {src}")

    PRED_DIR.mkdir(parents=True, exist_ok=True)
    dst = PRED_DIR / f"{tag}.csv"
    shutil.copy(src, dst)
    log(f"shard {tag} finished in {time.time() - started:.1f}s -> {dst}")
    return dst


def shard_is_complete(path, start, end):
    if not path.exists():
        return False
    try:
        n = len(pd.read_csv(path, keep_default_na=False))
    except Exception:
        return False
    return n == end - start


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--beams", type=int, default=50)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--limit", type=int, default=N_ROWS)
    ap.add_argument("--shard-size", type=int, default=427,
                    help="rows per upstream process (default matches the "
                         "Kaggle 4-shard split)")
    ap.add_argument("--device", default="auto",
                    help="auto | cpu | cuda:0")
    ap.add_argument("--results-dir", default=str(WORK / "results"))
    ap.add_argument("--force-low-vram", action="store_true",
                    help="run beam >5 even when the GPU has <8 GB VRAM "
                         "(likely OOM)")
    ap.add_argument("--no-reuse", action="store_true",
                    help="re-run shards even when the prediction CSV exists")
    args = ap.parse_args()

    if args.limit <= 0:
        sys.exit("--limit must be positive")
    start = max(0, args.offset)
    stop = min(N_ROWS, start + args.limit)
    if start >= stop:
        sys.exit(f"empty range [{start}, {stop})")

    ensure_repo()
    ensure_assets()

    ranges = []
    for s in range(start, stop, args.shard_size):
        ranges.append((s, min(s + args.shard_size, stop)))

    env = dict(os.environ, TRANSFORMERS_OFFLINE="1", HF_HUB_OFFLINE="1",
               TOKENIZERS_PARALLELISM="false")
    if args.device == "cpu":
        env["CUDA_VISIBLE_DEVICES"] = ""
    elif args.device.startswith("cuda:"):
        env["CUDA_VISIBLE_DEVICES"] = args.device.split(":", 1)[1]

    if args.device != "cpu":
        import torch
        if torch.cuda.is_available():
            total_gb = (torch.cuda.get_device_properties(0).total_memory
                        / 1e9)
            if total_gb < 8 and args.beams > 5:
                msg = (f"GPU has {total_gb:.1f} GB VRAM; beam {args.beams} "
                       f"will OOM on 512-token functions. Use --beams 5, "
                       f"--device cpu, or --force-low-vram.")
                if not args.force_low_vram:
                    sys.exit(msg)
                log("warning: " + msg)

    for s, e in ranges:
        dst = PRED_DIR / f"beam{args.beams}_{s}_{e}.csv"
        if not args.no_reuse and shard_is_complete(dst, s, e):
            log(f"reusing {dst}")
            continue
        run_shard(s, e, args.beams, env)

    full = (start == 0 and stop == N_ROWS)
    out_dir = Path(args.results_dir)
    if not full:
        out_dir = out_dir / "partial"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Merge only the shards from this invocation. PRED_DIR accumulates shards
    # from earlier runs (e.g. beam1_0_2.csv and beam1_0_1.csv); passing the
    # whole directory would trip merge_results.py's duplicate-start check.
    merge_dir = WORK / "merge_input"
    shutil.rmtree(merge_dir, ignore_errors=True)
    merge_dir.mkdir(parents=True)
    for s, e in ranges:
        src = PRED_DIR / f"beam{args.beams}_{s}_{e}.csv"
        if not src.exists():
            sys.exit(f"missing shard for merge: {src}")
        (merge_dir / src.name).symlink_to(src)

    merge = [sys.executable, str(ROOT / "eval" / "merge_results.py"),
             "--preds", str(merge_dir), "--test", str(TEST_CSV),
             "--beams", str(args.beams), "--out", str(out_dir)]
    if PAPER_CSV.exists():
        merge += ["--paper", str(PAPER_CSV)]
    if not full:
        merge.append("--allow-partial")
    run(merge)

    log(f"predictions: {PRED_DIR}")
    log(f"report: {out_dir}")
    if not full:
        log("partial range: report written under results/partial")


if __name__ == "__main__":
    main()
