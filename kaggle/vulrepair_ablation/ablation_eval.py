"""Run RQ4 ablation checkpoints (M3, M7, M10) on Kaggle T4 x2.

Each model is evaluated on the repo's fine-tune test CSV (1,706 rows),
which is the split used by the upstream ablation scripts.  Four shards
(427 rows each) are run two at a time, one per GPU; the original scripts
are single-GPU, so sharding is how we use both T4s.

Expected paper numbers at beam 50:
  M3  (T5, no pretrain, BPE)        30%
  M7  (CodeT5, pretrain, word-level) 35%
  M10 (T5, no pretrain, word-level)   1%

Outputs in /kaggle/working/ablation:
  predictions_<model>.csv, results_<model>.md, summary.md

Usage:
    kaggle kernels push -p kaggle/vulrepair_ablation
    kaggle kernels status tdwuyn/vulrepair-ck57-ablation
    kaggle kernels output tdwuyn/vulrepair-ck57-ablation -p kaggle-output/ablation
"""

import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = "/root"
WORK = "/kaggle/working"
REPO = f"{ROOT}/VulRepair"
BASE = f"{ROOT}/codet5-base"
VENV = f"{ROOT}/venv39"
PY = f"{VENV}/bin/python"
GDOWN = f"{VENV}/bin/gdown"
SHARD_DIR = f"{ROOT}/shards"
CKPT_ROOTS = [
    "/kaggle/input/datasets/tdwuyn/vulrepair-ck57-ablation-ckpts",
    "/kaggle/input/vulrepair-ck57-ablation-ckpts",
]
CKPT_ROOT = next((r for r in CKPT_ROOTS if os.path.isdir(r)), CKPT_ROOTS[0])
OUT = f"{WORK}/ablation"
TEST_CSV = f"{REPO}/data/fine_tune_data/test.csv"

BASE_URL = "https://huggingface.co/Salesforce/codet5-base/resolve/main"
BASE_FILES = [
    "config.json", "pytorch_model.bin", "vocab.json", "merges.txt",
    "tokenizer_config.json", "special_tokens_map.json", "added_tokens.json",
]

MODELS = [
    {
        "name": "M3",
        "dir": "M3_T5_no_pretrain_subword",
        "script": "t5_no_pretraining_main.py",
        "gdrive": "17Au8hroq5zHjMSEGuXBLUnmA5D-7sJda",
        "extra": ["--tokenizer_name=./tokenizer/",
                  f"--config_name={BASE}"],
        "patch_base": False,
        "paper_pp": 0.30,
    },
    {
        "name": "M7",
        "dir": "M7_CodeT5_word_level",
        "script": "codet5_wordlevel_main.py",
        "gdrive": "1VyzJHdqsUo45qpPiZAdCpJjs6hboypgH",
        "extra": [],
        "patch_base": True,
        "paper_pp": 0.35,
    },
    {
        "name": "M10",
        "dir": "M10_T5_no_pretrain_word_level",
        "script": "t5_no_pretraining_wordlevel_main.py",
        "gdrive": "1L9cZAAnc42qTsXWTl3QfqyGmB4xvJ-VH",
        "extra": [f"--config_name={BASE}"],
        "patch_base": True,
        "paper_pp": 0.01,
    },
]

SHARDS = [(0, 427), (427, 854), (854, 1281), (1281, 1706)]
BEAMS = 50
MAX_SECONDS = 10.5 * 3600
T0 = time.time()


def log(msg):
    print(f"[{time.time() - T0:7.1f}s] {msg}", flush=True)


def run(cmd, cwd=None, env=None):
    log("+ " + " ".join(cmd))
    started = time.time()
    subprocess.run(cmd, cwd=cwd, env=env, check=True)
    log(f"  done in {time.time() - started:.1f}s")


def setup_env():
    if os.path.exists(PY):
        return
    log("installing pinned env (Python 3.9 + torch 1.10.2 cu113)")
    run(["uv", "venv", "--python", "3.9", VENV])
    run(["uv", "pip", "install", "--python", PY,
         "https://download.pytorch.org/whl/cu113/"
         "torch-1.10.2%2Bcu113-cp39-cp39-linux_x86_64.whl"])
    run(["uv", "pip", "install", "--python", PY,
         "transformers==4.19.1", "numpy==1.22.3", "tqdm==4.62.3",
         "pandas==1.4.1", "tokenizers==0.11.6", "datasets==2.0.0",
         "gdown==4.5.1", "tensorboard==2.8.0", "scikit-learn==1.1.2",
         "huggingface-hub==0.8.1", "pyarrow==7.0.0",
         "setuptools==59.5.0", "wheel==0.37.1", "protobuf==3.20.1"])


def download(url, path):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        return
    run(["curl", "-sSL", "--retry", "3", "-o", path, url])
    if os.path.getsize(path) == 0:
        raise RuntimeError(f"empty download: {path}")


def setup_repo_base():
    if not os.path.isdir(REPO):
        run(["git", "clone", "--depth", "1",
             "https://github.com/awsm-research/VulRepair", REPO])
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip()
    log(f"upstream commit: {commit}")
    Path(f"{WORK}/repo_commit.txt").write_text(commit + "\n")

    os.makedirs(BASE, exist_ok=True)
    for name in BASE_FILES:
        download(f"{BASE_URL}/{name}", f"{BASE}/{name}")


def prepare_model(model):
    model_dir = f"{REPO}/{model['dir']}"
    ckpt_dir = f"{model_dir}/saved_models/checkpoint-best-loss"
    os.makedirs(ckpt_dir, exist_ok=True)
    ckpt = f"{ckpt_dir}/model.bin"
    if not os.path.exists(ckpt) or os.path.getsize(ckpt) < 100_000_000:
        mounted = f"{CKPT_ROOT}/{model['name']}/model.bin"
        if os.path.exists(mounted):
            log(f"{model['name']} checkpoint from dataset: {mounted}")
            shutil.copy(mounted, ckpt)
        else:
            log(f"{model['name']} checkpoint not mounted; trying gdown")
            run([GDOWN, f"https://drive.google.com/uc?id={model['gdrive']}", "-O", ckpt])
    log(f"{model['name']} checkpoint: {os.path.getsize(ckpt) / 1e6:.1f} MB")

    script = f"{model_dir}/{model['script']}"
    if model["patch_base"]:
        text = Path(script).read_text()
        if "Salesforce/codet5-base" in text:
            text = text.replace("'Salesforce/codet5-base'", f"'{BASE}'")
            text = text.replace('"Salesforce/codet5-base"', f'"{BASE}"')
            patched = f"{model_dir}/{model['script'].replace('.py', '_patched.py')}"
            Path(patched).write_text(text)
            script = patched
            log(f"{model['name']} patched base model path -> {BASE}")
    return model_dir, script


def make_shards(model):
    import pandas as pd
    df = pd.read_csv(TEST_CSV, keep_default_na=False)
    if len(df) != 1706:
        raise RuntimeError(f"unexpected test rows: {len(df)}")
    os.makedirs(SHARD_DIR, exist_ok=True)
    paths = []
    for start, end in SHARDS:
        path = f"{SHARD_DIR}/{model['name']}_{start}_{end}.csv"
        df.iloc[start:end].to_csv(path, index=False)
        paths.append((path, start, end))
    return paths


def output_path(model, shard_path):
    # Upstream: ../data/raw_predictions/T5-no-pretraining/{f_name}_raw_preds.csv
    f_name = "_".join(os.path.basename(shard_path).split("_")[:2])
    return (f"{REPO}/data/raw_predictions/T5-no-pretraining/"
            f"{f_name}_raw_preds.csv")


def run_shard(model, script, model_dir, shard_path, start, end, gpu):
    started = time.time()
    tag = f"{model['name']}_{start}_{end}"
    env = dict(os.environ, CUDA_VISIBLE_DEVICES=str(gpu),
               TRANSFORMERS_OFFLINE="1", HF_HUB_OFFLINE="1")
    cmd = [
        PY, script,
        "--output_dir=./saved_models",
        "--model_name=model.bin",
        "--do_test",
        f"--test_data_file={shard_path}",
        "--encoder_block_size", "512",
        "--decoder_block_size", "256",
        "--num_beams", str(BEAMS),
        "--eval_batch_size", "1",
    ] + model["extra"]
    log(f"{tag} on GPU {gpu}")
    subprocess.run(cmd, cwd=model_dir, env=env, check=True)
    src = output_path(model, shard_path)
    if not os.path.exists(src):
        raise RuntimeError(f"missing output: {src}")
    dst_dir = f"{OUT}/{model['name']}/preds"
    os.makedirs(dst_dir, exist_ok=True)
    dst = f"{dst_dir}/{tag}.csv"
    shutil.copy(src, dst)
    elapsed = time.time() - started
    log(f"{tag}: {elapsed:.1f}s -> {dst}")
    return dst, elapsed


def merge_model(model, shard_results):
    import pandas as pd
    frames = []
    for (start, end), (path, _) in zip(SHARDS, shard_results):
        part = pd.read_csv(path, keep_default_na=False)
        if len(part) != end - start:
            raise RuntimeError(f"{path}: {len(part)} rows, expected {end - start}")
        frames.append(part)
    pred = pd.concat(frames, ignore_index=True)
    pred.insert(0, "row", range(len(pred)))
    out_csv = f"{OUT}/{model['name']}/predictions_{model['name']}.csv"
    pred.to_csv(out_csv, index=False)

    n = len(pred)
    hits = int(pred["correctly_predicted"].sum())
    pp = hits / n
    g = pred.groupby("cwe_id")["correctly_predicted"].agg(
        n="size", hits="sum").reset_index()
    g = g.assign(pp=g["hits"] / g["n"]).sort_values("n", ascending=False).head(10)

    lines = [
        f"# Ablation {model['name']} — beam {BEAMS}",
        "",
        f"- rows: {n}",
        f"- Perfect Prediction: **{pp:.4f}** ({hits}/{n})",
        f"- paper: **{model['paper_pp']:.4f}**",
        f"- delta: **{pp - model['paper_pp']:+.4f}**",
        "",
        "| CWE | n | hits | PP |",
        "|---|---:|---:|---:|",
    ]
    for r in g.itertuples(index=False):
        lines.append(f"| {r.cwe_id} | {r.n} | {r.hits} | {r.pp:.3f} |")
    lines.append("")
    Path(f"{OUT}/{model['name']}/results_{model['name']}.md").write_text(
        "\n".join(lines))
    log(f"{model['name']}: {hits}/{n} = {pp:.4f} (paper {model['paper_pp']:.4f})")
    return {"name": model["name"], "n": n, "hits": hits, "pp": pp,
            "paper_pp": model["paper_pp"]}


def main():
    setup_env()
    setup_repo_base()
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(f"{REPO}/data/raw_predictions/T5-no-pretraining", exist_ok=True)

    summary = []
    for model in MODELS:
        if time.time() - T0 > MAX_SECONDS:
            log(f"time guard hit; skipping {model['name']}")
            break
        log(f"===== {model['name']} =====")
        try:
            model_dir, script = prepare_model(model)
            shards = make_shards(model)
            results = [None] * len(shards)
            for wave in (0, 1):
                futures = {}
                with ThreadPoolExecutor(max_workers=2) as ex:
                    for i in (wave * 2, wave * 2 + 1):
                        path, start, end = shards[i]
                        futures[ex.submit(run_shard, model, script, model_dir,
                                          path, start, end, i - wave * 2)] = i
                    for fut in as_completed(futures):
                        i = futures[fut]
                        results[i] = fut.result()
            summary.append(merge_model(model, results))
        except Exception as exc:
            log(f"{model['name']} FAILED: {exc}")
            summary.append({"name": model["name"], "error": str(exc)})

    lines = ["# RQ4 ablation summary", "",
             "| Model | Paper | Ours | Delta | n | Status |",
             "|---|---:|---:|---:|---:|---|"]
    for row in summary:
        if "error" in row:
            lines.append(f"| {row['name']} | — | — | — | — | FAILED: {row['error']} |")
        else:
            lines.append(
                f"| {row['name']} | {row['paper_pp']:.2%} | {row['pp']:.2%} | "
                f"{row['pp'] - row['paper_pp']:+.2%} | {row['n']} | OK |")
    lines.append("")
    Path(f"{OUT}/summary.md").write_text("\n".join(lines))
    log("summary:\n" + "\n".join(lines))


if __name__ == "__main__":
    main()
