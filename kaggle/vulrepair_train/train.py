"""Train VulRepair M1 (CodeT5-base) from scratch on Kaggle T4 x2.

Pinned stack: Python 3.9, torch 1.10.2+cu113, transformers 4.19.1.
The upstream script is patched only to use all visible GPUs
(`torch.cuda.device_count()`); batch size stays 4, seed 123456, 35 epochs
with best-validation-loss checkpointing (the author log's best epoch is
~23; 35 leaves room for a slightly different hardware trajectory).

Outputs in /kaggle/working:
  checkpoint-best-loss/model.bin   trained weights (892 MB)
  train.log                        upstream training log
  smoke_test/                      optional 5-row beam-5 sanity check
  train_summary.json                wall time, GPU, versions, best loss

Usage:
    kaggle kernels push -p kaggle/vulrepair_train
    kaggle kernels status tdwuyn/vulrepair-ck57-train
    kaggle kernels output tdwuyn/vulrepair-ck57-train -p kaggle-output/train
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path

ROOT = "/root"
WORK = "/kaggle/working"
REPO = f"{ROOT}/VulRepair"
BASE = f"{ROOT}/codet5-base"
VENV = f"{ROOT}/venv39"
PY = f"{VENV}/bin/python"
RUN = f"{WORK}/train_run"
SCRIPT = f"{REPO}/M1_VulRepair_PL-NL/vulrepair_main.py"
PATCHED = f"{RUN}/vulrepair_main_patched.py"
TRAIN_CSV = f"{ROOT}/train.csv"
TEST_CSV = f"{ROOT}/test.csv"

BASE_URL = "https://huggingface.co/Salesforce/codet5-base/resolve/main"
DATA_URL = ("https://huggingface.co/datasets/MickyMike/cvefixes_bigvul/"
            "resolve/main")
BASE_FILES = [
    "config.json", "pytorch_model.bin", "vocab.json", "merges.txt",
    "tokenizer_config.json", "special_tokens_map.json", "added_tokens.json",
]

EPOCHS = 30
SMOKE_TEST = True
SMOKE_ROWS = 5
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
    run([PY, "-c", "import torch, transformers, datasets;"
         "print('torch', torch.__version__, 'cuda', torch.version.cuda,"
         "'avail', torch.cuda.is_available(), 'gpus', torch.cuda.device_count());"
         "print('gpu', torch.cuda.get_device_name(0));"
         "print('transformers', transformers.__version__,"
         "'datasets', datasets.__version__)"])


def download(url, path):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        return
    log(f"downloading {url}")
    run(["curl", "-sSL", "--retry", "3", "-o", path, url])
    if os.path.getsize(path) == 0:
        raise RuntimeError(f"empty download: {path}")


def setup_inputs():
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
        log(f"  {name}: {os.path.getsize(f'{BASE}/{name}') / 1e6:.1f} MB")

    download(f"{DATA_URL}/train.csv", TRAIN_CSV)
    download(f"{DATA_URL}/test.csv", TEST_CSV)
    log(f"  train.csv: {os.path.getsize(TRAIN_CSV) / 1e6:.1f} MB")
    log(f"  test.csv: {os.path.getsize(TEST_CSV) / 1e6:.1f} MB")


def patch_upstream():
    os.makedirs(RUN, exist_ok=True)
    src = Path(SCRIPT).read_text()
    if "args.n_gpu = 1" not in src:
        raise RuntimeError("could not find 'args.n_gpu = 1' in upstream script")
    src = src.replace("args.n_gpu = 1", "args.n_gpu = torch.cuda.device_count()")
    Path(PATCHED).write_text(src)
    log(f"patched {PATCHED} (n_gpu -> device_count)")


def write_driver(path, rows, split, argv):
    csv_path = TRAIN_CSV if split == "train" else TEST_CSV
    with open(path, "w") as fh:
        fh.write(f'''
import os, runpy, sys
import pandas as pd
import datasets

df = pd.read_csv("{csv_path}", keep_default_na=False).iloc[:{rows}]
print("{split} rows:", len(df), flush=True)


class _Split:
    def __init__(self, frame):
        self.d = {{"source": frame["source"].tolist(),
                   "target": frame["target"].tolist()}}

    def __getitem__(self, key):
        return self.d[key]

    def __len__(self):
        return len(self.d["source"])


datasets.load_dataset = lambda *a, **k: _Split(df)
sys.argv = ["vulrepair_main.py"] + {argv!r}
runpy.run_path("{PATCHED}", run_name="__main__")
''')


def main():
    setup_env()
    setup_inputs()
    patch_upstream()

    os.makedirs(RUN, exist_ok=True)
    os.makedirs(f"{RUN}/raw_predictions", exist_ok=True)
    os.makedirs(f"{RUN}/saved_models/checkpoint-best-loss", exist_ok=True)
    env = dict(os.environ, TRANSFORMERS_OFFLINE="1", HF_HUB_OFFLINE="1")

    train_argv = [
        "--do_train",
        "--output_dir=./saved_models",
        "--model_name=model.bin",
        f"--tokenizer_name={BASE}",
        f"--model_name_or_path={BASE}",
        "--epochs", str(EPOCHS),
        "--encoder_block_size", "512",
        "--decoder_block_size", "256",
        "--train_batch_size", "4",
        "--eval_batch_size", "4",
        "--learning_rate", "2e-5",
        "--max_grad_norm", "1.0",
        "--evaluate_during_training",
        "--seed", "123456",
    ]
    driver = f"{RUN}/drive_train.py"
    write_driver(driver, 100000, "train", train_argv)
    log(f"training {EPOCHS} epochs, batch 4, seed 123456")
    log_path = f"{RUN}/train.log"
    cmd = (" ".join(shlex.quote(c) for c in [PY, driver]) +
           f" 2>&1 | tee {shlex.quote(log_path)}")
    train_start = time.time()
    subprocess.run(cmd, cwd=RUN, env=env, check=True, shell=True,
                   executable="/bin/bash")
    train_seconds = time.time() - train_start

    ckpt = f"{RUN}/saved_models/checkpoint-best-loss/model.bin"
    if not os.path.exists(ckpt):
        raise RuntimeError(f"missing checkpoint: {ckpt}")
    out_ckpt = f"{WORK}/checkpoint-best-loss/model.bin"
    os.makedirs(os.path.dirname(out_ckpt), exist_ok=True)
    shutil.copy(ckpt, out_ckpt)
    log(f"checkpoint: {out_ckpt} ({os.path.getsize(out_ckpt) / 1e6:.1f} MB)")

    if os.path.exists(log_path):
        shutil.copy(log_path, f"{WORK}/train.log")
        text = Path(log_path).read_text(errors="replace")
        losses = [float(x) for x in re.findall(r"Best Loss:([0-9.]+)", text)]
        best_loss = min(losses) if losses else None
    else:
        best_loss = None

    smoke_dir = f"{WORK}/smoke_test"
    smoke_ok = None
    if SMOKE_TEST:
        os.makedirs(f"{smoke_dir}/raw_predictions", exist_ok=True)
        test_argv = [
            "--do_test",
            "--output_dir=./saved_models",
            "--model_name=model.bin",
            f"--tokenizer_name={BASE}",
            f"--model_name_or_path={BASE}",
            "--encoder_block_size", "512",
            "--decoder_block_size", "256",
            "--num_beams", "5",
            "--eval_batch_size", "1",
        ]
        test_driver = f"{smoke_dir}/drive_test.py"
        write_driver(test_driver, SMOKE_ROWS, "test", test_argv)
        # The patched script loads ./saved_models/checkpoint-best-loss/model.bin
        os.makedirs(f"{smoke_dir}/saved_models/checkpoint-best-loss", exist_ok=True)
        shutil.copy(ckpt, f"{smoke_dir}/saved_models/checkpoint-best-loss/model.bin")
        try:
            # One visible GPU so the upstream test() does not wrap the model
            # in DataParallel (DataParallel has no .generate()).
            smoke_env = dict(env, CUDA_VISIBLE_DEVICES="0")
            subprocess.run([PY, test_driver], cwd=smoke_dir, env=smoke_env,
                           check=True)
            smoke_ok = True
        except subprocess.CalledProcessError as exc:
            log(f"smoke test failed: {exc}")
            smoke_ok = False

    summary = {
        "epochs_requested": EPOCHS,
        "train_seconds": round(train_seconds, 1),
        "train_hours": round(train_seconds / 3600, 2),
        "best_val_loss": best_loss,
        "smoke_test_ok": smoke_ok,
        "smoke_rows": SMOKE_ROWS,
        "gpu": subprocess.check_output(
            [PY, "-c", "import torch; print(torch.cuda.get_device_name(0))"]
        ).decode().strip(),
        "gpu_count": int(subprocess.check_output(
            [PY, "-c", "import torch; print(torch.cuda.device_count())"]
        ).decode().strip()),
        "torch": subprocess.check_output(
            [PY, "-c", "import torch; print(torch.__version__)"]
        ).decode().strip(),
        "transformers": subprocess.check_output(
            [PY, "-c", "import transformers; print(transformers.__version__)"]
        ).decode().strip(),
    }
    Path(f"{WORK}/train_summary.json").write_text(json.dumps(summary, indent=2))
    log(json.dumps(summary, indent=2))
    log("done")


if __name__ == "__main__":
    main()
