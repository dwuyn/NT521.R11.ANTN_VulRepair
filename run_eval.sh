#!/usr/bin/env bash
# One-click offline VulRepair evaluation.
#
# First run installs the pinned stack into .eval/venv39 and downloads the
# checkpoint + HF test split into .eval/assets. Later runs are offline
# (TRANSFORMERS_OFFLINE=1 / HF_HUB_OFFLINE=1) and can resume shards.
#
#   ./run_eval.sh --limit 5 --beams 1     # smoke test
#   ./run_eval.sh                         # full 1,706 rows, beam 50
#   ./run_eval.sh --device cpu            # CPU fallback (slow)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$ROOT/.eval"
VENV="$WORK/venv39"
PY="$VENV/bin/python"

if ! command -v uv >/dev/null 2>&1; then
  echo "error: uv is required (https://docs.astral.sh/uv/)" >&2
  exit 1
fi

if [ ! -x "$PY" ]; then
  echo "[setup] creating Python 3.9 venv at $VENV"
  uv venv --python 3.9 "$VENV"
fi

if ! "$PY" -c "import torch, transformers, datasets, pandas, sklearn, tensorboard" >/dev/null 2>&1; then
  echo "[setup] installing pinned legacy stack (torch 1.10.2+cu113)"
  uv pip install --python "$PY" \
    "https://download.pytorch.org/whl/cu113/torch-1.10.2%2Bcu113-cp39-cp39-linux_x86_64.whl"
  uv pip install --python "$PY" \
    transformers==4.19.1 numpy==1.22.3 tqdm==4.62.3 pandas==1.4.1 \
    tokenizers==0.11.6 datasets==2.0.0 tensorboard==2.8.0 \
    scikit-learn==1.1.2 huggingface-hub==0.8.1 pyarrow==7.0.0 \
    setuptools==59.5.0 wheel==0.37.1 protobuf==3.20.1
fi

# torch 1.10 ships libtorch_cpu.so with an executable stack. Newer kernels
# refuse to dlopen it ("cannot enable executable stack"); clear the flag once.
if ! TORCH_ERR="$("$PY" -c "import torch" 2>&1)"; then
  if printf '%s' "$TORCH_ERR" | grep -q "executable stack"; then
    echo "[setup] clearing executable-stack flag on torch shared objects"
    uv pip install --python "$PY" patchelf >/dev/null
    while IFS= read -r so; do
      if readelf -l "$so" | grep -q 'RWE'; then
        "$VENV/bin/patchelf" --clear-execstack "$so"
      fi
    done < <(find "$VENV/lib" -path '*/torch/lib/*.so')
  else
    printf '%s\n' "$TORCH_ERR" >&2
    exit 1
  fi
fi

exec "$PY" "$ROOT/eval/local_eval.py" "$@"
