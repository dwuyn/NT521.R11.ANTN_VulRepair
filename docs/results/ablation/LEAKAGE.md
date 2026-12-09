# RQ4 ablation — leakage breakdown (repo split)

The ablation models are evaluated on `data/fine_tune_data/test.csv` (1,706 rows),
which has **678 test pairs whose exact `(source, target)` also occurs in
`data/fine_tune_data/train.csv`**. The table below re-computes %PP on the
leaked and clean subsets using the committed predictions.

| Model | Full %PP | Leaked (678) | Clean (1,028) | Paper |
|---|---:|---:|---:|---:|
| M3 (no pretrain + BPE) | 29.66% (506) | 53.83% (365) | **13.72%** (141) | 30% |
| M7 (pretrain + word-level) | 35.11% (599) | 57.67% (391) | **20.23%** (208) | 35% |
| M10 (no pretrain + word-level) | 34.76% (593) | 64.75% (439) | **14.98%** (154) | 1% |

Interpretation:

- All three released checkpoints rely heavily on exact train/test duplication.
- M3 and M7 still match the paper's full-split numbers (30% / 35%).
- M10's full 34.76% is mostly memorization (64.75% on leaked rows), but even its
  clean subset is 14.98%, not the paper's 1%. The released M10 checkpoint is
  genuinely a no-pretrain model (`shared.weight` cosine vs CodeT5 base ≈ 0),
  so this is a checkpoint/paper discrepancy rather than a loading bug.

Reproduce:

```bash
python3 - <<'PY'
import pandas as pd
train = pd.read_csv('upstream/VulRepair/data/fine_tune_data/train.csv',
                    keep_default_na=False)
pairs = set(zip(train['source'].astype(str), train['target'].astype(str)))
for m in ['M3', 'M7', 'M10']:
    df = pd.read_csv(f'docs/results/ablation/predictions_{m}.csv',
                     keep_default_na=False)
    df['leak'] = [(s, t) in pairs for s, t in
                  zip(df['source'].astype(str), df['target'].astype(str))]
    for name, mask in [('leaked', df.leak), ('clean', ~df.leak)]:
        part = df[mask]
        print(m, name, f"{part.correctly_predicted.sum()}/{len(part)}",
              f"{part.correctly_predicted.mean():.4f}")
PY
```
