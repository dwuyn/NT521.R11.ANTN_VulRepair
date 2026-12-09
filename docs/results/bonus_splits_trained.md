# Bonus splits — VulRepair M1 (beam 50)

Post-hoc evaluation of the self-trained M1 checkpoint (CodeT5-base fine-tuned 30 epochs on HF train, Kaggle T4 x2) on filtered test sets. No retraining: the model saw the original training split, including duplicated pairs. These numbers measure how much of the headline score survives when leaked / overlapping rows are removed.

## Summary

| Split | n | removed | hits | %PP | Δ vs full |
|---|---:|---:|---:|---:|---:|
| `full` | 1,706 | 0 | 867 | 50.82% | +0.00% |
| `exact_dedup` | 909 | 797 | 235 | 25.85% | -24.97% |
| `source_dedup` | 908 | 798 | 235 | 25.88% | -24.94% |
| `internal_dedup` | 1,615 | 91 | 850 | 52.63% | +1.81% |
| `exact_internal` | 820 | 886 | 220 | 26.83% | -23.99% |
| `cve_disjoint` | 161 | 1,545 | 8 | 4.97% | -45.85% |
| `project_disjoint` | 18 | 1,688 | 2 | 11.11% | -39.71% |

Full: **867/1,706 = 50.82%**.

## Exact-pair leakage breakdown

| Subset | n | hits | %PP |
|---|---:|---:|---:|
| leaked (pair in train) | 797 | 632 | 79.30% |
| clean (pair not in train) | 909 | 235 | 25.85% |

Leaked rows are **46.7%** of the test set; they account for **72.9%** of all correct predictions.

## Top CWEs on the exact-dedup split

| CWE | n | hits | %PP |
|---|---:|---:|---:|
| CWE-119 | 241 | 47 | 19.50% |
| CWE-20 | 82 | 24 | 29.27% |
| CWE-125 | 79 | 12 | 15.19% |
| CWE-000 | 64 | 24 | 37.50% |
| CWE-787 | 36 | 8 | 22.22% |
| CWE-190 | 32 | 9 | 28.12% |
| CWE-416 | 32 | 15 | 46.88% |
| CWE-264 | 29 | 9 | 31.03% |
| CWE-399 | 27 | 12 | 44.44% |
| CWE-476 | 24 | 9 | 37.50% |

## Method & caveats

- **exact_dedup**: remove test rows whose `(source, target)` appears in the HF train split.
- **source_dedup**: stricter; remove any test row whose `source` appears in train (even with a different target).
- **internal_dedup**: collapse duplicate `(source, target)` rows inside the test split, keeping the first.
- **cve_disjoint / project_disjoint**: remove test rows whose `cve_id` / project (`owner@repo`) appears in train.
- The model is **not retrained on deduplicated data**; this is a test-set filtering study. A fully clean model would also deduplicate the training set and retrain.
- Prediction flags come from `docs/results/trained_M1_beam50_preds.csv`; row order is checked against HF `test.csv`.
