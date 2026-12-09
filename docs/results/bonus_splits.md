# Bonus splits — VulRepair M1 (beam 50)

Post-hoc evaluation of the released checkpoint `MickyMike/VulRepair` on filtered test sets. No retraining: the model saw the original training split, including duplicated pairs. These numbers measure how much of the headline score survives when leaked / overlapping rows are removed.

## Summary

| Split | n | removed | hits | %PP | Δ vs full |
|---|---:|---:|---:|---:|---:|
| `full` | 1,706 | 0 | 746 | 43.73% | +0.00% |
| `exact_dedup` | 909 | 797 | 231 | 25.41% | -18.32% |
| `source_dedup` | 908 | 798 | 231 | 25.44% | -18.29% |
| `internal_dedup` | 1,615 | 91 | 728 | 45.08% | +1.35% |
| `exact_internal` | 820 | 886 | 215 | 26.22% | -17.51% |
| `cve_disjoint` | 161 | 1,545 | 5 | 3.11% | -40.62% |
| `project_disjoint` | 18 | 1,688 | 2 | 11.11% | -32.62% |

Full: **746/1,706 = 43.73%**.

## Exact-pair leakage breakdown

| Subset | n | hits | %PP |
|---|---:|---:|---:|
| leaked (pair in train) | 797 | 515 | 64.62% |
| clean (pair not in train) | 909 | 231 | 25.41% |

Leaked rows are **46.7%** of the test set; they account for **69.0%** of all correct predictions.

## Top CWEs on the exact-dedup split

| CWE | n | hits | %PP |
|---|---:|---:|---:|
| CWE-119 | 241 | 46 | 19.09% |
| CWE-20 | 82 | 23 | 28.05% |
| CWE-125 | 79 | 10 | 12.66% |
| CWE-000 | 64 | 25 | 39.06% |
| CWE-787 | 36 | 6 | 16.67% |
| CWE-190 | 32 | 12 | 37.50% |
| CWE-416 | 32 | 11 | 34.38% |
| CWE-264 | 29 | 9 | 31.03% |
| CWE-399 | 27 | 12 | 44.44% |
| CWE-476 | 24 | 13 | 54.17% |

## Method & caveats

- **exact_dedup**: remove test rows whose `(source, target)` appears in the HF train split.
- **source_dedup**: stricter; remove any test row whose `source` appears in train (even with a different target).
- **internal_dedup**: collapse duplicate `(source, target)` rows inside the test split, keeping the first.
- **cve_disjoint / project_disjoint**: remove test rows whose `cve_id` / project (`owner@repo`) appears in train.
- The model is **not retrained on deduplicated data**; this is a test-set filtering study. A fully clean model would also deduplicate the training set and retrain.
- Prediction flags come from `docs/results/vulrepair_predictions_beam50.csv`; row order is checked against HF `test.csv`.
