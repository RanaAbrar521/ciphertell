# The damage model

Written by `python scripts/train_model.py`. Do not edit by hand.

The model answers one question: is this file more likely damaged or healthy? It is a logistic
regression over ten measurements. Its weights are in `src/ciphertell/model.json`, so anyone can
read them, and nothing has to be unpickled.

## Training data

2,187 real files of 37 types from 20 public archives (Govdocs1 and Filetypes1, see
`data/README.md`). Each file is used once healthy and 9 times with a different kind of
damage. That gives 21,870 examples. Healthy and damaged examples have the same total weight. The
damage consists of random bytes. No ransomware was run.

These files were also used to write the format checks. So the numbers on this page are optimistic.
The fair numbers, on files that nothing was tuned on, are in [results.md](results.md).

## Why logistic regression

Cross-validation in 5 parts. All copies of a file are always in the same part. The last two
columns are harder: the model was trained without that kind of damage.

| File | Logistic regression | Gradient boosting | Logistic regression, damage not in training | Gradient boosting, damage not in training |
|---|---|---|---|---|
| Healthy (wrongly flagged) | 0.3% | 0.4% | - | - |
| Whole file | 100% | 100% | 100% | 100% |
| First 64 KB only | 100% | 100% | 100% | 100% |
| All but the start | 90.5% | 91.3% | 89.8% | 82.1% |
| Every second 16 KB | 100% | 100% | 100% | 100% |
| 1 KB in every 16 KB | 99.5% | 99.9% | 99.5% | 99.0% |
| Hidden as Base64 text | 99.7% | 99.7% | 99.7% | 99.7% |
| Hidden as Base32 text | 99.6% | 99.9% | 99.6% | 99.9% |
| Diluted with filler bytes | 100% | 100% | 100% | 100% |
| Same bytes, wrong order | 98.8% | 98.5% | 64.3% | 63.3% |

"All but the start" is the weakest row. Formats without a check of their own, here RPM, JBIG2 and
WMA, can only be caught when their first bytes are damaged too.

The two models are close. The logistic regression was chosen because every answer can be taken apart
exactly, and because its ten weights fit on one screen.

## File types that the model has never seen

Each row is a model that was trained without this type.

| Type left out | Files | Healthy, wrongly flagged | Damaged, found |
|---|---|---|---|
| pdf | 408 | 0.5% | 100% |
| html | 382 | 0.3% | 99.6% |
| txt | 223 | 0.0% | 99.7% |
| docx | 157 | 0.6% | 99.9% |
| jb2 | 119 | 0.0% | 88.7% |
| doc | 114 | 1.8% | 100% |
| jpg | 109 | 0.0% | 99.7% |
| jar | 100 | 0.0% | 100% |
| ppt | 95 | 0.0% | 100% |
| text | 55 | 0.0% | 98.6% |
| rpm | 52 | 0.0% | 88.9% |
| xls | 49 | 0.0% | 99.8% |
| b64 | 38 | 0.0% | 99.1% |
| xlsx | 36 | 0.0% | 100% |
| bz2 | 25 | 0.0% | 100% |
| mp4 | 25 | 0.0% | 97.8% |
| avi | 24 | 0.0% | 99.1% |
| wma | 24 | 0.0% | 88.9% |
| m4a | 22 | 0.0% | 99.5% |

## Weights

A positive weight speaks for damage. The push of a measurement is its weight times its value.
Read the weights together. The measurements overlap, so one of them can correct another.

| Measurement | Name in the code | Weight |
|---|---|---|
| text whose letters follow each other by chance | `no_order` | 9.3131 |
| breaks the rules of its own format | `broken` | 5.2184 |
| share of blocks that cannot be text | `damaged_text` | 4.605 |
| text that hides random bytes, such as Base64 | `hidden_random` | 4.4673 |
| share that looks like random bytes | `random_share` | 2.5873 |
| the first bytes do not fit the file name | `header_missing` | 2.1786 |
| the first block looks like random bytes | `random_start` | 1.397 |
| randomness of the whole file | `entropy` | -0.1699 |
| random and normal parts take turns | `mixed` | -2.1893 |
| still works as its own format | `valid` | -3.3873 |

Intercept: -2.0542
