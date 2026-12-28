# Results

Written by `python scripts/evaluate.py` on 2026-12-28. Do not edit by hand.
Computer: 4 processor cores, Linux, Python 3.13.18.

## How to read this page

- Sections 1 to 4 use **real files that nothing was tuned on**. The checks were written and the
  model was trained with other files. 36 test files that also exist in the development
  data were removed before measuring.
- The damage is made with **random bytes in memory**. No ransomware was run. Good encryption and
  random bytes look the same without the key, but real ransomware can differ in other ways.
- Section 5 uses **made-up files**. It shows that the parts work together. It does not show how
  often the tool is right in a real office.
- "Entropy check only" is the usual simple rule: alarm when 3 changed files within 60 seconds have an entropy above 7.5 of 8.

## 1. One file: damaged or healthy?

2,457 real files of 31 types, each once healthy and 9 times damaged.

| File | ciphertell | 95% interval | Format check alone | Entropy above 7.5 |
|---|---|---|---|---|
| **Healthy (wrongly flagged)** | 0.4% | 0.2% to 0.7% | 0.4% | 33.7% |
| Whole file | 100% | 99.8% to 100.0% | 99.3% | 99.0% |
| First 64 KB only | 99.9% | 99.8% to 100.0% | 99.3% | 75.7% |
| All but the start | 93.2% | 92.2% to 94.2% | 92.6% | 97.2% |
| Every second 16 KB | 100% | 99.8% to 100.0% | 99.3% | 63.9% |
| 1 KB in every 16 KB | 99.4% | 99.0% to 99.6% | 99.3% | 36.5% |
| Hidden as Base64 text | 99.2% | 98.7% to 99.5% | 64.7% | 0.0% |
| Hidden as Base32 text | 99.3% | 98.9% to 99.6% | 64.6% | 0.0% |
| Diluted with filler bytes | 100% | 99.8% to 100.0% | 99.3% | 0.0% |
| Same bytes, wrong order | 97.8% | 97.1% to 98.3% | 57.5% | 33.7% |

Two numbers matter most. The entropy rule flags 33.7% of all healthy files, because
photos, PDF and Office files are compressed and look random. And it finds none of the files that
hide as Base64 or Base32 text. The gap that the survey papers describe is real.

### By file type

Types with at least 10 files. Damage of all 9 kinds together.

| Type | Files | Healthy, wrongly flagged | Healthy, above entropy 7.5 | Damaged, found | Damaged, above entropy 7.5 |
|---|---|---|---|---|---|
| html | 477 | 4 | 0 | 99.3% | 37.6% |
| pdf | 463 | 1 | 359 | 100% | 60.8% |
| txt | 322 | 0 | 0 | 99.1% | 32.5% |
| doc | 151 | 1 | 9 | 99.9% | 30.6% |
| jpg | 121 | 0 | 118 | 100% | 65.8% |
| wav | 118 | 0 | 55 | 94.9% | 49.6% |
| ppt | 111 | 0 | 47 | 99.9% | 45.7% |
| pptx | 100 | 0 | 92 | 100% | 64.0% |
| xls | 95 | 3 | 1 | 99.1% | 27.8% |
| swf | 92 | 0 | 85 | 88.9% | 64.5% |
| rtf | 88 | 0 | 0 | 99.9% | 26.9% |
| js | 43 | 0 | 0 | 92.0% | 33.6% |
| css | 42 | 0 | 0 | 99.2% | 41.3% |
| csv | 33 | 0 | 0 | 100% | 34.3% |
| png | 33 | 0 | 5 | 100% | 47.8% |
| ps | 31 | 0 | 0 | 100% | 28.3% |
| gif | 29 | 0 | 29 | 100% | 66.7% |
| xml | 28 | 0 | 0 | 100% | 42.5% |
| gz | 16 | 0 | 14 | 100% | 64.6% |
| mov | 15 | 0 | 0 | 91.9% | 33.3% |
| log | 15 | 0 | 0 | 100% | 29.6% |

### Healthy files that were called damaged

| Type | What the check says | Files |
|---|---|---|
| html | Readable text, but without the < that every html file has. | 4 |
| xls | The table of contents points nowhere. | 2 |
| dwf | No known format. | 1 |
| doc | The name says OLE, but the first bytes do not fit. | 1 |
| pdf | 1 of 59 checked parts of the PDF cannot be unpacked. | 1 |
| xls | The name says OLE, but the first bytes do not fit. | 1 |

Many of these files are really broken, cut off, or carry the wrong name. A file that is already
unreadable when the inventory is taken never counts against the folder.

### What is missed

Damage behind an untouched start stays hidden in formats without a check of their own, such as Flash
(swf), WMA, RAR or FLAC. In formats that the program does not know at all, such as dBase, a few
damaged stripes stay below the limit. Very small files give little to measure.

Combinations of type and damage where fewer than 90% of the files were found (at least 3 files).

| Type | Damage | Files | Found |
|---|---|---|---|
| dbase3 | 1 KB in every 16 KB | 4 | 0.0% |
| eps | 1 KB in every 16 KB | 4 | 0.0% |
| swf | All but the start | 92 | 0.0% |
| unk | 1 KB in every 16 KB | 7 | 0.0% |
| mov | All but the start | 15 | 26.7% |
| wav | All but the start | 118 | 54.2% |
| js | Same bytes, wrong order | 43 | 74.4% |
| js | Hidden as Base64 text | 43 | 74.4% |
| js | Hidden as Base32 text | 43 | 79.1% |

## 2. A whole folder: how many files are lost before the alarm?

Random folders with 300 of the real test files, 100 runs for each number. The typical run,
and the worst run in brackets. In the last two columns of ciphertell, people keep saving healthy
files between the damaged ones.

| Damage | ciphertell, no other work | ciphertell, 5 normal saves per damaged file | ciphertell, 20 normal saves per damaged file | Entropy check only, no other work |
|---|---|---|---|---|
| Whole file | 4 (worst 4) | 5 (worst 5) | 6 (worst 8) | 3 |
| First 64 KB only | 4 (worst 4) | 5 (worst 5) | 6 (worst 8) | 4 |
| All but the start | 5 (worst 7) | 6 (worst 9) | 8 (worst 18) | 3 |
| Every second 16 KB | 4 (worst 5) | 5 (worst 6) | 6 (worst 8) | 4 |
| 1 KB in every 16 KB | 6 (worst 8) | 7 (worst 11) | 12 (worst 25) | 8 |
| Hidden as Base64 text | 4 (worst 5) | 5 (worst 6) | 6 (worst 8) | never |
| Hidden as Base32 text | 4 (worst 5) | 5 (worst 6) | 6 (worst 8) | never |
| Diluted with filler bytes | 4 (worst 5) | 5 (worst 6) | 7 (worst 8) | never |
| Same bytes, wrong order | 6 (worst 9) | 6 (worst 9) | 10 (worst 19) | 8 |

## 3. A quiet folder: false alarms

20 random folders of real files, 5,000 healthy saves in each.

- ciphertell: 0 alarms in 100,000 saves. The highest score was 48%
  of the alarm line.
- Entropy check only: a false alarm in every folder, typically after 10 saves
  (one save each second).

In these runs, mistakes are spread evenly over the files. In a real folder they can come together,
for example when one program writes many files of an unusual type.

## 4. Everyday work under the live watcher

Real programs change real files on a real disk while the watcher runs.

| Work | Changes | Called damaged | Highest score | ciphertell | Entropy check only |
|---|---|---|---|---|---|
| Unpack an archive with documents | 520 | 0 | 0% | quiet | ALARM |
| Export photos over the originals | 60 | 0 | 0% | quiet | ALARM |
| Convert photos to PNG, delete the originals | 120 | 0 | 0% | quiet | ALARM |
| Rename all photos | 60 | 0 | 0% | quiet | quiet |
| Save Office files (draft, then rename) | 98 | 0 | 0% | quiet | ALARM |
| Compress logs, delete the originals | 120 | 0 | 0% | quiet | ALARM |
| Build and pack software | 351 | 0 | 0% | quiet | quiet |
| Switch between git branches | 356 | 0 | 0% | quiet | ALARM |
| Write to a database | 4 | 0 | 0% | quiet | quiet |
| Download files in pieces | 60 | 0 | 0% | quiet | ALARM |
| Save password-protected ZIP files | 60 | 0 | 0% | quiet | ALARM |
| Encrypt a folder file by file on purpose | 120 | 59 | 100% | ALARM | ALARM |

The last line is an honest limit. Encrypting a folder file by file and deleting the originals looks
the same as an attack, because it does the same thing to the files. Only a person can tell the
difference.

## 5. The lab: a functional check on made-up files

Largest number of files lost in 3 runs with 64 dummy files, one damaged file each second.
The columns say what happens to the file names.

| Damage | in-place | rename | copy-delete | Entropy check only |
|---|---|---|---|---|
| Whole file | 4 | 3 | 4 | 3 |
| First 64 KB only | 4 | 3 | 4 | 3 |
| All but the start | 8 | 6 | 4 | 3 |
| Every second 16 KB | 4 | 3 | 4 | 3 |
| 1 KB in every 16 KB | 6 | 5 | 4 | 7 |
| Hidden as Base64 text | 4 | 3 | 4 | never |
| Hidden as Base32 text | 4 | 3 | 4 | never |
| Diluted with filler bytes | 4 | 4 | 4 | never |
| Same bytes, wrong order | 6 | 5 | 4 | 7 |

Different speeds, with every file damaged completely:

| Files per minute | ciphertell | ciphertell with decoys | Entropy check only |
|---|---|---|---|
| 600 | 4 | 1 | 3 |
| 10 | 4 | 1 | 3 |
| 1 | 4 | 1 | never |
| 0.2 | 4 | 1 | never |

### A race against the clock

The real watcher runs while up to 1500 dummy files are damaged at real speed (median of 3
runs).

| Files damaged per second | Lost before the alarm | Seconds until the alarm |
|---|---|---|
| 11 | 9 | 0.8 |
| 49 | 30 | 0.6 |
| 206 | 116 | 0.6 |
| 1707 | 908 | 0.5 |

The watcher waits until a file has been quiet for half a second, because a file that is still being
written looks damaged. So a very fast attack damages many more files than four before the alarm.
The number of lost files depends on the speed of the attack, not only on the detector.

For comparison: [Splunk SURGe](https://www.splunk.com/en_us/blog/security/gone-in-52-seconds-and-42-minutes-a-comparative-analysis-of-ransomware-encryption-speed.html)
measured ten ransomware families on 98,561 files. The average family needed about 43 minutes, which
is about 40 files per second. The fastest, LockBit, needed about 6 minutes, or 280 files per second.

## 6. How fast is the check?

| File size | Files | Typical time | Slowest 5% need more than |
|---|---|---|---|
| up to 100 KB | 1305 | 1 ms | 4 ms |
| 100 KB to 1 MB | 774 | 5 ms | 18 ms |
| 1 MB to 8 MB | 371 | 29 ms | 108 ms |

## 7. Is disk activity alone enough? A negative result

RanSAP holds recordings of the disk activity of real ransomware (7 families) and normal
programs (5). A gradient boosting model saw all programs but one, and then had to judge the
one it had never seen, in windows of ten seconds.

| Program (never seen in training) | Is ransomware | Windows | Model says attack | Entropy rule says attack |
|---|---|---|---|---|
| Cerber | yes | 146 | 94% | 27% |
| Darkside | yes | 214 | 83% | 27% |
| GandCrab4 | yes | 148 | 98% | 62% |
| Ryuk | yes | 140 | 96% | 54% |
| Sodinokibi | yes | 138 | 96% | 54% |
| TeslaCrypt | yes | 66 | 73% | 12% |
| WannaCry | yes | 80 | 5% | 30% |
| AESCrypt | no | 80 | 0% | 100% |
| Excel | no | 138 | 78% | 0% |
| Firefox | no | 161 | 87% | 4% |
| SDelete | no | 80 | 100% | 100% |
| Zip | no | 85 | 0% | 100% |

The model misses whole families and flags normal programs. Five normal programs are few, so this is
a hard test, and a larger data set would help. Still, it fits what the survey papers say: models of
behaviour do not carry over well to programs they have not seen. That is why ciphertell looks at
the files themselves, where the damage has to show.

## Checks against fooling ourselves

- No file is used for both development and test. 36 identical copies were removed.
- This is the second round. The first round used other archives and showed that healthy AVI videos
  were always called damaged. Checks for AVI, WAV, MP3 and XZ files were added, the archives of the
  first round moved to development, and fresh ones took their place. Five small sets (XLSX, RTF, JS,
  CSS, MOV) are in both rounds. Nothing was tuned on them.
- The column "Format check alone" has no trained part at all. Most of the result comes from it, so
  the high numbers are not a trick of the model.
- Damage uses new random bytes for every file.
- The kinds of damage are the same in training and test. For damage that the model has never seen,
  see the last columns in [model.md](model.md).
