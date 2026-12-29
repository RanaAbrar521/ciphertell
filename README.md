# ciphertell

Monitors file-format changes for signs of ransomware-related damage and builds a recovery list
from the recorded inventory. The evaluation below documents detected cases, missed cases, and limits.

[![CI](https://github.com/RanaAbrar521/ciphertell/actions/workflows/ci.yml/badge.svg)](https://github.com/RanaAbrar521/ciphertell/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](pyproject.toml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

![Dashboard with an alarm, the score over time and the number of damaged files](docs/images/alarm.png)

*The dashboard with the made-up sample incident.*

## The problem

Simple ransomware detectors look for files that suddenly look random (high entropy) or for many
changes in a short time. Both are easy to avoid. An attacker can write the encrypted data as Base64
text, encrypt only a small part of each file, or work slowly. At the same time, the entropy check
gives false alarms, because photos, PDF and Office files look random when they are healthy.

Loss of a file's expected structure is another useful signal. `ciphertell` remembers each file while
it is healthy and checks whether subsequent content still satisfies the implemented format checks.
Passing those checks does not guarantee that every part of a file is intact or usable.

It is for a small IT team with a shared folder or a file server, and without an endpoint security
platform.

## Features

- **Checks file-format structure.** It tests the inner rules of ZIP and Office files, PDF, JPEG, PNG,
  GIF, MP4, AVI, WAV, MP3, old Office files, compressed files and text.
- **Looks behind text disguises,** such as Base64, Base32, hex and ASCII85, and notices text whose
  letters were only shuffled.
- **Accumulates evidence across changes.** Low-rate damage can trigger an alert; the outcome also
  depends on intervening activity and the configured thresholds.
- **Explains itself.** Every alarm says which file, which rule was broken and how many points it
  gave. The model is a list of ten weights in a JSON file.
- **Says what to restore:** each damaged file, its old name, the time to restore from, and a check of
  the restored files against their old checksums.
- **Decoy files and ransom notes** as extra evidence, with alerts on the screen, in a log file and to
  a webhook.
- **A safe attack lab** with nine kinds of damage. It uses random bytes on its own dummy files, and
  contains no encryption.
- **Monitors existing documents.** Detection does not stop programs or repair documents. Optional
  decoy commands create or remove tool-managed decoy files; inventory, logs, and reports are written
  separately.

![A half-damaged text file, with the damaged blocks and the reasons of the model](docs/images/file-check.png)

## Quick start

You need [Git](https://git-scm.com/) and [Python](https://www.python.org/downloads/) 3.12 or newer.

**Windows (PowerShell)**

```powershell
git clone https://github.com/RanaAbrar521/ciphertell.git
cd ciphertell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt .
.venv\Scripts\python -m streamlit run app/dashboard.py
```

**Mac and Linux**

```bash
git clone https://github.com/RanaAbrar521/ciphertell.git
cd ciphertell
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt .
.venv/bin/python -m streamlit run app/dashboard.py
```

The dashboard opens at <http://localhost:8501> and shows the sample incident. The tab "Attack lab"
plays a harmless attack.

### Protect a folder

On Windows, write `.venv\Scripts\python` in place of `.venv/bin/python`.

```bash
# 1. Remember all files while they are healthy, and add decoy files
.venv/bin/python -m ciphertell init /path/to/folder --decoys

# 2. Watch the folder live
.venv/bin/python -m ciphertell watch /path/to/folder

# Or compare it once, for example every hour, on a network drive or a mounted backup
.venv/bin/python -m ciphertell check /path/to/folder

# 3. After an attack: list what to restore, then check the restored files
.venv/bin/python -m ciphertell recover /path/to/folder --out restore.csv
.venv/bin/python -m ciphertell verify /path/to/folder /path/to/restored/files
```

`check` ends with exit code 1 during an alarm, so a scheduled task can react to it. To send alerts to
a chat or a ticket system, set the variable `CIPHERTELL_WEBHOOK_URL`. To change the limits, copy
[`default_config.yaml`](src/ciphertell/default_config.yaml), edit it, and pass it with `--config`.

![The restore list with the old name, the new name and the time of damage](docs/images/restore-list.png)

### Try an attack without any danger

```bash
.venv/bin/python -m ciphertell lab --method base64 --files-per-minute 1 --no-decoys
```

This is the real output:

```text
Attack: Hidden as Base64 text. Printable text has low entropy.
  ciphertell: alarm after 4 of 120 files
  entropy check only: no alarm, all 120 files lost
```

### Docker

```bash
docker build -t ciphertell .
docker run --rm -p 127.0.0.1:8501:8501 ciphertell
```

## How it works

```mermaid
flowchart LR
    A[File changes] --> B[Does it still work<br>as its own format?]
    A --> C[Random blocks,<br>hidden encodings,<br>letter order]
    B --> D[Small model<br>with ten weights]
    C --> D
    I[(Inventory of<br>healthy files)] --> E
    D --> E[Score adds up<br>file by file]
    N[Decoys, ransom notes,<br>new extensions] --> E
    E -->|alarm line| F[Alert with reasons]
    I --> G[Restore list]
    E --> G
```

Each change to a known file adds points or takes a few away. The points are the logarithm of a
likelihood ratio (a method called CUSUM), so the alarm line has a clear meaning, and no single
damaged file is enough to start an alarm. Four clearly damaged files reach the line, no matter
whether that takes a second or a month. [docs/architecture.md](docs/architecture.md) explains every
step.

## Results

Measured on 2,457 real public documents of 31 types that were not used to build the tool. Each file
was tested healthy and with nine kinds of damage.

| Test | ciphertell | Entropy check only |
|---|---|---|
| Healthy files wrongly flagged | 0.4% | 33.7% |
| Fully damaged files found | 100% | 99.0% |
| Files with 1 KB damaged in every 16 KB found | 99.4% | 36.5% |
| Files hidden as Base64 text found | 99.2% | 0.0% |
| Files where only the start stays healthy found | 93.2% | **97.2%** |
| Files lost before the alarm, in folders of real files | 4 to 6, worst 9 | 3 to 8, and never an alarm for three kinds |
| The same, with 20 normal saves for each damaged file | 6 to 12, worst 25 | not tested |
| False alarms in 100,000 normal saves | 0 | one after about 10 saves |
| 12 everyday jobs (unpacking, photo export, git, backups) | 1 false alarm | 9 false alarms |

Repeat every number with two commands. The first one downloads about 8 GB of public data at a fixed
version. The research tools must be installed once. Times depend on your computer.

```bash
.venv/bin/python -m pip install -e ".[research]"
.venv/bin/python scripts/download_data.py
.venv/bin/python scripts/evaluate.py
```

**What these numbers do not prove**

- **No real ransomware was run.** The damage is random bytes, written in patterns that real families
  use or that research papers describe. Without the key, good encryption looks the same, but a real
  attack can differ in other ways.
- **A fast attack does more damage.** The watcher waits half a second until a file is complete. With
  about 200 damaged files per second, 116 files were lost before the alarm.
- **Some damage is missed.** When only the start of a file stays healthy, 6.8% of the files are not
  found, above all in formats without their own check, such as Flash.
- Most of the documents come from public US government web sites and are more than ten years old.
  Your files may be different.

The full tables, the missed cases and a negative result on
[recordings of real ransomware](docs/results.md#7-is-disk-activity-alone-enough-a-negative-result)
are in [docs/results.md](docs/results.md). The training is described in
[docs/model.md](docs/model.md).

## What is different here

Many public projects watch a folder and measure entropy. Checking the file format is not a new idea
either: the research system [Rhea](https://arxiv.org/abs/2601.18216) (2026) does it on snapshots in
the cloud. This project brings that idea to one ordinary computer and combines it with

1. an inventory, so that a file only counts if it worked before,
2. a score that ignores speed, so that slow attacks do not get away,
3. a restore list with checksums, because the work starts after the alarm,
4. an open test on real files, with the misses and a comparison to the simple method.

## Project structure

```
ciphertell/
├── src/ciphertell/   all logic: file checks, model, score, watcher, restore list, command line
├── app/              Streamlit dashboard
├── tests/            unit tests, broken files, and a run of the real watcher
├── scripts/          download the public data, train the model, rebuild the reports in docs/
├── data/sample/      small made-up incident for the dashboard
└── docs/             architecture, model, results, screenshots
```

Run the tests:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt -e .
.venv/bin/python -m ruff check .
.venv/bin/python -m pytest
```

## Limitations

- It gives an alarm and does not stop the attack. Backups that the attacker cannot reach stay the
  most important protection.
- It must run before the attack, because it needs to know the healthy files.
- Encrypting a folder on purpose, file by file, looks the same as an attack and gives an alarm.
- Files that were encrypted from the start, such as password safes, cannot be judged.
- An attacker with administrator rights can stop the watcher. Run it on another computer than the one
  that people work on, for example with `check` on the backup server.
- The operating system can lose notifications when very many files change at once. Run `check` from
  time to time as well.
- Only the first 16 MB of a file are checked.
- Developed and tested on Linux. It is written for Windows and macOS too, but was not tested there
  yet.
- This is a personal project, not a replacement for a security product or a security team.

## Roadmap

- Checks for more formats, starting with FLAC, RAR and Flash
- Tests on Windows and macOS in CI
- A direct comparison with snapshots of a backup tool, so that the restore list names the right
  snapshot
- A test on more recordings of real attacks

## Related research

For development checks and private security reports, see [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).

The author is co-author of the first three papers and first author of the fourth. No text and no
result of them is used here, and no accuracy number of them belongs to this tool.

| Paper | What the project takes up |
|---|---|
| Khaliq et al., *Ransomware Attacks: Tools and Techniques for Detection*, ICCR 2024, [doi:10.1109/ICCR61006.2024.10532926](https://doi.org/10.1109/ICCR61006.2024.10532926) | The steps collect, bring into one format, connect, and trigger |
| Malik et al., *Behavior and Characteristics of Ransomware – A Survey*, ICCR 2024, [doi:10.1109/ICCR61006.2024.10532983](https://doi.org/10.1109/ICCR61006.2024.10532983) | The warning that encodings such as Base64 defeat entropy checks |
| Delshadi et al., *Empowerment of Artificial Intelligence (AI) in Preventing and Detecting Ransomware: An Analytical Review*, Spectrum of Engineering Sciences, 2025, [doi:10.5281/zenodo.17046488](https://doi.org/10.5281/zenodo.17046488) | The call for models that explain themselves and are tested on cases they have not seen |
| Ibrar et al., [*Econnoitering Data Protection and Recovery Strategies in the Cyber Environment: A Thematic Analysis*](https://ijeci.lgu.edu.pk/ijeci/article/view/237), International Journal for Electronic Crime Investigation, 2024 | The view that recovery belongs to protection |

Work of others that shaped the tests:

- J. Lee, K. Lee, [*A Method for Neutralizing Entropy Measurement-Based Ransomware Detection
  Technologies Using Encoding Algorithms*](https://doi.org/10.3390/e24020239), Entropy, 2022
- J. Lee et al., [*Neutralization Method of Ransomware Detection Technology Using Format Preserving
  Encryption*](https://doi.org/10.3390/s23104728), Sensors, 2023
- [*Intermittent File Encryption in Ransomware: Measurement, Modeling, and
  Detection*](https://arxiv.org/abs/2510.15133), 2025
- B. H. Kim, S. M. Hong, M. Mannan, [*Rhea: Detecting Privilege-Escalated Evasive Ransomware Attacks
  Using Format-Aware Validation in the Cloud*](https://arxiv.org/abs/2601.18216), preprint, 2026

## Licence and credits

The code has the [MIT licence](LICENSE).

- Real documents for training and testing:
  [Govdocs1 and Filetypes1](https://digitalcorpora.org/) of Digital Corpora. None of these files is
  in this repository.
- Recordings of ransomware: [RanSAP](https://github.com/manabu-hirano/RanSAP), CC BY-ND 4.0. Only
  counts and averages are published here. [data/README.md](data/README.md) names the papers to cite.
- Technique names and numbers: MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
  © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
  MITRE Corporation.
- Built with [NumPy](https://numpy.org/), [watchdog](https://github.com/gorakhargosh/watchdog),
  [PyYAML](https://pyyaml.org/), [Streamlit](https://streamlit.io/),
  [pandas](https://pandas.pydata.org/) and [Vega-Altair](https://altair-viz.github.io/). The model
  was trained with [scikit-learn](https://scikit-learn.org/).

This project is not connected with or approved by any of the organisations named here.

**Author:** Muhammad Ibrar, IT administrator and cybersecurity and AI researcher.
[GitHub](https://github.com/RanaAbrar521) ·
[LinkedIn](https://www.linkedin.com/in/muhammad-ibrar-04mh04/) ·
[Google Scholar](https://scholar.google.com/citations?user=0T4rB38AAAAJ&hl=en)


