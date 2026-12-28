# How ciphertell works

## The idea in one paragraph

Ransomware can hide its speed, its name and its high entropy. It cannot hide that the files stop
working, because that is its purpose. So ciphertell remembers every file while it is healthy, checks
each changed file against the rules of its own format, and adds up the evidence until the alarm line
is reached.

## Parts

| Module | Job |
|---|---|
| `formats.py`, `media.py` | Check whether a file still follows the rules of its format |
| `randomness.py`, `content.py` | Turn a file into ten measurements |
| `model.py`, `model.json` | Turn the measurements into a chance of damage |
| `inventory.py`, `workspace.py` | Remember every healthy file, outside of the watched folder |
| `detector.py`, `events.py` | Weigh each change and add up the score |
| `monitor.py`, `watcher.py` | Connect the detector to a real folder, live or on demand |
| `decoys.py` | Place and remove decoy files |
| `alerts.py` | Tell people: screen, log file, webhook |
| `recovery.py` | List what to restore, and check the restored files |
| `damage.py`, `dummies.py`, `lab.py` | Test the detector without any ransomware |
| `entropy_only.py` | The usual simple detector, for comparison |
| `tables.py` | Tables for the dashboard |

## 1. Does the file still work?

Encrypted data and compressed data both look random. A photo has almost the same entropy as an
encrypted photo. The difference is that the photo still follows the rules of its format.

| Format | What is checked |
|---|---|
| ZIP, DOCX, XLSX, PPTX, JAR | The index, and the checksum of the packed parts |
| PDF | The index at the end, and up to 48 compressed parts spread over the file |
| JPEG | The segments, and the byte after every `FF` in the picture data |
| PNG, GIF | The checksum of each part, or the chain of blocks |
| GZIP, BZIP2, XZ | Unpacking, with the built-in checksums |
| 7Z | The checksums of the header and the index |
| DOC, XLS, PPT | The allocation tables of the small file system inside |
| MP4, MOV, M4A | The chain of boxes, and for H.264 and H.265 the pieces of the video |
| AVI, WAV, WebP | The chain of chunks. Plain sound must also not be pure noise |
| MP3 | The chain of sound frames |
| Text, HTML, XML, RTF, code | No binary blocks, and the signs that every such file contains |

Other formats get no yes or no. If they are known to be compressed, such as RAR, FLAC, WMA or Flash,
random-looking blocks say nothing about them and are not counted. Damage behind an untouched start
stays hidden there. For the rest, the general measurements decide.

Files are read up to 16 MB, and unpacking stops at 16 MB, so that a "zip bomb" cannot fill the
memory.

## 2. Ten measurements and a small model

`content.py` also measures how many 4 KB blocks look random (chi-square test), whether random and
normal parts take turns, whether a text is really Base64, Base32, hex, ASCII85 or URL encoding of
random bytes, and whether the letters of a text follow each other by chance.

The last one works against encryption that keeps the format: it shuffles the text and asks how much
the next letter depends on the letter before. In real text it depends a lot. In scrambled text it
does not.

A logistic regression joins the measurements. [model.md](model.md) shows the training, the weights
and the comparison with a stronger model.

## 3. The score

The score is a CUSUM, a method from quality control. Every change to a known file adds points:

```
points = log(1 - s + s × ratio)
```

- `ratio` says how many times likelier the measurements are for a damaged file than for a healthy
  one. It comes from the model and is limited to 200, so that no single file can start an alarm.
- `s` is the expected share of the attacker in all changes, 5% by default. That is why a healthy
  save takes only a little away, and an attack between normal work is still found.
- The score never falls below zero. The alarm line is `log(10000)`, about 9.2 points.

One clearly damaged file adds about 2.4 points. So the alarm comes after four of them, no matter
whether that takes a second or a month.

| Evidence | Points | Source of the number |
|---|---|---|
| Healthy change | -0.05 | Follows from the formula |
| Readable file is damaged now | up to 2.4 | Learned from data |
| Original deleted, unreadable copy left (within 5 minutes) | up to 2.4 | Learned from data |
| File without a known name lost its format | 1.4 | Judgement |
| Text that reads like a ransom note | 1.4 | Judgement |
| Third and later file with the same unknown extension | 0.7 | Judgement |
| Decoy touched | 9.2, the whole line | Judgement |
| New unreadable file | 0 | On purpose, see below |

All numbers can be changed in a settings file. See
[`default_config.yaml`](../src/ciphertell/default_config.yaml).

**What is not counted.** A new file that cannot be read is no evidence by itself. It may be a
password safe or an encrypted backup. It counts only when an original disappears at the same time.
Files that were unreadable from the start never count, and each file counts once.

## 4. The inventory

`ciphertell init` reads every file once and keeps the path, size, time, format and SHA-256 checksum
in a small SQLite database. It lies outside of the watched folder, and the program refuses to put it
inside. The database holds no file content.

Because the original name, the time of damage and the old checksum are known, the recovery plan can
say which files to restore, from which time, and later whether the restored files are the right ones.

## 5. Two ways to run

- `watch` follows the notifications of the operating system. A file is checked after it has been
  quiet for half a second, or after three seconds at the latest.
- `check` compares the folder with the inventory once. It suits network drives and mounted backups,
  where live notifications are missing.

Both use the same detector and the same database, and the score survives a restart.

## 6. The lab, and why it is safe

The lab tests the detector with dummy files. Its rules are part of the code and are checked by tests:

- It works only in a new temporary folder that it makes itself. There is no option for another one.
- It changes only files that it made itself, and refuses paths outside of its folder.
- It writes random bytes. It contains no encryption and no network access.

## Security of the tool itself

- Files are only read, never run or opened with other programs.
- The model is plain JSON. Nothing is unpickled.
- File names in the CSV list cannot become spreadsheet formulas.
- Control characters in file names are replaced before a name is shown, because an attacker chooses
  the names. Names that are not valid text are kept exactly and do not stop the watcher.
- The tests feed thousands of broken files to the format checks. Each one must give an answer.
- Alerts go only to `https://` addresses, or to the same computer.
- The program never stops other programs and never changes files of the user. The only files it
  writes into the folder are decoys, and only when asked.

An attacker with administrator rights can stop the watcher or delete the inventory. Run it on
another computer than the one that people work on, for example on the file server or a backup
server.

## MITRE ATT&CK

The tool looks for [T1486, Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/).
Because it looks at damage and not at intent, it also reacts to overwritten files, which belong to
T1485, Data Destruction. The ransom note check is close to T1491.001, Internal Defacement.
