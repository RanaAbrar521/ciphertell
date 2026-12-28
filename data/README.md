# Data

## In this repository

| Folder | What it is | Origin |
|---|---|---|
| `sample/incident/` | A made-up working day with a harmless test attack: the inventory of 160 files and the log of every change | Written by `scripts/make_sample.py`, MIT licence like the code |
| `sample/files/` | Four healthy dummy files to try the file check with | The same script |

Nothing in `sample/` comes from a real person or company. No file was encrypted. The "damage" is
random bytes, written into a temporary folder that was deleted afterwards. Make the same data again
with:

```
python scripts/make_sample.py
```

## Public data that is downloaded

The program, the dashboard and the tests need none of this. It is only for training and
evaluation: about 4 GB of documents and 4 GB of recordings. Everything goes to `data/external/`,
which Git ignores.

```
python scripts/download_data.py
```

| Data | Used for | Terms | Fixed version |
|---|---|---|---|
| [Govdocs1](https://digitalcorpora.org/corpora/file-corpora/files/), parts 001 to 007 and the sets of docx, xlsx and pptx files | Real documents from public US government web sites | Free for research, and may be passed on as far as its makers know | SHA-256 of every archive in `scripts/corpus.py` |
| Filetypes1, on the [same server](https://digitalcorpora.org/) | More file types, such as videos, archives and Base64 text | Each file keeps its own licence, listed in the collection | SHA-256 of every archive in `scripts/corpus.py` |
| [RanSAP](https://github.com/manabu-hirano/RanSAP), 96 recordings | Disk activity of 7 ransomware families and 5 normal programs | CC BY-ND 4.0 | Commit `a6684bf` |

This repository holds no copy of these files and no changed version of them. It publishes only
counts and averages.

**Be careful:** some of the Govdocs1 documents carry old malware, because they are real files from
the web. The scripts read them straight from the archives and look only at their bytes. Do not
unpack the archives and open the files. A virus scanner may report the archives.

RanSAP contains recordings of disk activity as tables of numbers. It contains no malware.

## Which files are for training, and which for testing

`scripts/corpus.py` lists every archive and says which part of its files is for development and
which for the test. The checks were written and the model was trained with development files only.

- Most archives belong to one side. Where one archive serves both, such as the MP3 songs, a fixed
  number made from each file name decides, so the two parts never overlap.
- Test files that also appear in the development part are found by their SHA-256 and removed before
  anything is measured.
- The test was run twice. After the first round showed a fault with AVI videos, those archives moved
  to development and fresh ones took their place. [docs/results.md](../docs/results.md) says more.

## Please cite the makers of the data

- S. Garfinkel, P. Farrell, V. Roussev, G. Dinolt, "Bringing science to digital forensics with
  standardized forensic corpora", Digital Investigation, 2009.
  [doi:10.1016/j.diin.2009.06.016](https://doi.org/10.1016/j.diin.2009.06.016)
- M. Hirano, R. Hodota, R. Kobayashi, "RanSAP: An open dataset of ransomware storage access patterns
  for training machine learning models", Forensic Science International: Digital Investigation, 2022.
  [doi:10.1016/j.fsidi.2021.301314](https://doi.org/10.1016/j.fsidi.2021.301314)
- M. Hirano, R. Kobayashi, "Machine Learning Based Ransomware Detection Using Storage Access Patterns
  Obtained From Live-forensic Hypervisor", IOTSMS 2019.
  [doi:10.1109/IOTSMS48152.2019.8939214](https://doi.org/10.1109/IOTSMS48152.2019.8939214)
