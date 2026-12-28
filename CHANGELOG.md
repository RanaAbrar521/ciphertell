# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-28

First release.

### Added

- Checks for the rules of ZIP and Office files, PDF, JPEG, PNG, GIF, GZIP, BZIP2, XZ, 7Z, old Office
  files, MP4, AVI, WAV, WebP, MP3 and text files.
- Detection of random bytes that are hidden as Base64, Base32, hex, ASCII85 or URL encoding, and of
  text whose letters were shuffled.
- A small logistic regression with ten measurements, stored as readable JSON.
- A score that adds up evidence over any length of time (CUSUM), with one adjustable alarm line.
- Extra evidence: decoy files, ransom notes, new file extensions, originals replaced by unreadable
  copies.
- An inventory of healthy files, a recovery plan with the time to restore from, and a check of the
  restored files.
- `ciphertell` command with `init`, `watch`, `check`, `recover`, `verify`, `decoys`, `reset`,
  `inspect` and `lab`.
- Alerts on the screen, in a log file and to a webhook.
- Streamlit dashboard with the attack story, the restore list, a file check and an attack lab.
- Evaluation on real documents that nothing was tuned on, on twelve everyday jobs, and on recordings
  of real ransomware, with a comparison to a simple entropy detector.
