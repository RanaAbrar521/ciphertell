# Security policy

## Intended use and limits

CipherTell is a personal file-monitoring and recovery-planning project. It reports suspicious changes and does not stop a process, prevent file damage, restore a backup, or establish that a recovered application works.

Use protected backups and your organization's incident-response procedures alongside this tool. Keep its inventory and state outside the watched folder, as the current workspace implementation requires. Protect that state separately and run with only the permissions needed for the selected folders.

Detection reads existing document content. Optional decoy commands create or remove tool-managed decoy files. Inventory, event logs, alerts, and requested recovery reports are written as part of operation. Test decoy behavior on a disposable folder before enabling it on a shared directory.

Webhook alerts send information to the configured destination. Treat webhook URLs, file paths, inventories, and reports as sensitive. Leave webhook delivery disabled when the review should remain local.

File-format checks can miss damage, and legitimate changes can trigger alerts. The documented timing, file-size, platform, and evaluation limitations remain part of the tool's operating assumptions. A privileged attacker can stop or interfere with a local watcher.

## Reporting

Use GitHub private vulnerability reporting if it is enabled for this repository. Otherwise, contact the maintainer through the contact options on [the GitHub profile](https://github.com/RanaAbrar521) to arrange a private report.

Provide the affected commit, operating system and Python version, expected and observed behavior, and a minimal synthetic reproduction. Do not post real documents, inventories, credentials, webhook URLs, or incident data publicly.

This project does not promise a response or patch deadline. General, nonsensitive bugs can be reported through ordinary GitHub issues.
