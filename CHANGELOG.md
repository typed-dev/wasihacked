# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer](https://semver.org).

## 0.4.0

- Asks for the `sudo` password when the server needs one, with a warning that a hacked server can read it. Works with `--evidence` too
- Shows what it is checking
- Explains a wrong address, a closed port, a changed server key or a refused login
- Notices an existing output file before the check, not after it

## 0.3.0

- `--fail-on LEVEL` for CI: exit code 1 on a signal of that level or higher. A check without root never passes
- `--baseline FILE` compares with an earlier `--json` result, shows what is new and lets known signals pass. A new SSH key counts as a medium signal
- A silent server is given up after 10 seconds
- A GitHub release publishes the npm package with provenance

## 0.2.0

- `npx wasihacked root@server`: check a server without an AI agent. It prints the signals, the latest events, the keys and logins to recognise, and what could not be checked. It gives no verdict
- `--evidence FILE` saves logs and running binaries to your computer and prints the checksum
- The collector no longer uses here-strings, which some bash versions back with a short-lived file in `/tmp`

## 0.1.0

First version.

- Investigation skill with three verdicts, confidence levels and a report template
- Read-only collector for Ubuntu and Debian, with secret masking and a timeline
- Evidence archive that includes deleted binaries of running processes
- Hacked and clean lab servers on Ubuntu 22.04, 24.04 and Debian 12
