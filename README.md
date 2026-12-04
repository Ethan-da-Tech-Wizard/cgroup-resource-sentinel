# Cgroup Resource Sentinel

[![CI](https://github.com/Ethan-da-Tech-Wizard/cgroup-resource-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/cgroup-resource-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform: Linux | systemd + cgroup v2](https://img.shields.io/badge/Platform-Linux%20%7C%20systemd%20%2B%20cgroup%20v2-orange.svg)
![Dependencies: Zero | Python Stdlib](https://img.shields.io/badge/Dependencies-Zero%20%7C%20Python%20Stdlib-brightgreen.svg)

A zero-dependency Python project for inspecting Linux cgroup v2 resources, auditing systemd service unit limits, and generating hardened resource-governance drop-in overrides to prevent out-of-memory (OOM) lockups and CPU starvation.

## Why Use This? (Plain English)

- **Audit `systemd` services for runaway risk:** Scans your service units to flag workloads running without memory or CPU guardrails and scores their out-of-memory (OOM) hazard risk.
- **Monitor Linux PSI memory & CPU pressure:** Reads Linux Pressure Stall Information (PSI) and cgroup v2 slices so you can spot contention before your desktop or server freezes.
- **Generate safe, dry-run drop-in resource caps:** Builds clean `systemd` drop-in override files (`conservative`, `standard`, or `aggressive` profiles) in preview mode by default—so you can review every limit before applying anything, without breaking your system.

## 30-Second Quickstart

Requires **Python 3.9+** (standard library only, zero `pip` dependencies):

```sh
git clone https://github.com/Ethan-da-Tech-Wizard/cgroup-resource-sentinel.git
cd cgroup-resource-sentinel

# Explore commands, inspect cgroup v2 state, and check live PSI pressure
python3 -m cgroupsentinel --help
python3 -m cgroupsentinel report
python3 -m cgroupsentinel pressure

# Preview a proposed drop-in override without writing any files
python3 -m cgroupsentinel generate-override example.service --profile standard
```

The CLI also provides `audit`, `inspect`, and JSON output for supported commands. Use each subcommand’s `--help` for options. Applying an override (`--apply`) changes systemd configuration and may affect a service; review the generated file, destination, and rollback plan first. Applying a file does not itself establish that it is appropriate for the workload.

## Live Execution Proof (Real Run)

Real terminal capture running `report`, `pressure`, and `generate-override` (dry-run preview) against a live Linux systemd + cgroup v2 host:

![Real live terminal run of cgroup-resource-sentinel](assets/live-run-screenshot.png)

## Visual Walkthrough & Execution Previews

### 1. Systemd Unit Cgroup Resource Risk Audit
![Cgroup Audit](docs/assets/cgroup_audit_risk_scoring.svg)

### 2. Automated Drop-in Override & PSI Defense
![Dropin Override](docs/assets/cgroup_dropin_override_generation.svg)

## What’s included

- Inspect cgroup v2 unified hierarchy, process slice assignments, and Linux Pressure Stall Information (PSI).
- Audit systemd service unit files and evaluate OOM hazard risk scores.
- Generate and deploy drop-in overrides with conservative, standard, and aggressive governance profiles.
- Preview generated configuration by default; `--apply` safely writes drop-in files to `/etc/systemd/system/*.service.d/`.

## Scope

Cgroup and systemd behavior depend on the host and its configuration. Limits can affect workloads and do not guarantee a stable desktop or prevent every out-of-memory event. Verify the generated settings and observe the workload on the target machine.

## Tests & CI Verification

The repository includes a comprehensive unit test suite in [tests/](tests/):

```sh
python3 -B -m unittest discover -s tests -v
```

All 26 test cases run across Python 3.9 through 3.13 on Ubuntu and macOS in GitHub Actions CI (`.github/workflows/ci.yml`).

## Engineering Standards & Magi Bible 📖

All code, documentation, and operational protocols follow the open-source **Magi AI Engineering Standard**:
- **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md):** Contributor & autonomous agent operational rules, code of conduct, and verification criteria.
- **[MAGI_BIBLE.md](MAGI_BIBLE.md):** The Universal Magi Bible establishing Rule 16 commentary ($\ge 25\%$), visual walkthrough previews, fail-closed boundaries, and standard library reliance.
- **[CONTRIBUTING.md](CONTRIBUTING.md):** How to report issues, run tests, and submit pull requests.

## License

[MIT](LICENSE)
