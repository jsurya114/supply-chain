# Case studies: what Chain Inspector really reports for four known supply chain incidents

**Read this first.**

- These results are **what the tool reports as it is**. No threshold, weight or rule was changed to make a case look better. Misses are in the table and are listed as misses.
- **Results can change over time.** OSV (vulnerability and malware reports, EPSS scores), the npm registry (versions are removed, downloads change) and `npm audit` (GitHub's advisory database) are live data. Running the same lockfile on another day can give different numbers.
- The **offline tests** replay the answers recorded on **30 December 2026**, so they do not change. If the tool's own code changes a result, a test fails and the change has to be explained here. It must not be quietly fixed in the test.
- **Nothing was installed.** The fixtures are text files. No package was downloaded as code, imported or run. See "Safety of the fixtures" below.
- The scores are risk estimates, not proof that a package is safe or unsafe.

## Live results and recorded results

| | Live | Recorded |
|---|---|---|
| What it is | The scan run against the real OSV, npm registry and EPSS services on the day, by `backend/scripts/record_case_studies.py` | The same answers saved as JSON and replayed offline by `backend/tests/test_case_studies.py` |
| Date | **30 December 2026** (summary in `recorded/live-run-2026-12-30.json` in each fixture folder) | Recorded on **30 December 2026** (`recorded/exchanges.json`) |
| Can it change? | Yes, every day | No. It only changes if someone records again |

The recorder checks that replaying the recording gives exactly the same result as the live run it came from. It did for all five scanned fixtures.

`npm audit` runs (real output saved in `recorded/npm-audit-2026-12-30.json`, npm 10.9.8, command `npm audit --json`, run on a throwaway copy of the two lockfile files, never an install):

| Case | `npm audit` run at (UTC) |
|---|---|
| event-stream | 30 December 2026, 08:46:34 |
| ua-parser-js 0.7.29 | 30 December 2026, 08:46:38 |
| ua-parser-js 0.8.0 | 30 December 2026, 08:46:42 |
| ua-parser-js 1.0.0 | 30 December 2026, 08:46:46 |
| Log4Shell-style, npm analogue | 30 December 2026, 09:16:58 |

## Results table

"Detected" means the tool shows a confirmed malware report (a `MAL-` id) or clearly flags the problem. "Partly detected" means it found something, but not the whole story. "Not detected" means it did not.

| Case | Package | Result | Package score | Project score | `npm audit` (30 Dec 2026) |
|---|---|---|---|---|---|
| 1. event-stream (2018) | flatmap-stream 0.1.1 | **Detected**: confirmed malware report `MAL-2025-20690` | 100 Critical | 100 Critical | 2 critical (event-stream, flatmap-stream) |
| 1. event-stream (2018) | event-stream 3.3.6 | **Partly detected**: through the GHSA advisory only. **The publisher-change signal missed** (the registry no longer holds this version) | 59 Medium | | critical (direct), through the "Critical severity vulnerability that affects event-stream and flatmap-stream" advisory (same run as the row above) |
| 2. ua-parser-js (2021) | 0.7.29 | **Partly detected** as an ordinary vulnerability. No `MAL-` report in OSV, so **not** shown as confirmed malware. Install script **not checked** | 53 Medium | 63 High | 1 high |
| 2. ua-parser-js (2021) | 0.8.0 | same | 54 Medium | 64 High | 1 high |
| 2. ua-parser-js (2021) | 1.0.0 | same | 54 Medium | 64 High | 1 high |
| 3. Log4Shell-style, **npm analogue** (not Log4Shell) | json-schema 0.2.3, four hops deep | **Found** (CVE-2021-3918, CVSS 9.8) but scored High, not Critical | 60 High | 61 High | 4 critical, 3 moderate |
| 4. XZ Utils | not an npm package | **SIMULATION only, not a detection**. Score Low | 6 Low | 6 Low | not applicable |

## Safety of the fixtures

- **Nothing is installed or run.** Every fixture is a hand-written (or npm-generated, see case 3) `package.json` and `package-lock.json`. They are read as text. The recordings are plain JSON (OSV queries, npm registry metadata documents, the npm downloads API, EPSS scores). No package tarball was ever downloaded.
- **`npm audit`** was run on a throwaway copy of the two files. It reads the lockfile and asks the registry for advisories. It installs nothing. `npm install`, `npm ci` and similar commands were never run on a fixture that names a malicious package.
- **Guards.** Every fixture `package.json` is `"private": true`, is named `case-study-...-DO-NOT-INSTALL`, and has a `preinstall` script that is one plain message and a failing exit (`echo DO NOT INSTALL ... && exit 1`): no network use and no other code. Every fixture folder has a `README-DO-NOT-INSTALL.md`. Tests check all of this, check that the folder holds only `.json` and `.md` files, and check that no root `package.json` (no npm workspace) and no frontend config points at it.

## How each fixture was made

**Case 1, event-stream.** `package.json` and `package-lock.json` written by hand (lockfileVersion 3) for `event-stream@3.3.6`, with `flatmap-stream@0.1.1`, `duplexer`, `from`, `map-stream`, `pause-stream`, `split`, `stream-combiner` and `through`. The dependency list is from public incident write-ups, and the transitive versions are ones that existed in 2018. The registry no longer holds `event-stream@3.3.6` or `flatmap-stream@0.1.1`, so this was not copied from the registry. The lockfile has no `resolved` or `integrity` fields, because we have no real hashes for versions that were removed, and we did not make any up.

**Case 2, ua-parser-js.** Three lockfiles written by hand, one per hijacked version (0.7.29, 0.8.0, 1.0.0). The package has no dependencies. As above, there are no `resolved` or `integrity` fields.

**Case 3, Log4Shell-style, npm analogue.** Generated with `npm install --package-lock-only --ignore-scripts request@2.88.2` in an empty throwaway folder (this writes only the lockfile, runs no script and unpacks no package). That gave today's resolution: `jsprim@1.4.2` and the fixed `json-schema@0.4.0`. To get the 2021-era state, **I then hand-pinned two entries**: `jsprim` to `1.4.1` and `json-schema` to `0.2.3`. For both, the `resolved` address and the `integrity` hash were **copied from the registry's own JSON metadata for exactly those versions** (the `dist.tarball` and `dist.integrity` fields), and `jsprim`'s dependency list from the same document. Nothing was made up: a licence line that only belonged to `json-schema@0.4.0` was removed from the `0.2.3` entry. Every one of the 47 packages in the lockfile has a `resolved` and an `integrity` value. **This is a hand-pinned 2021-era lockfile. It is not what today's npm would resolve.**

**Case 4, XZ-style simulation.** No lockfile of a real package exists, because XZ Utils is a C library and not on npm. `simulated-registry-card.json` is a made-up registry record (a fictional package `xz-style-demo-package`) that imitates the shape of the pattern: a long-time maintainer replaced by a new one as publisher. It goes through the real warning signs and the real scoring. It is labelled `SIMULATION` inside the file.

## Case 1: event-stream (2018)

The lockfile has `event-stream@3.3.6` and `flatmap-stream@0.1.1` among 9 packages.

- **flatmap-stream 0.1.1: detected.** OSV has `MAL-2025-20690` ("Malicious code in flatmap-stream (npm)"), so the tool shows a confirmed malware report. The package score is set to 100 (Critical) and so is the project. It also has two GHSA advisories (`GHSA-9x64-5r7x-2q53`, `GHSA-mh6f-8j2x-4483`, CVSS 9.8). Warning signs that fired: `health_abandoned` ("No new release for 8 years and only 169 downloads a week.") and `health_minor_signs` ("Also: only one maintainer.").
- **event-stream 3.3.6: partly detected.** Found only through the advisory `GHSA-mh6f-8j2x-4483` (CVSS 9.8), scored 59 (Medium). OSV has no `MAL-` report for event-stream itself.
- **A miss: the publisher-change signal did not fire for event-stream 3.3.6.** This was the signal the case was expected to trigger. It did not, because the registry no longer holds version 3.3.6, so there is no fact about who published it. Both packages are marked **not fully checked** ("Only part of the registry facts could be read, so some health and install-script checks were skipped."). That is the honest result, and it is why the tool says "not fully checked" and not "no warning signs".
- The other 7 packages: score 0, Low, no flags, fully checked.
- **`npm audit`** (30 December 2026, 08:46:34 UTC): 2 critical, event-stream (direct) and flatmap-stream.

## Case 2: ua-parser-js (2021)

Three lockfiles, one for each hijacked version.

| | This tool: package | This tool: project | OSV ids for the version | `npm audit`, 30 Dec 2026 |
|---|---|---|---|---|
| 0.7.29 | 53 **Medium** | 63 **High** | `GHSA-pjwm-rvh2-c87w` (Embedded malware in ua-parser-js), `GHSA-xmcr-vgrj-vxj8` | **1 high** (08:46:38 UTC) |
| 0.8.0 | 54 **Medium** | 64 **High** | `GHSA-fhg7-m89q-25r3`, `GHSA-pjwm-rvh2-c87w` | **1 high** (08:46:42 UTC) |
| 1.0.0 | 54 **Medium** | 64 **High** | `GHSA-fhg7-m89q-25r3`, `GHSA-pjwm-rvh2-c87w`, `GHSA-xmcr-vgrj-vxj8` | **1 high** (08:46:46 UTC) |

- **OSV has no `MAL-` report for these versions.** The tool therefore lists the "Embedded malware" advisory as an ordinary vulnerability, and does not show these versions as confirmed malware. The summary says 0 malware packages. The numbers above are shown side by side as they are: the tool says Medium for the package and High for the project, and `npm audit` says 1 high for each version.
- **The install script was not checked.** The real attack was an install script. The registry no longer holds these three versions ("version not found"), so there is no install-script fact, and no install-script flag could fire. All three are marked **not fully checked** with the same reason as case 1. So the tool could not see the actual mechanism of this attack.
- Highest CVSS 8.8. EPSS 0.0152 (0.7.29) and 0.0184 (0.8.0, 1.0.0).

## Case 3: Log4Shell-style, npm analogue (this is NOT Log4Shell)

Log4Shell (CVE-2021-44228) is a **Java** library. This tool scans npm only, so **it cannot scan Log4Shell, and we do not claim it was detected.** What we can show is the same *shape* in npm: a critical vulnerability that you never chose, buried several levels down.

The fixture is `request@2.88.2` with `json-schema@0.2.3` (CVE-2021-3918 / `GHSA-896r-f27r-55mw`, prototype pollution, CVSS 3.1 9.8). It is a **hand-pinned 2021-era lockfile**, not what today's npm would resolve (see "How each fixture was made").

- **Route, four hops, taken from two places that agree.** The fixture lockfile (shortest route by breadth-first search over its own `dependencies`) and the tool's own route output (`introduced_via`) both give: your project, then `request@2.88.2`, then `http-signature@1.2.0`, then `jsprim@1.4.1`, then `json-schema@0.2.3`. The only direct dependency is `request`.
- **Found: json-schema 0.2.3 scores 60 (High), not Critical.** CVSS is 9.8, but the exploit chance is low (EPSS 0.0383, 3.8%), and the score is 100 x (0.6 x 0.98 + 0.4 x 0.0383) = 60. The project scores 61 (High). The tool lists 6 vulnerable packages among 47 and counts 2 critical issues (json-schema 9.8, and form-data 9.5, which is an estimate from GitHub's severity word "critical" because that advisory has no CVSS vector).
- Other findings in the same lockfile, as reported: form-data 2.3.3 (58 Medium), uuid 3.4.0 (51), tough-cookie 2.5.0 (40), request 2.88.2 (37), qs 6.5.6 (32). Three packages have a publisher-change flag and a weak-fact flag (information only, score 6, Low): `asn1`, `ecc-jsbn`, `forever-agent`. `uuid` has both flags too. All 47 packages were fully checked.
- **`npm audit`** (30 December 2026, 09:16:58 UTC): **4 critical and 3 moderate**. It counts packages, and includes the ones that are only vulnerable through a dependency (`jsprim` and `request` are listed as critical through `json-schema` and `form-data`). The two tools count different things, so the totals are not directly comparable.

## Case 4: XZ Utils (a simulation, not a detection)

XZ Utils (2024) is a C library and **is not an npm package, so it cannot be scanned.** What happened there was a patient takeover: a new co-maintainer gained trust over about two years and then published the release that contained the backdoor.

We show only a **SIMULATION** of that pattern: a made-up package `xz-style-demo-package` whose latest release was published by a different account than the one before it.

- **Result: Low (6).** Two warning signs fired: `health_publisher_changed` ("Published by new-co-maintainer; the previous version was published by longtime-maintainer. Maintainers sometimes hand over a package, so check this is expected.") and `health_minor_signs` ("Also: no provenance (npm cannot prove which build made it)."). A publisher change on its own is only "Information" on the results page.
- **What this means, plainly: the tool would not strongly flag this pattern.** A score of 6 is Low.
- **This is a simulation we wrote ourselves. It is not evidence that the tool would or would not have detected the real attack.**

## What this shows and what it does not

**It shows**
- A confirmed malware report is the strongest result the tool gives, and it works when OSV has a `MAL-` id (flatmap-stream).
- A critical vulnerability buried four levels deep is found, with its route to your project (json-schema).
- When the registry cannot answer, the tool says "not fully checked" and never "no warning signs" (event-stream, ua-parser-js).
- The tool's scores and `npm audit` do not always agree, and the case studies show both numbers.

**It does not show**
- That the tool would have caught these attacks *when they happened*. These are replays with today's data, and the data has changed: the malicious versions have been removed from the registry, and OSV has reports that did not exist in 2018 or 2021.
- That it detects a malicious install script. For ua-parser-js the install script could not be checked, because the versions are gone.
- Anything about Log4Shell or XZ Utils. Neither is an npm package.
- A false-positive rate or an accuracy figure. Four cases are examples, not a measurement.

**Honest limits found by these cases**
- **The tool classifies by OSV id type.** Only a `MAL-` id counts as confirmed malware. An advisory titled "Embedded malware" with a `GHSA-` id (ua-parser-js) is shown as an ordinary vulnerability. This is listed under Limitations and Future scope in the README as a possible later improvement. **The code was not changed for this.**
- **Registry-dependent signals cannot fire for removed versions** (publisher change, install scripts). The package is marked not fully checked instead.
- **A critical CVSS can score High**, not Critical, when the exploit chance (EPSS) is low.

## Reproduce

```bash
cd backend && pytest tests/test_case_studies.py      # offline: replays the recordings
cd backend && PYTHONPATH=. .venv/bin/python scripts/record_case_studies.py   # needs the internet; records again, results may differ
```

Never run `npm install` in `backend/tests/case_study_fixtures/`.
