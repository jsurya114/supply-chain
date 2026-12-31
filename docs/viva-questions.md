# Viva preparation: likely questions and honest answers

Every answer below describes what the code really does. Where a number appears, it is from `backend/app/config.py` or from
a run listed in the README ("Test results"). If a question is outside this list, say what you know and say what you do not know.

## Questions

**1. What does the project do, in one sentence?**
It reads a project's npm dependency list, checks every package against public vulnerability and malware reports, and gives the
project a 0 to 100 risk score with a list of what to fix first. It only works for npm.

**2. How is the package score built?**
`100 × (0.6 × CVSS/10 + 0.4 × EPSS)` for known vulnerabilities, using the worst CVSS and the highest EPSS among the package's
problems. Then it adds `100 × (0.20 × behaviour + 0.15 × typosquat + 0.15 × health)` for warning signs, and caps the total at 100.
The weights are in `config.py`, and every score comes with a breakdown of where each point came from.

**3. What are CVSS and EPSS?**
CVSS is a 0 to 10 number for how bad a vulnerability is. EPSS (from FIRST.org) is a 0 to 1 number for how likely it is to be
exploited. We use both because a severe problem that nobody exploits is less urgent than a moderate one that is attacked a lot.

**4. How is the project score built, and why not an average?**
It is the worst package score plus up to 10 points for the share of risky packages (score 30 or more), capped at 100. An average
would let 100 clean packages hide one critical package.

**5. What do the labels mean?**
0 to 29 Low, 30 to 59 Medium, 60 to 79 High, 80 to 100 Critical. They are risk estimates, not proof that a package is safe or unsafe.

**6. Why no machine learning?**
We have no trustworthy labelled data of attacks to train on, and a teacher or user must be able to ask "why this number?" and get
an answer. A rule like "worst CVSS and highest EPSS" can be read and checked; a trained model could not be explained the same way.

**7. What is OSV?**
OSV.dev is a free public database of vulnerabilities in open-source packages, with a web API. We ask it which advisories affect
each exact package version. It also holds malware reports for npm packages, whose ids start with `MAL-`.

**8. How does the tool know a package is malware?**
Only when OSV has a report with an id starting `MAL-`. Then the package is set to 100 (Critical). We never guess from the words in
an advisory, so an advisory titled "Embedded malware" with a `GHSA-` id (as for ua-parser-js) is shown as an ordinary vulnerability.

**9. Why does "unknown" mean incomplete, not clean?**
If a check could not be done (the registry was down, the version was removed, or time ran out), the package is marked "not fully
checked" with the reason. A score of 0 then means "nothing found in the checks that ran", never "clean". This is a rule in the code
and in every screen and the PDF.

**10. How does login work, and how do refresh tokens work?**
Login gives a 15-minute access token that the browser keeps only in memory, and a 7-day refresh token in an `httpOnly`,
`SameSite=Strict` cookie that page scripts cannot read. The database stores only a hash of the refresh token. Each refresh swaps
it for a new one; if an old one is shown again, it may have been copied, so that whole login is cancelled.

**11. Why is there a 10-second grace for refresh tokens?**
Two open browser tabs can refresh at the same moment, and without a grace the second one would look like a stolen token and sign
you out. The trade-off, which we state in the README, is that a stolen token replayed within those 10 seconds is not noticed.

**12. How do you stop password guessing?**
Only wrong logins count. After 5 wrong tries for one email, or 20 from one IP address, within 15 minutes, further tries get a
429 response with `Retry-After`, and the password is not even checked. The trade-off is that someone could lock a known email out
for 15 minutes on purpose.

**13. Is it safe to scan a stranger's package? Do you run their code?**
No code from a scanned package is run or imported. A `package.json` is cleaned first (plain registry versions only), npm is run
with `--package-lock-only --ignore-scripts` to build a lockfile, and a GitHub repository is only cloned shallowly and read as text.
Install scripts are read as text and matched against patterns, never run.

**14. How does the typosquat (look-alike name) check work?**
It compares a package name with a list of popular names. One letter added, removed or changed, two neighbouring letters swapped,
or a difference only in dashes, dots or underscores raises a small flag. It cannot catch names further away or copies of unpopular packages.

**15. What did the case studies show?**
Four known incidents replayed offline from recorded data. flatmap-stream was detected (a `MAL-` report). event-stream 3.3.6 was only
partly detected, and the publisher-change signal missed because the registry no longer holds that version. ua-parser-js showed as
Medium for the package and High for the project, while `npm audit` says 1 high each. The XZ case is a simulation scoring Low (6),
not evidence of detection. See `docs/case-studies.md`.

**16. How did you test it?**
910 offline backend tests, 7 live tests that use the real internet, 71 frontend tests, lint and a build, plus browser audits for
responsive layout, 200% zoom and keyboard use, all run on 30 December 2026. The audits were not re-run after that date.

**17. How does it compare with `npm audit`?**
On `sample-project/` (60 packages), `npm audit` and the scanner both reported 61 advisories on 29 December 2026, none missing, none
extra, with the same severity for 56 of 61. The 5 differences come from GitHub's severity word not matching the CVSS score it
publishes, and this app uses the CVSS score. The ua-parser-js and Log4Shell-style cases show that the two tools can differ.

**18. What can the tool NOT do?**
It only handles npm, reads only the top-folder `package.json` and `package-lock.json`, and cannot scan private repositories. It
does not read the code inside packages, so a new attack with no report and a harmless-looking script is not caught. The install-script
pattern list can never be complete, and results change as OSV and the registry change.

**19. What would you do next?**
Read the code inside downloaded packages (statically, never running it), treat advisories titled "Embedded malware" as "probable
malware, review needed" without calling it confirmed, and add more ecosystems and a command-line tool or CI plugin. These are in
the README's Future scope.

**20. What was the hardest or most uncomfortable result to report?**
The misses: event-stream's publisher-change signal not firing, and the ua-parser-js attack not being classified as malware. We
recorded them as they were and did not change any weight or rule to make a case look better.

## Where to find it in the code

| Feature | File | Function or component |
|---|---|---|
| Package score formula | `backend/app/scoring/risk_formula.py` | `calculate_package_score`, `score_package` |
| Labels (Low to Critical) | `backend/app/scoring/risk_formula.py` | `risk_label_for_score` |
| Project score | `backend/app/scoring/project_score.py` | `calculate_project_score` |
| Weights and limits | `backend/app/config.py` | `WEIGHT_CVSS`, `WEIGHT_EPSS`, `SIGNAL_GROUP_WEIGHTS` |
| Score breakdown text | `backend/app/scoring/signal_score.py` | `explain_score`, `build_score_parts` |
| Incomplete (never clean) | `backend/app/scoring/signal_score.py` | `incomplete_reasons` |
| Fix suggestions and order | `backend/app/scoring/fix_suggestions.py` | `build_fix_suggestions`, `calculate_priority` |
| Shortest route to a package | `backend/app/scoring/dependency_paths.py` | `find_shortest_chains` |
| The scan pipeline | `backend/app/scan_runner.py` | `run_scan` |
| Supply chain checks | `backend/app/supply_chain_checks.py` | `run_supply_chain_checks` |
| OSV vulnerability lookup | `backend/app/vulnerabilities/vulnerability_finder.py` | `find_vulnerabilities` |
| OSV client | `backend/app/vulnerabilities/osv_client.py` | `query_vulnerability_ids` |
| EPSS lookup | `backend/app/vulnerabilities/epss_finder.py` | `add_epss_scores` |
| CVSS calculation | `backend/app/vulnerabilities/cvss.py` | `calculate_cvss3_score` |
| Confirmed malware (`MAL-`) | `backend/app/vulnerabilities/malicious_ids.py` | `is_malicious_id` |
| Malware lookup | `backend/app/malicious/malicious_finder.py` | `find_malicious` |
| npm registry facts | `backend/app/npm_registry/metadata_finder.py` | `find_package_metadata` |
| Install-script check | `backend/app/signals/install_scripts.py` | `dangerous_install_script` |
| Health flags | `backend/app/signals/health.py` | `publisher_changed`, `abandoned`, `new_package`, `low_downloads` |
| Look-alike name check | `backend/app/typosquat/matcher.py` | `find_lookalike` |
| Edit distance | `backend/app/typosquat/edit_distance.py` | `edit_distance` |
| Reading a lockfile | `backend/app/parsing/package_lock_parser.py` | `parse_package_lock` |
| Lockfile from package.json | `backend/app/parsing/lockfile_generator.py` | `generate_lockfile_from_package_json` |
| Cleaning package.json | `backend/app/parsing/package_json_sanitizer.py` | `build_safe_package_json` |
| GitHub link and clone | `backend/app/ingestion/github_fetcher.py` | `validate_github_url`, `fetch_dependency_files` |
| Password hashing | `backend/app/auth/passwords.py` | `hash_password`, `verify_password` |
| Access token (15 minutes) | `backend/app/auth/tokens.py` | `create_access_token` |
| Refresh token swap and reuse | `backend/app/auth/sessions.py` | `refresh_session`, `was_just_swapped`, `end_session` |
| Login limiting | `backend/app/auth/login_limiter.py` | `reserve_attempt`, `seconds_to_wait` |
| Scan API routes | `backend/app/scan_routes.py` | `get_scan_result`, `download_scan_report`, `list_my_scans` |
| PDF report | `backend/app/pdf_report/pdf_writer.py` | `render_pdf` |
| PDF content rules | `backend/app/pdf_report/report_data.py` | `build_report` |
| Case-study replay | `backend/tests/case_study_support.py` | `scan_case`, `ReplayTransport` |
| Case-study tests | `backend/tests/test_case_studies.py` | tests for each case |
| Results page | `frontend/src/pages/Results.jsx` | `Results` |
| History page | `frontend/src/pages/ScanHistory.jsx` | `ScanHistory` |
| Trend chart | `frontend/src/components/history/TrendChart.jsx` | `TrendChart` |
| Compare with previous scan | `frontend/src/utils/compareScans.js` | `compareScans` |
| Route graph | `frontend/src/components/results/RouteGraph.jsx` | `RouteGraph` |
| Alerts ("Looking good", groups) | `frontend/src/components/results/AlertsSection.jsx` | `AlertsSection` |
| PDF download button | `frontend/src/components/results/DownloadReportButton.jsx` | `DownloadReportButton` |
| Access token kept in memory | `frontend/src/api/client.js` | `setAccessToken`, `refreshAccessToken` |
| Progress polling (1.5 s) | `frontend/src/api/useScanPolling.js` | `useScanPolling` |
| Audit script (not re-run) | `frontend/scripts/responsive-check.mjs` | the `PAGES` list and the `--zoom` and `--keyboard` modes |
