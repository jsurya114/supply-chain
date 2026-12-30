# DO NOT INSTALL ANYTHING IN THIS FOLDER

This folder holds **case-study fixtures** for the Chain Inspector project: hand-written `package.json` and
`package-lock.json` files that describe real supply chain incidents (for example `event-stream` 3.3.6 with
`flatmap-stream` 0.1.1, and the hijacked `ua-parser-js` versions).

Some of the packages named here were **malicious**. These files are only *text* that our scanner reads.

- Do **not** run `npm install`, `npm ci`, `npm update`, `yarn`, `pnpm install` or any command that installs or runs a package here.
- Every `package.json` here is `"private": true` and has a `preinstall` guard that stops an install with an error.
- The fixtures are not part of any npm workspace, build, lint or test command that installs or executes anything.
  The tests only **read** the files as text, and replay recorded OSV, npm registry and EPSS answers (JSON) from `recorded/`.
- `npm audit` is safe: it reads the lockfile and asks the registry for advisories, and installs nothing.

How each fixture was made is written in `docs/case-studies.md`.
