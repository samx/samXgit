# samX Git Publisher
A local desktop-first web application for importing ZIP files and publishing selected changes to an existing GitHub branch. No dependencies beyond Python 3.10+; no hosting required.

## Run
1. Extract this ZIP to a folder on your computer.
2. Open a terminal in that folder.
3. Windows: `py app.py` (or double-click `start-windows.bat`). Linux/macOS: `python3 app.py`.
4. The browser opens http://127.0.0.1:8765/. Keep the terminal open. Stop using Ctrl+C.

## GitHub access
Create a fine-grained personal access token on GitHub: Settings → Developer settings → Personal access tokens → Fine-grained tokens. Choose the repository, set **Contents: Read and write**, and use a short expiration. GitHub automatically grants metadata access. Organization approvals or branch rules may still restrict access. Enter the token only inside the local app, never in chat or a repository. Revoke any token that was previously shared. See https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens

## Publish
Connect GitHub, choose or type `owner/repo`, enter an existing branch, choose a ZIP, and optionally specify a destination folder. Check “Remove one common outer folder” only if the ZIP contains a wrapper folder. Preview, choose Add / Merge / Replace / Keep per file, review the diff, enter a message and confirm. A single non-force Git commit updates the branch. A connected Vercel project may deploy automatically depending on its configuration.

## JSON policy
Objects recursively preserve old keys and update matching values. Arrays of records match on the first unique common identity field (id, slug, code, key, name); new records append. Primitive arrays combine unique values. Ambiguous arrays and mismatched types require a manual Keep/Replace choice. JSON merge is a heuristic, not schema validation. Empty arrays preserve old values in merge mode; use Replace for deliberate deletion. Invalid incoming JSON is blocked. New files are selected by default; changed non-JSON files default to Keep. Existing files not included are never deleted. Review lockfiles and other schema-sensitive JSON carefully; use Replace if exact contents are required. Diffs are capped at 16,000 characters; inspect larger files separately before approval.

## Safety and limitations
Localhost only; the token is kept in the browser field and sent to the local Python process for each request, which sends it only to GitHub over HTTPS. It is not stored in files, logs or localStorage. No ZIP code is executed; paths and size are validated. Common credential files, token patterns, dependency/build folders and GitHub Actions workflows are skipped, but this is not a complete secret scanner. Only upload trusted archives. Existing initialized repositories only; protected branches may reject updates. Limits: ZIP 20 MiB, expanded 40 MiB, 8 MiB/file, 300 files; previews expire after 30 minutes. Repository listing capped at 1,000 entries; type names manually if necessary. No force push, file deletion, PR creation, or automated rollback. This prototype was tested locally with mocked GitHub responses, not with your real account. Do not deploy this localhost server as a public service.

## Tests
`python -m unittest -v` or `python3 -m unittest -v`
