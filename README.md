# samX Git Publisher v2

A local desktop-friendly browser app for uploading ZIPs, files and folders to existing GitHub repositories, previewing changes and publishing a single commit. No hosting, npm, or cloud service needed.

## Quick start

1. Extract this ZIP fully into its own folder. Do not open index.html directly.
2. On Windows, double-click `start-windows.bat`, or open the folder in VS Code and run `py -3 app.py` (`python app.py` also works). On Linux/macOS run `python3 app.py` or `sh start-linux.sh`.
3. Python 3.10+ is required. Keep the terminal open and use the local URL it prints, normally http://127.0.0.1:8765/. If that port is busy, the app automatically selects another available port. Use a desktop Chrome/Edge/Firefox browser. Mobile browser folder selection varies; the server is local-only, not a hosted mobile app.
4. Create a **fine-grained GitHub personal access token** with a 30-day expiry, access to the selected repository or repositories, and repository Contents: Read and write. Metadata read is automatic. Paste it only in the local app, not in chats or project files. A token may need organization approval. Use a token you are authorized to use.
5. Connect. Select or type owner/repo (or its github.com URL). Load branches to find the existing branch, then select it. An empty repository needs an initial commit (e.g., README created via GitHub). Protected branches may require a pull request rather than a direct push.
6. Add ZIPs, individual files or a folder. You can accumulate a mixed queue. The folder picker preserves nested paths. For folders use Add folder rather than drag/drop. For a ZIP with a wrapper directory, enable the optional strip checkbox; otherwise paths are preserved. A ZIP selected inside a folder is uploaded as a normal file, rather than unpacked. To replace `public/data/library.json`, upload a single `library.json` with destination `public/data`, or upload a folder/ZIP whose relative path already matches. Do not specify the same prefix twice.
7. Compare & prepare update. Inspect diffs. New files default to Add, changed non-JSON files to Keep. JSON files with compatible structures default to Merge. Use Select updates (merge JSON) to select non-JSON replacements and merge compatible JSON while leaving ambiguous JSON untouched. Use Replace explicitly for an intentional full replacement. Confirm and Publish. Existing unrelated remote files stay untouched.

## Token storage

Windows uses user-scoped DPAPI encrypted storage (no external packages). On Linux/macOS, install optional `keyring` (`python3 -m pip install keyring`, preferably in a virtual environment if your distribution restricts system pip) and ensure a supported OS credential vault is installed/unlocked (e.g., Secret Service, KWallet, macOS Keychain). In environments without a usable vault, session-only mode works; the app refuses to store plaintext. A successful save is restored automatically on next launch, up to 30 days locally, or less if GitHub expires/revokes the token earlier. Disconnect ends this session but keeps any saved token. Remove saved token removes the saved credential and session; revoke in GitHub separately to invalidate it on all devices. If you previously shared a real token, revoke it. The app is intended for a trusted single-user machine. Do not expose its server to the network. Local expiry is checked at use/startup, not a background deletion timer.

## Merge rules and limits

JSON objects merge recursively, matching scalars use the incoming value, and old unmatched keys remain. Primitive arrays deduplicate and append. Object arrays match unique `id`, `slug`, `code`, `key`, or `name` fields. Ambiguous arrays/type conflicts require a manual choice. This is structural merging, not semantic validation of your app's schema. Inspect results. 40 MiB per ZIP, 64 MiB total incoming/expanded files, 16 MiB per file, 1000 publishable files. Common secrets, dependency/build folders, workflow files and unsafe paths are skipped or rejected. Secret scanning is limited; review every file. No force pushes or automatic deletion. Concurrent branch movement invalidates a preview. GitHub APIs and branch policies still apply.

## Troubleshooting

- Blank UI or failed requests: launch Python first, use its printed URL (not a file:// URL), keep terminal open, refresh. Close older app versions if accidentally opened.
- HTTP 401: expired/revoked/invalid token. Remove saved token and connect with a new token.
- HTTP 403/404: check selected repository, Contents write permission, branch, organization approval, and branch protection.
- JSON not updating: ensure exact destination path, inspect merge result, and select Merge or Replace.
- Port conflict: use printed alternate URL or `python app.py --port 8877`.
- Saved token unavailable on Linux: use session mode or set up your OS credential vault. No plaintext fallback.

Local tests: `python -m unittest -v`. Mocked API tests exercise the publish sequence; real GitHub publishing depends on account permissions and is not tested against a live repository.
