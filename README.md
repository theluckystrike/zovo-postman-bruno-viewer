# Postman & Bruno Collection for VS Code

Inspect `.postman_collection.json`, `.postman_environment.json`, `.bru`, `bruno.json` and `insomnia*.json` API files in VS Code with zero network calls. Shared API collections often contain hardcoded Bearer tokens, API keys in query strings, unauthenticated write endpoints, insecure `http://` URLs or unsafe pre-request scripts. This extension parses collections locally in plain JavaScript with no cloud account and no live HTTP calls.

![Postman & Bruno Collection showing API endpoints, auth coverage matrix, variables and secret hygiene audit](https://github.com/theluckystrike/zovo-postman-bruno-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Postman Collection v2.0 and v2.1 (`*.postman_collection.json`) with folders, requests, headers, auth, bodies, variables and scripts.
- Postman Environment files (`*.postman_environment.json`) with secret and default values.
- Bruno request files (`*.bru`) and collection manifests (`bruno.json`).
- Insomnia v4 export files (`insomnia*.json`).

## The free part

- Summary bar: shows collection format, endpoint count, auth coverage, variable count and static security findings.
- Endpoints & Items table: lists every request, folder, variable and script with HTTP method, URL, auth mode and risk status.
- Auth Matrix view: maps every endpoint to its effective authentication mode (`bearer`, `apikey`, `basic`, `oauth2`, `inherit`, `noauth`) so you can spot unprotected routes.
- Variables & Env view: lists collection and environment variables with automatic redaction for detected secret values.
- API Hygiene view: flags hardcoded Bearer or API tokens, Basic Auth passwords, credentials in URL query parameters, unauthenticated `POST`/`PUT`/`PATCH`/`DELETE` endpoints, non-localhost `http://` URLs and unsafe TLS or script patterns.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and auth audit for one collection or a folder, compare two collections in Markdown, or export Markdown, CSV and cURL inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Large Postman JSON exports and folders of `.bru` files are hard to review in raw text before a commit. A local visual inspector puts endpoints, auth coverage, variables and leaked tokens on one screen without signing into a cloud workspace.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-postman-bruno-viewer/](https://vscode.zovo.one/extensions/zovo-postman-bruno-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).
