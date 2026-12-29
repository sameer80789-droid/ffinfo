# Free Fire OB56 JWT API (Vercel-ready)

Serverless Python API that turns a Garena guest `uid` + `password` into an
OB56 access token + JWT (`MajorLogin`), using the same validated OB56 PK
login flow as `craftland.py`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/token?uid=UID&password=PASS` | Main endpoint (vercel.json rewrite) |
| GET | `/api/ffjwt?uid=UID&password=PASS` | Direct function path (always works, no rewrite needed) |
| GET | `/token?uid=UID&password=PASS` | Alias (vercel.json rewrite) |
| GET | `/api/public/token?uid=UID&password=PASS` | Alias (lovable-style path) |
| POST | `/api/token` or `/api/ffjwt` | JSON `{"uid":"...","password":"..."}` or form-encoded |
| GET | `/api/token` or `/api/ffjwt` (no params) | Health check |

### Success response (`200`)

```json
{
  "status": "success",
  "uid": "8637174602",
  "open_id": "29b0aaf46ccd139f9be9854b67d73bf2",
  "access_token": "f2c1ad8d...",
  "token_access": "f2c1ad8d...",
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "account_id": 19604904022,
  "region": "PK",
  "server": "https://clientbp....",
  "nickname": "player",
  "expires_in": 28790,
  "platform": 4,
  "release_version": "OB56",
  "client_version": "1.135.4"
}
```

### Error response (`4xx`/`5xx`)

```json
{ "status": "error", "message": "code_1014 (...)" }
```

## Deploy on Vercel

### Option A - CLI

```bash
cd jwt-api-vercel
npm i -g vercel        # once
vercel                 # preview deploy
vercel --prod          # production deploy
```

### Option B - Dashboard / Git

1. Push this folder to a Git repository (or create a new repo from it).
2. In Vercel: **Add New -> Project -> Import** the repo.
3. Framework preset: **Other**. Root directory: this folder (if the repo also
   contains the bot).
4. No build command is needed. Vercel detects `api/ffjwt.py` and installs
   `requirements.txt` (`requests`, `pycryptodome`). The function file is named
   `ffjwt.py` (not `token.py`) on purpose: a file named `token.py` would shadow
   Python's stdlib `token` module and break imports. `vercel.json` rewrites
   `/api/token`, `/token`, `/api` and `/api/public/token` to it.
5. Deploy. Your URL will be:

```
https://<your-project>.vercel.app/api/token?uid=UID&password=PASS
```

### Option C - drag & drop zip

The zip (`jwt-api-vercel-ob56.zip`) contains these files at its root: extract
it into an empty folder, then run `vercel` inside that folder (or commit the
extracted contents to a Git repo and import it). If `/api/token` ever returns
404 on your deployment, use `/api/ffjwt` directly - it is the actual function
path and needs no rewrite.

## Use from the bot (craftland.py)

`craftland.py` already accepts any full URL:

```powershell
$env:CRAFTLAND_TOKEN_API = "https://<your-project>.vercel.app/api/token"
$env:CRAFTLAND_TOKEN_API_MODE = "fallback"   # or "first"
python craftland.py
```

Or CLI: `python craftland.py --token-api "https://<your-project>.vercel.app/api/token" --token-api-mode first`

Or add it permanently to `TOKEN_PROVIDERS` in `craftland.py`:

```python
"vercel": "https://<your-project>.vercel.app/api/token",
```

and select `--token-api vercel`.

Important: `craftland.py`'s `remote_token()` only needs `access_token` and
`open_id` from this API (it performs its own MajorLogin afterwards), so both
the generic response above and the `access_token`/`token_access` fields work.

## Optional environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `FF_VERSION_URL` | `https://version.ggwhitehawk.com` | ver.php host |
| `FF_LOGIN_URL` | from ver.php | MajorLogin base URL fallback |
| `FF_GOP_URL` | from ver.php | Garena OAuth host fallback |
| `FF_GAME_VERSION` | from ver.php (`1.135.4`) | client `remote_version` |
| `FF_RELEASE_VERSION` | from ver.php (`OB56`) | `ReleaseVersion` header |

## Notes

- Tuned for OB56 PK accounts (uses the real PK client payload + GGRE blob).
  Other regions normally still receive a JWT; IND accounts may need an
  IND-specific profile.
- Each call does 3-4 Garena requests (ver.php is cached 5 minutes per warm
  instance), so expect ~1-3 s latency.
- The token grant is rate limited by Garena (HTTP 429) per IP; the API passes
  that through as `429` so the bot can fall back to local/direct login.
- `maxDuration` is set to 30 s in `vercel.json`; on Vercel Hobby the maximum
  for Python functions is 60 s (10 s default without config).
