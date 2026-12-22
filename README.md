# IT ControlLens: full-stack edition

IT ControlLens started as a single offline `index.html`. It is now a Node.js/Express web application. The audit engines (Unix/Linux, Windows/AD, MS SQL/Oracle/HANA, SAP ABAP/Java) still run in the browser and are unchanged. The server adds storage for assessments and preferences.

## Run it

```bash
npm install
npm start            # http://127.0.0.1:3000
npm run dev          # restarts automatically when files change
npm test             # API tests
```

| Env var    | Default        | Purpose |
|------------|----------------|---------|
| `PORT`     | `3000`         | HTTP port |
| `HOST`     | `127.0.0.1`    | Bind address. Use `0.0.0.0` to expose it on the network, and only with Microsoft sign-in configured. |
| `DATA_DIR` | `./data`       | Where the JSON data files are kept (used when no database URL is set) |
| `DATABASE_URL` | *(empty)*  | Postgres connection string. When set, it is used instead of JSON files (`POSTGRES_URL` also works) |
| `ENTRA_CLIENT_ID` / `ENTRA_CLIENT_SECRET` | *(empty)* | Microsoft Entra ID app registration. When both are set, the whole site requires Microsoft sign-in (see "Microsoft sign-in" below). |

## Deploying to Vercel

Production: **https://it-controllens.vercel.app** (project `it-controllens`, region `sin1`/Singapore).

| Piece | How it runs on Vercel |
|-------|-----------------------|
| `client/` | Static files on Vercel's CDN, with the same security headers as the Node server (`vercel.json`) |
| `api/index.js` | One serverless function running the Express API (`server/app.js`); `vercel.json` sends every `/api/*` request to it |
| Storage | Neon Postgres (`itcl-db`, added through the Vercel Marketplace). Tables are created automatically on first use |
| Auth | **Microsoft Entra ID sign-in**, limited to the two PKF tenants and to `@pkfindia.in` / `@pkf.co.in` accounts. Active once `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET` are set; until then the site is open and saving is off |

On Vercel the API never serves saved data without sign-in: with sign-in not configured it answers `503 AUTH_NOT_CONFIGURED` and the UI shows "Saved assessments are coming soon". With sign-in configured, the app page (`server/views/app.html`) is only served by the function after the sign-in check, and the API requires the session cookie.

Redeploy after changes:

```bash
npm test
npx vercel deploy --prod
```


Limits: Vercel functions accept up to 4.5 MB per request. The browser gzips large saves (evidence text compresses about 5–10×), which is enough for typical assessments. For very large evidence sets, remove unneeded blocks before saving.

### Microsoft sign-in (Entra ID)

How it works: `/auth/login` sends the user to Microsoft (authorization code + PKCE). `/auth/callback` exchanges the code on the server and verifies the ID token (signature, audience, issuer, nonce, expiry). It then allows the user **only if** their tenant is one of the two PKF tenants **and** their account ends in `@pkfindia.in` or `@pkf.co.in`. Finally it sets an 8-hour, signed, HTTP-only session cookie. No Microsoft token reaches the browser. Saved assessments record who created and last updated them.

| Domain | Tenant ID | Organisation |
|---|---|---|
| pkfindia.in | `accf4f9d-3eb8-4ecb-9225-309f325fff53` | PKF Sridhar & Santhanam LLP |
| pkf.co.in | `f8eb5472-d9d2-4219-b873-00ddd6f97fa6` | PKF Consulting Services LLP |

The domains are in two different tenants, so the app registration must be **multi-tenant**. The app itself only accepts the two tenants above (`ENTRA_ALLOWED_TENANTS` and `ALLOWED_EMAIL_DOMAINS` override the defaults).

One-time setup (by a Microsoft 365 admin):

1. In the **pkfindia.in** tenant, go to https://entra.microsoft.com, then **App registrations → New registration**:
   - Name: `IT ControlLens`
   - Supported account types: **Accounts in any organizational directory (Multitenant)**
   - Redirect URI: **Web**, `https://it-controllens.vercel.app/auth/callback` (add `http://localhost:3000/auth/callback` too for local testing)
2. **Certificates & secrets → New client secret** (24 months). Copy the secret **Value**.
3. **API permissions:** Microsoft Graph delegated `openid`, `profile`, `email`. Then click **Grant admin consent**.
4. A **pkf.co.in** admin approves the app once by opening
   `https://login.microsoftonline.com/f8eb5472-d9d2-4219-b873-00ddd6f97fa6/adminconsent?client_id=<CLIENT_ID>`
5. Add the settings to Vercel, then redeploy:
   ```bash
   npx vercel env add ENTRA_CLIENT_ID production
   npx vercel env add ENTRA_CLIENT_SECRET production --sensitive
   npx vercel deploy --prod
   ```
Optional: in **Enterprise applications → IT ControlLens → Properties**, set *Assignment required = Yes* to allow only assigned users or groups.

When the client secret expires or is rotated, update `ENTRA_CLIENT_SECRET` and redeploy. Everyone is then signed out once.

## Users and access

Access belongs to a PKF email ID, whichever way the person signs in. Administrators manage it at **/users** (user menu → **Users & Access**).

| Access | Allows |
|--------|--------|
| Repository: Read only | View and download the Knowledge Repository and IT Controls Hub |
| Repository: Contributor | Also add records and edit their own. Never other people's records or the Controls menus |
| Engine | The Assessment Engine, and only the assessments they saved |
| Admin | Everything |

**Contributor rules** on the same page set, for all contributors, how long they may edit their own records (default 24 hours), and whether they may delete their own records (off by default). A contributor can also be given their own rules, which replace the common ones for that person.

Settings (all optional except where noted):

| Setting | Meaning |
|---------|---------|
| `ADMIN_PASSWORD` | Turns username/password sign-in on; password of the built-in `admin` account (`ADMIN_USERNAME` renames it) |
| `COMMON_PASSWORD` | One password for everyone on the Users & Access page. Without it only the built-in account can sign in |
| `INITIAL_ADMINS` | Comma-separated emails that are always administrators. Set this, or make someone an admin on the page, **before** turning on Microsoft sign-in: the built-in account stops working then |

Microsoft sign-in switches both passwords off; everyone keeps the access already set for their email ID.
The rules are in `server/access.js`; every API route in `server/app.js` names the access it needs (`guard.*`), and `test/access.test.js` checks each route for each kind of person.

## Layout

```
api/index.js      Vercel serverless entry (wraps server/app.js)
vercel.json       Vercel config: static output, /api rewrite, headers, region
server/
  index.js        local entry point (env config, graceful shutdown)
  app.js          Express app: security headers, REST API, static client
  auth.js         API auth (Microsoft sign-in session required when SSO is on)
  sso.js          Microsoft Entra ID sign-in: /auth/login, /auth/callback, /auth/logout, session cookie
  repos/          storage: postgres.js (when DATABASE_URL is set), file.js (local JSON files)
  access.js       who may do what (roles, contributor rules, own assessments)
  validate.js     request validation
  private/js/app/ the original audit engines, one file per former <script> block, same load order (served after sign-in)
client/
  index.html      markup (taken from the original file)
  css/            base.css, overrides.css, comfort-theme.css (original styles), fullstack.css,
                  refined.css (design tokens, type scale, layout and alignment for every view),
                  glass.css (frosted-glass surfaces), enhance.css (charts, toasts, steps, responsive)
  js/vendor/      jsPDF, SheetJS (were inlined in the original file)
  js/app/ocr/     data for reading text in screenshots
  js/fullstack/   api.js (REST client), persistence.js (save/load UI and theme sync),
                  enhance.js (dashboard charts, toasts, workspace bar, progress steps, recent assessments)
legacy/index.html the original single-file app, kept for reference
scripts/split-legacy.js   regenerates client/ from legacy/index.html
test/api.test.js
```

## REST API

| Method | Path | Description |
|--------|------|-------------|
| GET    | `/api/health` | Liveness check |
| GET/PUT| `/api/preferences` | `{ theme: "dark" \| "light" }` |
| GET    | `/api/assessments?q=&platform=` | List summaries (no evidence content). `platform` can be `unix`, `windows`, `db`, `sap`, or exact values like `db:oracle` |
| GET    | `/api/assessments/:id` | Full assessment, including evidence |
| POST   | `/api/assessments` | Create: `{ name, platform, notes?, evidence[], policy?, remarks?, na?, stats?, results?, os? }` |
| PUT    | `/api/assessments/:id` | Partial update |
| DELETE | `/api/assessments/:id` | Delete |

`platform` must be one of `unix`, `windows:server`, `windows:domain`, `db:mssql`, `db:oracle`, `db:hana`, `sap:abap`, `sap:java`.

## Using it

- **Save to Server** (Export Reports tab) saves the current workspace: its evidence blocks, policy baseline, auditor comments, N/A markings and the latest results. If you opened the assessment from the server, you can update it or save it as a new copy.
- **Saved Assessments** (header) lets you search, filter, open and delete saved assessments. Opening one switches to the right platform workspace and loads the evidence and comments. Click **Run Analysis** to rebuild the results.
- The server stores the **redacted** evidence blocks the engines produce, never the raw uploaded files.
- After a restore, evidence blocks you removed by hand stay removed, and manual type overrides are kept.

## Editing the frontend

Edit the files in `client/` and `server/private/js/app/` directly. Run `npm run split` only if you change `legacy/index.html` and want to rebuild `client/` from it. **That overwrites `server/views/app.html`, `client/css/*` (except `fullstack.css`) `client/js/vendor` and `server/private/js/app`.**
