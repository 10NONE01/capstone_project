# Secure Auto — FIU Cybersecurity Capstone

## Installation, cybersecurity walkthrough and live demonstration

Secure Auto is our team's mobile mechanic web application for the FIU Cybersecurity Capstone. It demonstrates how a website can authenticate users, protect passwords, control access to private records and monitor security-related activity.

The application has three roles: **Customer, Mechanic and Administrator**. Each has a different dashboard and permissions enforced by the backend. Our main objective is to demonstrate cybersecurity in a practical application, rather than build a complete commercial mechanic management system.

This guide is designed for someone setting up the project for the first time and for our live presentation. Follow it in order: download, install, configure, inspect the security measures, then demonstrate them in the browser. No source-code walkthrough is required.

## 1. Install the prerequisites

| Tool | What it does |
| --- | --- |
| [Visual Studio Code](https://code.visualstudio.com/) | Opens the project and provides an integrated terminal. |
| [Node.js](https://nodejs.org/) | Runs JavaScript on the server. Install a supported LTS version, at least 22.13, which supports `node:sqlite` and `--env-file`. |
| npm | Comes with Node.js in standard installations; installs the application's libraries. |
| OpenSSL | Preferred tool for generating the private session secret; optional if using the Node.js fallback. |
| SQLite command-line tool | Optional for running the database inspection portion of our presentation. The application itself already uses Node's built-in SQLite module. |
| Web browser | Displays the website and lets us inspect HTTP requests and session cookies. |

Install VS Code and Node.js using their standard installation instructions. Restart VS Code after installing new tools.

### OpenSSL (if needed)

Check whether OpenSSL is already available:

```bash
openssl version
```

If a version appears, skip the installation. Otherwise, use the instructions for your operating system.

**Windows — PowerShell:**

```powershell
winget install --id ShiningLight.OpenSSL.Light --exact
```

Open a new terminal after installation. If Windows cannot locate `openssl`, check that the installed OpenSSL `bin` directory is on PATH. Git Bash (from Git for Windows) may already provide OpenSSL; run `openssl version` there to check. You can also skip the installation and use the Node.js fallback in Step 6.

**Pop!_OS / Ubuntu / Debian:**

```bash
sudo apt update
sudo apt install openssl
```

**Fedora:**

```bash
sudo dnf install openssl
```

**macOS:** If the existing `openssl` command is unavailable and you use Homebrew:

```bash
brew install openssl@3
```

If necessary, use `$(brew --prefix openssl@3)/bin/openssl` in place of `openssl`.

### SQLite command-line tool (for the database demonstration)

```bash
sqlite3 --version
```

If it is missing, install it using the appropriate method:

- Pop!_OS / Ubuntu / Debian: `sudo apt install sqlite3`
- Fedora: `sudo dnf install sqlite`
- macOS: the system may already have it; otherwise, with Homebrew, `brew install sqlite`.
- Windows: download the appropriate SQLite command-line tools ZIP for your computer from [sqlite.org/download.html](https://www.sqlite.org/download.html), extract it, and add the folder containing `sqlite3.exe` to PATH. Reopen the terminal and check `sqlite3 --version`.

This tool lets us inspect the included database without modifying the application. If it is unavailable during setup, the website can still run; skip the inspection commands and demonstrate the remaining security features.

## 2. Download the project from GitHub

Repository: https://github.com/10NONE01/capstone_project

1. Open the repository and select the `main` branch.
2. Click the green **Code** button, then **Download ZIP**.
3. Extract the ZIP file using your operating system's file manager.
4. Open VS Code and select **File → Open Folder**.
5. Select the extracted project folder (usually `capstone_project-main`), the one containing `package.json` and `server.js`.
6. If VS Code asks whether to trust the folder, confirm that it came from our repository before accepting.

**What we are demonstrating:** GitHub provides version control and a central location where our teammates can obtain the same application. The ZIP contains the source files and our fictional demonstration database, but not the private local session secret or installed npm dependencies.

### Understand the project structure

| File or folder | Purpose |
| --- | --- |
| `public/` | Frontend: homepage, login page, dashboards, styling and browser JavaScript. |
| `server.js` | Backend: processes requests, authenticates users, controls permissions and communicates with the database. |
| `database/mobile_auto_basics.db` | SQLite database containing fictional accounts, appointments, work tickets and audit logs. The original internal filename is retained even though the website is branded Secure Auto. |
| `database/schema.sql` | Database structure definition. |
| `scripts/` | Database and demo-account maintenance utilities. |
| `package.json` | Application dependencies and available npm commands. |
| `package-lock.json` | Records resolved dependency versions. |
| `.gitignore` | Excludes local secrets, dependencies and other generated files from normal Git tracking. |
| `.env` | Private local configuration; we create this file during setup. |

### How the website works

```text
User / Web browser
        |
        | HTTP request (login or data request)
        v
Node.js + Express backend
        |
        | Authentication and authorization checks
        v
SQLite database
        |
        | Only requested, authorized information is returned
        v
Backend -> Browser -> Appropriate dashboard
```

The frontend uses HTML for structure, CSS for visual appearance and JavaScript to communicate with the backend. Express handles HTTP requests. SQLite stores information locally in a file. The browser never directly queries the database: the backend is responsible for deciding what information may be returned.

## 3. Open the terminal and verify the tools

In VS Code, select **Terminal → New Terminal**. Make sure it is in the project folder containing `package.json`.

```bash
node --version
```

Node.js must be at least 22.13.

**Linux / macOS:**

```bash
npm --version
```

**Windows — PowerShell:**

```powershell
npm.cmd --version
```

> Windows users: use `npm.cmd` instead of `npm` throughout this guide, particularly in PowerShell. PowerShell may block the `npm.ps1` script under its execution policy. The `.cmd` launcher runs npm without requiring us to weaken that policy.

If npm works in your regular terminal but not in VS Code, close all VS Code windows, navigate to the extracted folder in the working system terminal, and run `code .` (if the VS Code CLI is available). Open a fresh integrated terminal and try again. Folder trust alone does not configure PATH.

## 4. Install the project dependencies

**Linux / macOS:**

```bash
npm ci
```

**Windows:**

```powershell
npm.cmd ci
```

`npm ci` installs the dependency versions recorded in the included lockfile, making a fresh presentation setup reproducible. It creates `node_modules/`. If the team intentionally needs to update or regenerate the lockfile, the original installation command is `npm install` (Windows: `npm.cmd install`).

Our principal external libraries are **Express**, which handles backend requests and routes, and **Express Session**, which maintains logged-in sessions. Node.js also includes the cryptography and SQLite modules used by the project.

**Security connection:** Dependencies are part of the application's software supply chain. A lockfile supports reproducible installs but does not guarantee that dependencies are free of vulnerabilities. We can review the installed packages with `npm ls --depth=0` (Windows: `npm.cmd ls --depth=0`).

## 5. Inspect the database before starting the website

The project already contains the demo database. Do **not** run database initialization, account seeding or password-reset scripts for a normal installation. The existing data and passwords should remain unchanged.

From the project root, open SQLite in read-only mode:

```bash
sqlite3 -readonly database/mobile_auto_basics.db
```

At the `sqlite>` prompt, enter these commands individually:

```sql
.tables
.schema users
.headers on
.mode column
SELECT id, name, email, role FROM users ORDER BY id;
```

`.tables` lists the database tables. `.schema users` shows the structure of the accounts table, and the `SELECT` statement displays our fictional users. Each account has an assigned role stored in the database.

### 5.1 Password hashing and salting

Display the password hash of the fictional John Customer account:

```sql
.mode line
SELECT email, password_hash FROM users WHERE email = 'customer@demo.invalid';
```

The value looks like two long hexadecimal strings separated by a colon. It is not the original password. Do not show real account hashes in a public presentation; we use only the included fictional data.

To compare the format across all four demo accounts without displaying their full hashes:

```sql
.mode column
SELECT email, substr(password_hash, 1, 8) AS salt_prefix, length(password_hash) AS stored_length FROM users ORDER BY id;
```

The included database stores each password in `salt:hash` format, with a 32-character hexadecimal salt (16 random bytes originally) and a 128-character hexadecimal derived hash (64 bytes). The colon makes the stored value 161 characters long.

```text
Password + unique random salt
              |
              v
          scrypt
              |
              v
      Derived password hash
              |
              v
      SQLite stores salt:hash
```

**What this means:**

- **Hashing** is a one-way transformation. We do not store the original password in the database or decrypt the hash during login.
- **Salt** is a random value used to make password derivation unique and reduce the usefulness of precomputed password attacks. It is stored alongside the hash and does not need to be secret.
- **scrypt** is a password-based key derivation algorithm designed to make password guessing computationally and memory expensive.
- **Timing-safe comparison:** During login, the backend derives a hash from the supplied password using the stored salt and compares it with the stored hash using a timing-safe comparison. This avoids an ordinary early-exit comparison of the hash bytes; it does not make the entire login endpoint timing-attack-proof.

Hashing reduces the impact of database exposure, but weak passwords may still be guessed offline. It is not encryption and does not guarantee that a password can never be recovered.

### 5.2 User roles and record ownership

```sql
SELECT id, customer_id, service, vehicle, status FROM demo_appointments ORDER BY id;
SELECT id, appointment_id, mechanic_id, status FROM demo_work_tickets ORDER BY id;
```

In the supplied demo database, John owns appointments 1 and 2; Jane owns appointment 3. The mechanic (user ID 2) is assigned two work tickets, linked to appointments 3 and 1. Confirm these IDs against your local copy before presenting.

This is how we link information to the correct account. The backend filters records using the authenticated user's ID rather than trusting an ID supplied by the browser.

### 5.3 Database integrity

```sql
.schema demo_appointments
.schema demo_work_tickets
PRAGMA integrity_check;
PRAGMA foreign_key_check;
```

`integrity_check` should return `ok`; `foreign_key_check` should return no rows if no violations exist. Foreign keys link related records and help prevent invalid references. The application enables foreign-key enforcement on its own SQLite connection. A separate SQLite CLI connection may have different enforcement settings.

Exit the read-only database shell:

```sql
.quit
```

## 6. Configure the session secret

Create a file called `.env` in the root of the project, next to `server.js` and `package.json`. If you already have a valid `.env`, keep it rather than generating a new secret unnecessarily.

**Preferred method — OpenSSL:**

```bash
openssl rand -hex 32
```

This generates 32 cryptographically secure random bytes (256 bits), represented as 64 hexadecimal characters. The command works on Windows, Linux and macOS when OpenSSL is available.

**Fallback — Node.js (if OpenSSL is not installed):**

```bash
node -p "require('node:crypto').randomBytes(32).toString('hex')"
```

Use only one method. Copy the generated value into the `.env` file in this format:

```dotenv
SESSION_SECRET=PASTE_YOUR_GENERATED_SECRET_HERE
```

Replace the placeholder with the actual generated value and save the file. Do not put spaces around `=`. During the presentation, use a disposable local secret and avoid displaying or sharing any secret intended for reuse.

### What is a session? Why do we need a secret?

HTTP requests are separate from one another. A **session** allows the backend to recognize a user across multiple requests after login without asking for the password every time.

Express Session creates a session ID and sends it to the browser in a signed cookie. The server keeps the authenticated user's ID in its session store. When a later request includes that cookie, the backend can identify the session and look up the user.

The **session secret** signs and verifies session ID cookies, helping detect tampering. It is not the session ID, the user's password, or a database encryption key. Changing the secret invalidates cookies signed with the previous value.

### Secret management and GitHub

The `.gitignore` file excludes `.env` and `node_modules/`. This is why each teammate generates their own session secret locally instead of downloading a shared secret from GitHub. A Git ignore rule does not remove secrets that were previously committed. If a real secret is exposed, rotate it.

OpenSSL is a setup tool, not an npm dependency, and does not need to run in the background.

## 7. Start the application

**Linux / macOS:**

```bash
npm start
```

**Windows:**

```powershell
npm.cmd start
```

Expected terminal output:

```text
Server running at http://127.0.0.1:4100
```

Keep this terminal running. Open the browser and visit:

- Homepage: http://127.0.0.1:4100
- Health check: http://127.0.0.1:4100/api/health
- Login: http://127.0.0.1:4100/login.html

The health check returns a simple JSON response indicating that the backend is running. This shows that the browser and server can communicate. The application listens on `127.0.0.1`, the loopback address, so this demo is available on your computer, not hosted publicly.

Do not open the HTML files directly from the file manager or use a frontend-only Live Server extension for this demonstration. The login and dashboards need the Node.js backend.

## 8. Cybersecurity measures — explain before the live role demonstration

### 8.1 Authentication, authorization and least privilege

**Authentication** asks: who are you? The backend verifies the email and password, and checks that the selected role matches the actual account role in SQLite.

**Authorization** asks: what are you allowed to access? A valid login is not enough to access every resource. The backend checks the user's role and, when applicable, ownership or assignment of the requested record.

**Role-Based Access Control (RBAC)** separates customer, mechanic and administrator permissions. This follows the principle of least privilege: each account gets only the access necessary for its role.

| Resource | Customer | Mechanic | Administrator |
| --- | --- | --- | --- |
| Own appointments | Yes | No | No |
| Other customers' appointment details through the customer API | No | No | No |
| Assigned work tickets through the mechanic API | No | Yes | No |
| Security audit logs | No | No | Yes |

The administrator role is not a universal bypass in this prototype. Dashboard sections such as receipts, vehicle management, job scheduling and user management include visual placeholders; they are not all fully implemented features.

### 8.2 Record-level authorization (IDOR prevention)

An insecure direct object reference (IDOR) can occur when changing a record identifier allows a user to access data belonging to someone else. Secure Auto checks the requested appointment ID together with the authenticated customer's ID. An unauthorized or missing appointment returns `404 Not Found` without revealing which condition occurred. The mechanic's work ticket list is filtered by the mechanic's authenticated ID.

```text
Protected request
      |
      v
Valid session? ----- No ----> 401 Unauthorized
      | Yes
      v
Correct role? ------- No ----> 403 Forbidden
      | Yes
      v
Record belongs to user? (customer appointment detail)
      | No ------------------> 404 Not Found
      | Yes
      v
200 OK / Return authorized data
```

List endpoints filter the returned rows by the authenticated account instead of returning every record and hiding some in the frontend.

### 8.3 Session and cookie protections

| Measure | What it does |
| --- | --- |
| Session ID regeneration | Creates a new session ID after successful authentication to reduce session fixation risk. |
| Signed session ID cookie | Helps detect tampering with the session identifier. |
| HttpOnly | Restricts JavaScript access to the session cookie, reducing one avenue for cookie theft. |
| SameSite=Lax | Reduces certain cross-site cookie/request risks; not a complete CSRF defense. |
| Cookie lifetime | Configured for one hour in the current project. |
| Logout | Destroys the server-side session and clears the session cookie. |

We will inspect the cookie attributes and demonstrate logout during the live demo. The local HTTP prototype has `Secure=false` and uses the default in-memory session store. It does not provide encrypted network transport; a deployed application would require HTTPS, Secure cookies and a production session store.

### 8.4 SQL injection prevention and input validation

The backend uses parameterized SQL queries for values such as email, user ID and appointment ID. This keeps input values separate from SQL syntax, reducing SQL injection risk in these queries.

The backend also validates login field types and lengths, checks the selected role against the allowed roles, validates appointment IDs as positive safe integers, and limits JSON request bodies to 10 KB. This reduces malformed input and unnecessary processing. Validation is performed by the backend, not just the browser.

### 8.5 Safe rendering and restricted file serving

The dashboards display database values and API messages as text rather than interpreting those values as HTML (`textContent`). This reduces the risk of injecting scripts through those rendered values. It does not mean all cross-site scripting risks have been eliminated.

Express serves the files inside `public/`, not the database, `.env` or the full project folder. The database is accessed through backend routes. This is another reason to use the supplied backend server instead of serving the whole project folder with a generic web server.

### 8.6 Security audit logging

The application records selected security events in the SQLite `audit_logs` table and writes an audit message to the backend terminal. The administrator can review the 50 most recent entries.

| Event | Meaning |
| --- | --- |
| `LOGIN_SUCCESS` | Credentials and selected role were accepted. |
| `LOGIN_FAILED` | Credentials were invalid or the selected role did not match. |
| `ACCESS_DENIED` | An authenticated user requested a resource restricted to a different role. |
| `APPOINTMENT_ACCESS_DENIED` | A customer requested an appointment that was missing or outside their authorized scope. |
| `LOGOUT` | A user successfully logged out. |

```text
Login / Denied access / Logout
              |
              v
         Backend audit
              |
              v
         SQLite audit_logs
              |
              v
       Administrator dashboard
```

An audit log provides visibility and accountability. It does not prevent an attack by itself. Not every request or validation failure is logged in this prototype; in particular, an unauthenticated `401` is not automatically an audit event.

## 9. Live demonstration — prove the security controls work

Use the included fictional accounts. The passwords are the existing team demo passwords, not newly generated passwords. Obtain them from the team and verify each login privately before the presentation. The ZIP contains hashes, not plaintext passwords.

| Account | Email | Select this role |
| --- | --- | --- |
| John Customer | `customer@demo.invalid` | Customer |
| Jane Customer | `jane@demo.invalid` | Customer |
| Mike Mechanic | `mechanic@demo.invalid` | Mechanic |
| Alex Administrator | `admin@demo.invalid` | Administrator |

For the following tests, use the same browser profile for login and protected API requests. Open another tab for API URLs so the dashboard remains visible. The browser sends the current session cookie automatically.

To see exact HTTP status codes, open Developer Tools (`F12`, or right-click → Inspect), choose the **Network** tab and perform or refresh the request. Select the request and inspect its status. The **Test Customer API** and **Test Mechanic API** buttons also display their status and JSON response directly on the dashboard.

### Demo A — Access without authentication

While logged out, open http://127.0.0.1:4100/api/customer/appointments.

Expected: **401 Unauthorized**, with `Authentication required`. Explain that the backend rejects protected requests when no valid session exists.

### Demo B — Incorrect password and attempted role escalation

1. Open the login page.
2. Select Customer, enter John's email and an incorrect password. Expected: login rejected, HTTP **401** in Network.
3. Enter John's correct password but select Administrator. Expected: HTTP **401** again.

Choosing a role in the browser does not give the user that role. The backend checks the database. Both failures should appear in the audit log later.

### Demo C — John Customer: valid login and own records

Log in with John's correct credentials and select Customer. Show his two appointments, then click **Test Customer API**. Expected: **200 OK**.

Open Developer Tools → Application (Chrome/Edge) or Storage (Firefox) → Cookies for `http://127.0.0.1:4100`. Locate the session cookie named `mab.sid`. Show the HttpOnly, SameSite and expiration attributes. Avoid displaying or copying its actual value. Explain that the session cookie is not a password and that the `Secure` flag is disabled for this local HTTP demo.

### Demo D — John Customer: unauthorized record and role requests

While still logged in as John, open these URLs separately:

| URL | Expected result |
| --- | --- |
| http://127.0.0.1:4100/api/customer/appointments/1 | 200 — John's own appointment. |
| http://127.0.0.1:4100/api/customer/appointments/3 | 404 — Jane's appointment is not accessible to John. |
| http://127.0.0.1:4100/api/customer/appointments/0 | 400 — invalid appointment ID. |
| http://127.0.0.1:4100/api/mechanic/tickets | 403 — John is not a mechanic. |
| http://127.0.0.1:4100/api/admin/audit-logs | 403 — John is not an administrator. |

These are direct backend requests, not just hidden dashboard buttons. Explain the difference between role-based access and record-level ownership checks. The two role denials and the denied appointment request should be recorded in the audit logs.

### Demo E — Jane Customer: compare data isolation

Return to the dashboard and log out. Sign in as Jane with the Customer role. Show that her dashboard contains her own brake replacement appointment (ID 3 in the supplied database), not John's appointments.

Open http://127.0.0.1:4100/api/customer/appointments/1. Expected: **404**. Then open http://127.0.0.1:4100/api/customer/appointments/3. Expected: **200**.

### Demo F — Mechanic: assigned work only

Log out and sign in as Mike Mechanic, selecting Mechanic. Show the two assigned work tickets and their vehicle/customer information. Click **Test Mechanic API**. Expected: **200**.

Open http://127.0.0.1:4100/api/admin/audit-logs. Expected: **403**. The mechanic has a legitimate role but cannot access administrator resources.

### Demo G — Administrator: investigate the security events

Log out and sign in as Alex Administrator. Show the security audit logs. Click **Refresh Security Logs**. Identify the earlier failed logins, denied appointment requests, denied role requests and successful logins. Explain the timestamp (UTC), user ID, event, resource and details columns. Failed credential checks may have an unknown user ID.

For a database view of the same events, open a **second terminal** without stopping the server:

```bash
sqlite3 -readonly database/mobile_auto_basics.db
```

Then:

```sql
.headers on
.mode column
SELECT id, created_at, user_id, event_type FROM audit_logs ORDER BY id DESC LIMIT 15;
.quit
```

This shows that the logs are stored in the database, not merely displayed temporarily in the browser. The backend terminal also displays audit messages.

### Demo H — Logout and session invalidation

Return to the dashboard and click **Logout**. Refresh http://127.0.0.1:4100/api/admin/audit-logs. Expected: **401 Unauthorized**. Explain that the server-side session was destroyed and the browser's cookie was cleared.

### HTTP response codes recap

| Code | Meaning in our demonstration |
| --- | --- |
| 200 OK | Request succeeded. |
| 400 Bad Request | The submitted input is invalid. |
| 401 Unauthorized | Authentication is missing or failed. |
| 403 Forbidden | The user is authenticated but lacks the required role. |
| 404 Not Found | The requested appointment does not exist or is not available to this customer. |

## 10. What our project implements — recap

| Security control | What we demonstrated or explained |
| --- | --- |
| Cryptographically secure random generation | OpenSSL session secret; Node.js fallback. |
| Secret management | Local `.env` and `.gitignore`. |
| Salted scrypt password hashing | Read-only database inspection and login explanation. |
| Timing-safe hash comparison | Password verification explanation. |
| Backend authentication | Valid and invalid login attempts. |
| RBAC and least privilege | Role mismatch and protected endpoint tests. |
| Record-level authorization | John/Jane isolation and assigned mechanic records. |
| Parameterized SQL queries | Separation of SQL syntax and input values. |
| Input validation | Invalid appointment ID test; login validation explanation. |
| Session ID regeneration and signed cookies | Session flow explanation and browser inspection. |
| HttpOnly, SameSite and cookie lifetime | Developer Tools cookie attributes. |
| Safe text rendering | Dashboard output explanation. |
| Restricted static file serving and loopback binding | Backend architecture and local access. |
| Foreign-key integrity | SQLite relationship and integrity checks. |
| Security audit logging | Admin dashboard, backend terminal and persisted database records. |
| Logout and session invalidation | Protected API returns 401 after logout. |

Some controls are explained by design rather than independently proven by the live UI. The demo requests are manual functional checks, not a comprehensive security audit.

## 11. Stop the server and run it again

In the terminal running the server, press **Ctrl + C**. To restart later from the same project folder, run `npm start` (Windows: `npm.cmd start`). You normally do not need to reinstall dependencies or generate a new secret each time.

## 12. Troubleshooting

| Problem | What to do |
| --- | --- |
| `node:sqlite` unavailable | Check `node --version` and use a supported version of at least 22.13. |
| PowerShell blocks `npm.ps1` | Use `npm.cmd` instead of npm. Do not disable security policies for this project. |
| npm works outside VS Code only | Close VS Code and reopen the project from the working terminal using `code .`. On Bash with NVM, `source ~/.bashrc` may also help. |
| OpenSSL not recognized | Reopen your terminal, verify PATH, or use the Node.js fallback in Step 6. |
| SQLite CLI not recognized | Install the optional tool in Step 1; the website does not require it. |
| `SESSION_SECRET is missing` / `.env` not found | Confirm the file name is exactly `.env` (not `.env.txt`), is next to `package.json`, and contains a valid `SESSION_SECRET`. |
| `Cannot find module` | Run `npm ci` (Windows: `npm.cmd ci`) in the project root. |
| Address already in use | Stop the earlier server with Ctrl + C, then restart. |
| Login rejected | Verify email, existing demo password and selected role. Do not reset or reseed the database casually. |
| Empty or unexpected dashboard | Verify the supplied database and account. Use Developer Tools → Network to inspect the API response. |

## 13. Presentation preparation and project limitations

Before presenting, rehearse from a fresh GitHub download, verify the existing demo passwords and IDs, and check the actual HTTP responses. Make sure internet access is available for the dependency installation; keep a previously installed working copy as a backup. Use only fictional data and avoid exposing any reusable secrets. The audit log may contain activity from earlier rehearsals; identify today's demo events by their IDs and timestamps instead of deleting records during the presentation.

Secure Auto is a classroom prototype using local HTTP and in-memory sessions. It does not currently implement MFA, login throttling, a complete CSRF defense, HTTPS, tamper-resistant logging or all the business features represented by the dashboard cards. Password hashing is not database encryption, and the local database file must still be protected. These limitations identify possible future improvements rather than features we claim to have implemented.

**Conclusion:** Secure Auto demonstrates how authentication, authorization, secure password storage, session management and audit logging can work together inside a practical web application. By downloading the same project from GitHub, configuring it locally, inspecting its database and testing each user role, we can demonstrate both how the application works and why its security controls matter.
