# Secure Contact List Management System — MVP

MIT 800 software prototype built with Python, Flask, SQLite, Jinja, and Bootstrap.

## Features in this first version
- Authentication with Werkzeug password hashing
- Roles: admin, editor, viewer
- Contact create, search, filter, edit, and delete
- CSV export
- Admin user creation and activation/deactivation
- Audit trail for successful/failed login, denied access, contact changes, user changes, and exports
- Server-side field validation and parameterised SQL

## Run on Windows (PowerShell)
1. Install Python 3.10+.
2. Extract this ZIP and open PowerShell in the extracted folder.
3. Run:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   $env:BOOTSTRAP_ADMIN_USER = "admin"
   $env:BOOTSTRAP_ADMIN_PASSWORD = "Choose-A-Unique-Password-12+"
   flask --app app init-db
   flask --app app run
   ```
4. Open http://127.0.0.1:5000 and log in with the username and password set above.

## macOS/Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export BOOTSTRAP_ADMIN_USER=admin
export BOOTSTRAP_ADMIN_PASSWORD='Choose-A-Unique-Password-12+'
flask --app app init-db
flask --app app run
```

## Role matrix implemented
| Feature | Admin | Editor | Viewer |
|---|---|---|---|
| View/search contacts | Yes | Yes | Yes |
| Export CSV | Yes | Yes | Yes |
| Create/edit contacts | Yes | Yes | No |
| Delete contacts | Yes | No | No |
| Manage users | Yes | No | No |
| View audit logs | Yes | No | No |

## Important
This is a development MVP, not production-ready and not approved for real MSF data. Use synthetic test data only. Before deployment, add and test CSRF protection, login rate limiting/lockout, stronger email validation, secure production secret handling, HTTPS, backup/restore, audit-log retention and integrity controls, and CSV spreadsheet-formula-injection protection. Audit logs are application records, not tamper-proof forensic evidence. Do not use real organisational contact data without formal approval.

## Next development milestone
Add automated tests, CSRF protection, detailed audit before/after values, password reset/change, deployment documentation, and a formal test-results report. Only record test results after tests are actually run.
