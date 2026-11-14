SECURITY, BACKUP AND CSV IMPORT UPDATE
======================================

Included: basic security response headers; lightweight per-process login throttling (8 failed attempts per IP in 5 minutes); admin-only database backup download; CSV preview; likely duplicate detection by normalized phone/email; duplicate skipping and invalid-row reporting. CSRF and existing roles remain enabled.

INSTALL
1. Stop Flask with Ctrl+C.
2. Back up the project folder and contacts.db before replacing files.
3. Copy app.py and templates folder into the existing project, replacing those files.
4. Do not replace or delete contacts.db.
5. Activate .venv and run: python -m pip install -r requirements.txt
6. Set your existing stable FLASK_SECRET_KEY in this PowerShell session if needed.
7. Start: flask --app app run

BACKUP
- Sign in as Admin and click Database backup. Store the downloaded .db securely.
- To restore: stop the app, copy current contacts.db elsewhere, replace contacts.db with a trusted backup, restart, and verify.

LIMITATIONS
- Login throttling is in memory and resets on restart; not sufficient alone for production/multi-worker use.
- Headers are baseline protections, not a full security audit.
- Duplicate matching is heuristic: email OR normalized phone; review preview carefully.
- Preview data is temporarily stored in .pending_imports and stale files are cleaned on later previews.
- Use synthetic data during development. Before real organizational data, obtain approval, use HTTPS, protect secrets and filesystem permissions, and conduct formal security review.


ADMIN-ONLY UPLOAD AND RESTORE
-----------------------------
- Sign in as Admin and choose "Upload & Restore" in the navigation.
- Upload a trusted .db/.sqlite/.sqlite3 backup (maximum 50 MB).
- The application validates SQLite integrity and the required users, contacts, and audit_logs schema.
- Before replacing the active DB, it writes an automatic pre-restore copy to the backups folder.
- Restore signs you out; sign in with credentials contained in the restored backup.
- Invalid files should be rejected. Keep independent backups and use synthetic data during development.
- The backup directory and uploaded files must be protected with appropriate filesystem permissions.
