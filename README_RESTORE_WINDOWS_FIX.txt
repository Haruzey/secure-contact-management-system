WINDOWS DATABASE RESTORE PERMISSION FIX

This patch changes app.py so that if Windows blocks renaming the staged database over contacts.db, the application tries SQLite's backup API as a fallback after validation and creating the pre-restore backup.

Before installing:
1. Stop Flask with Ctrl+C.
2. Make a separate copy of contacts.db and keep it outside the project folder.
3. Close any other terminals or Python processes running this project.

Install:
1. Extract this ZIP.
2. Copy app.py into C:\PROJECT\secure_contact_management_system, replacing the existing app.py.
3. Do not replace or delete contacts.db.
4. Restart: flask --app app run
5. Retry the restore.

If it still fails, close the application and check whether another process has contacts.db open, or whether Windows Security/permissions are blocking writes. Keep the staged restore file until the issue is resolved.
