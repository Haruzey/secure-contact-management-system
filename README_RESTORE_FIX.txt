DATABASE RESTORE FIX

This patch updates app.py to:
- accept valid SQLite backups from this application when optional columns differ between versions, while still requiring the core application tables and key fields;
- show a more specific restore failure reason instead of only the generic message;
- preserve the existing database unless validation and the pre-restore backup complete.

Installation:
1. Stop Flask with Ctrl+C.
2. Extract this ZIP.
3. Copy the included app.py over the app.py in your current project folder.
4. Do NOT replace contacts.db.
5. Restart Flask with: flask --app app run
6. Try restoring the backup again. If it still fails, copy the new detailed error message exactly.

Important: Use a backup created by this application (.db/.sqlite/.sqlite3), not a CSV export. Keep a separate copy of contacts.db before applying any code changes.
