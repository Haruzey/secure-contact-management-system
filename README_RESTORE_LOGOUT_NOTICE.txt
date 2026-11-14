RESTORE SUCCESS / LOGOUT NOTICE PATCH

This patch keeps the secure sign-out after a database restore and makes the reason clear:
"Database restored successfully. For security, you have been signed out. Please sign in using the username and password saved in the restored backup."

Install:
1. Stop Flask with Ctrl+C.
2. Keep a separate copy of contacts.db.
3. Extract this ZIP and copy app.py into C:\PROJECT\secure_contact_management_system, replacing the current app.py.
4. Do not replace or delete contacts.db.
5. Restart with: flask --app app run

After a successful restore, the application redirects to the login page and the success notice is shown there. The existing base template already renders flashed messages.
