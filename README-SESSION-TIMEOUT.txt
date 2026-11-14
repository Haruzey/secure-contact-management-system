SESSION TIMEOUT UPDATE
======================

The application now signs users out after 15 minutes of inactivity by default.
Any authenticated request refreshes the inactivity timestamp. When a session times
out, the user is signed out, redirected to the login page, and a SESSION_TIMEOUT
event is attempted in the audit log.

Configuration:
- Default: 15 minutes.
- To change it for a PowerShell session, set for example:
  $env:SESSION_TIMEOUT_MINUTES = "20"
- Restart Flask after changing the value.
- Timeout is based on inactivity, not total time since login.
- A user who is actively making requests remains signed in.

Install:
1. Stop Flask with Ctrl+C.
2. Back up the project folder and contacts.db.
3. Copy the updated app.py into the existing project folder.
4. Keep contacts.db unchanged.
5. Activate .venv and start with:
   flask --app app run
6. Keep your existing FLASK_SECRET_KEY set in that PowerShell session.

Test:
- Log in, wait longer than the configured timeout without using the application,
  then click a protected page. You should be redirected to login.
- For faster testing, set SESSION_TIMEOUT_MINUTES=1, restart Flask, then wait
  over one minute without activity.
