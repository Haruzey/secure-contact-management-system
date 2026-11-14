CSRF protection update for the attached Flask application

1. Stop the existing server with Ctrl+C.
2. Back up your whole project folder, especially contacts.db.
3. Copy app.py, requirements.txt, and the templates folder from this package into your existing project folder. Keep your existing contacts.db.
4. In PowerShell with the project's .venv activated, run: pip install -r requirements.txt
5. Set a stable secret key for this PowerShell session:
   python -c "import secrets; print(secrets.token_hex(32))"
   Then set it:
   $env:FLASK_SECRET_KEY = "PASTE_GENERATED_VALUE_HERE"
   Do not share or publish this secret. If it changes, sessions are invalidated.
6. Start with: flask --app app run
7. Refresh http://127.0.0.1:5000 and log in again if needed.
8. Test login/logout and add/edit/delete on disposable synthetic records.

CSRF tokens have been added to all POST forms in the included templates. GET search/filter forms do not require CSRF tokens. Do not overwrite or delete contacts.db.
This is a development prototype. Continue using synthetic data only.
