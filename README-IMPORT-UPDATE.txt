CSV CONTACT IMPORT UPDATE

This update adds a CSV import page for Admin and Editor roles. Viewer accounts cannot access it.

Apply the update:
1. Stop Flask in PowerShell with Ctrl+C.
2. Back up your project folder and contacts.db.
3. Extract this ZIP.
4. Copy app.py and the templates folder into your existing project, replacing the old app.py and templates folder.
5. Keep your existing contacts.db. Do not delete or replace it.
6. Activate your .venv if needed and install requirements:
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
7. Set FLASK_SECRET_KEY in the same PowerShell session if not already set:
   $env:FLASK_SECRET_KEY = "your-existing-stable-secret-key"
   Keep your actual key private and use the same key you have been using.
8. Start the app:
   flask --app app run
9. Sign in as Admin or Editor. On the Contact directory page, choose Import CSV.

CSV format:
- Required headers: Full name and Phone.
- Supported headers: Type (or Contact type), Full name (or Name), Organisation/Organization, Email, Phone (or Phone number/Telephone), Notes.
- Type must be Staff, Supplier, or Partner. If the Type column is omitted, it defaults to Staff.
- Save as UTF-8 CSV.
- Maximum upload: 2 MB and 1,000 data rows.
- Rows failing validation are skipped; the page reports the count and a sample of row errors.
- Imported contacts are attributed to the signed-in user and an import event is written to the audit log.

Test with fictional contacts only. Back up the database before importing any real data. This is a development prototype; validate security and privacy requirements before production use.
