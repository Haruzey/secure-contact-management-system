JOOMLA-INSPIRED USER ACTIONS LOG INTERFACE UPDATE
=================================================
This update redesigns the existing audit page with a Joomla-inspired administrator table.

Features:
- Search across username, action, entity type, and details.
- Filter by user, action, and date range.
- Sort newest first and paginate 10/25/50/100 entries per page.
- Export filtered results to CSV.
- Select and delete specific audit entries.
- Clear the audit log immediately when the Admin clicks Clear Log (no browser confirmation prompt).
- Admin-only access and CSRF-protected destructive forms.

Install:
1. Stop Flask with Ctrl+C.
2. Back up your project folder and contacts.db.
3. Copy app.py and templates/audit.html from this package into the existing project, replacing those files only.
4. Keep contacts.db unchanged.
5. Activate .venv, ensure FLASK_SECRET_KEY is set, and run: flask --app app run
6. Sign in as Admin and open Audit trail / User Actions Log.

Important:
- Clear log and delete selected are destructive actions. Export first and retain a database backup.
- This is a Joomla-inspired design, not Joomla software.
- IP addresses are not displayed because the existing audit schema does not reliably store them.
- The new interface has been syntax-checked, but test filters, CSV export, and deletion locally before relying on them.


Clear Log behaviour: the Admin's Clear Log button now submits immediately without a browser confirmation dialog. Export the audit log and keep a database backup first if you need to retain its records.

Clear Log safety: a browser confirmation prompt is enabled. Cancel leaves all audit records unchanged; confirming clears the log.
