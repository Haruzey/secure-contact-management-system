AUDIT TRAIL — REMOVE DELETE SELECTION PATCH

This patch updates two files only:
- app.py: removes the Admin POST endpoints for deleting selected audit records and clearing the audit log.
- templates/audit.html: removes selection checkboxes and the Delete Selected button. The page remains searchable, filterable, paginated, and exportable to CSV.

Install:
1. Stop Flask with Ctrl+C.
2. Make a copy of your project folder and contacts.db first.
3. Extract this ZIP.
4. Copy app.py into your project root, replacing the existing app.py.
5. Copy templates/audit.html into your project's templates folder, replacing the existing file.
6. Do not replace or delete contacts.db.
7. Restart with: flask --app app run
8. Refresh the browser with Ctrl+F5.

This patch does not modify the database or existing audit records. It also removes the server-side deletion routes, so the destructive actions cannot be called through the old interface endpoints.
