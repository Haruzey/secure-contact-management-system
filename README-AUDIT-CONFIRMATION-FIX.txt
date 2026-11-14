AUDIT LOG CONFIRMATION FIX
==========================

This update restores confirmation prompts for BOTH destructive audit-log actions:
- Delete selected: asks before deleting selected audit entries.
- Clear log: asks before deleting all audit entries.

The confirmations are attached to form submissions. Choosing Cancel should stop the
submission; confirming allows the existing server-side action to continue.

Install:
1. Stop Flask with Ctrl+C.
2. Back up the project folder and contacts.db.
3. Copy templates/audit.html from this package into the existing project's templates folder.
4. Do not replace contacts.db.
5. Restart Flask and hard-refresh the page (Ctrl+F5).

Test:
- Select an audit row and click Delete selected; choose Cancel and confirm the row remains.
- Click Clear log; choose Cancel and confirm all rows remain.
- Export the audit log and keep a database backup before testing confirmed deletion.
