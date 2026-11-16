from flask_wtf.csrf import CSRFProtect
import os, sqlite3, io, csv, json, secrets, tempfile, time, re
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, g, request, redirect, url_for, session, flash, render_template, abort, make_response, send_file
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("CONTACTS_DB", os.path.join(BASE, "contacts.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "development-only-change-before-deployment")
SESSION_TIMEOUT_MINUTES = max(1, int(os.environ.get("SESSION_TIMEOUT_MINUTES", "15")))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=__import__("datetime").timedelta(minutes=SESSION_TIMEOUT_MINUTES),
    SESSION_REFRESH_EACH_REQUEST=True,
)

# Validate CSRF tokens on all unsafe HTTP methods (POST, PUT, PATCH, DELETE).
csrf = CSRFProtect(app)

@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    if request.path.startswith("/admin/") or request.path in ("/export.csv", "/backup/database"):
        response.headers["Cache-Control"] = "no-store"
    return response

# Lightweight per-process login throttling; not a substitute for production rate limiting.
_LOGIN_ATTEMPTS = {}
_LOGIN_WINDOW_SECONDS = 300
_LOGIN_MAX_ATTEMPTS = 8

TYPES = ("Staff", "Supplier", "Partner")
ROLES = ("admin", "editor", "viewer")

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('admin','editor','viewer')), active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS contacts(
          id INTEGER PRIMARY KEY, contact_type TEXT NOT NULL CHECK(contact_type IN ('Staff','Supplier','Partner')),
          full_name TEXT NOT NULL, organisation TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_by INTEGER,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL);
        CREATE TABLE IF NOT EXISTS audit_logs(
          id INTEGER PRIMARY KEY, user_id INTEGER, username TEXT NOT NULL, action TEXT NOT NULL,
          entity_type TEXT NOT NULL, entity_id INTEGER, details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL);
        CREATE INDEX IF NOT EXISTS idx_contacts_name ON contacts(full_name);
        CREATE INDEX IF NOT EXISTS idx_contacts_type ON contacts(contact_type);
        """)

def log(action, entity="system", entity_id=None, details=""):
    u = session.get("user") or {}
    with db() as c:
        c.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?,?)",
                  (u.get("id"), u.get("username", "anonymous"), action, entity, entity_id, details[:500], now()))

def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper

def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if session["user"]["role"] not in allowed:
                log("ACCESS_DENIED", "route", details=request.path)
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco

@app.before_request
def enforce_inactivity_timeout():
    # Sliding inactivity timeout: activity refreshes the timestamp; idle sessions
    # are cleared and redirected to login. Static assets and login are exempt.
    if request.endpoint in ("login",) or request.endpoint == "static":
        return None
    current_user = session.get("user")
    if not current_user:
        return None
    now_epoch = time.time()
    last_activity = session.get("last_activity")
    if last_activity is not None and now_epoch - float(last_activity) > SESSION_TIMEOUT_MINUTES * 60:
        try:
            log("SESSION_TIMEOUT", "user", current_user.get("id"), f"inactivity_minutes={SESSION_TIMEOUT_MINUTES}")
        except Exception:
            app.logger.exception("Unable to record session timeout")
        session.clear()
        flash(f"You were signed out after {SESSION_TIMEOUT_MINUTES} minutes of inactivity. Please log in again.", "warning")
        return redirect(url_for("login", next=request.path))
    session["last_activity"] = now_epoch
    session.permanent = True
    return None

@app.context_processor
def globals_for_templates():
    return {"user": session.get("user"), "contact_types": TYPES, "roles": ROLES}

@app.route("/")
def home():
    return redirect(url_for("dashboard") if session.get("user") else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        client = request.remote_addr or "unknown"
        now_epoch = time.time()
        attempts = [stamp for stamp in _LOGIN_ATTEMPTS.get(client, []) if now_epoch - stamp < _LOGIN_WINDOW_SECONDS]
        _LOGIN_ATTEMPTS[client] = attempts
        if len(attempts) >= _LOGIN_MAX_ATTEMPTS:
            flash("Too many login attempts. Wait five minutes before trying again.", "danger")
            return render_template("login.html"), 429
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        with db() as c:
            u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if u and u["active"] and check_password_hash(u["password_hash"], password):
            _LOGIN_ATTEMPTS.pop(client, None)
            session.clear()
            session.permanent = True
            session["user"] = {"id":u["id"],"username":u["username"],"role":u["role"]}
            session["last_activity"] = time.time()
            log("LOGIN_SUCCESS","user",u["id"])
            nxt = request.args.get("next","")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        attempts.append(now_epoch)
        _LOGIN_ATTEMPTS[client] = attempts
        log("LOGIN_FAILED","user",details="username="+username[:80])
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    log("LOGOUT","user",session["user"]["id"])
    session.clear()
    return redirect(url_for("login"))

def clean_contact(form):
    d = {k:(form.get(k) or "").strip() for k in ("contact_type","full_name","organisation","email","phone","notes")}
    errors=[]
    if d["contact_type"] not in TYPES: errors.append("Choose a valid contact type.")
    if not d["full_name"] or len(d["full_name"])>120: errors.append("Full name is required (maximum 120 characters).")
    if len(d["organisation"])>160: errors.append("Organisation is too long.")
    if len(d["email"])>254 or (d["email"] and ("@" not in d["email"] or d["email"].startswith("@") or d["email"].endswith("@"))): errors.append("Enter a valid email address.")
    if not d["phone"]: errors.append("Phone number is required.")
    elif len(d["phone"])>40: errors.append("Phone number is too long.")
    if len(d["notes"])>1000: errors.append("Notes must be 1,000 characters or fewer.")
    return d, errors

@app.get("/dashboard")
@login_required
def dashboard():
    q=request.args.get("q","").strip()[:120]
    typ=request.args.get("type","")
    where=[]; params=[]
    if q:
        where.append("(full_name LIKE ? OR organisation LIKE ? OR email LIKE ? OR phone LIKE ?)")
        params += [f"%{q}%"]*4
    if typ in TYPES: where.append("contact_type=?"); params.append(typ)
    clause=(" WHERE "+" AND ".join(where)) if where else ""
    with db() as c:
        contacts=c.execute("SELECT * FROM contacts"+clause+" ORDER BY full_name COLLATE NOCASE LIMIT 500",params).fetchall()
        stats={k:c.execute("SELECT COUNT(*) FROM contacts"+(" WHERE contact_type=?" if k!="all" else ""), (() if k=="all" else (v,))).fetchone()[0]
               for k,v in [("all",""),("staff","Staff"),("suppliers","Supplier"),("partners","Partner")]}
    return render_template("dashboard.html",contacts=contacts,stats=stats,q=q,selected_type=typ)

@app.route("/contacts/new", methods=["GET","POST"])
@roles("admin","editor")
def new_contact():
    if request.method=="POST":
        d,errors=clean_contact(request.form)
        if errors:
            for e in errors: flash(e,"danger")
            return render_template("contact_form.html",contact=d,mode="new")
        t=now()
        with db() as c:
            cur=c.execute("INSERT INTO contacts(contact_type,full_name,organisation,email,phone,notes,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (d["contact_type"],d["full_name"],d["organisation"],d["email"],d["phone"],d["notes"],session["user"]["id"],t,t))
            cid=cur.lastrowid
        log("CONTACT_CREATED","contact",cid,"type="+d["contact_type"])
        flash("Contact created.","success"); return redirect(url_for("dashboard"))
    return render_template("contact_form.html",contact={},mode="new")

@app.route("/contacts/<int:cid>/edit", methods=["GET","POST"])
@roles("admin","editor")
def edit_contact(cid):
    with db() as c: item=c.execute("SELECT * FROM contacts WHERE id=?",(cid,)).fetchone()
    if not item: abort(404)
    if request.method=="POST":
        d,errors=clean_contact(request.form)
        if errors:
            for e in errors: flash(e,"danger")
            return render_template("contact_form.html",contact=d,mode="edit",cid=cid)
        with db() as c:
            c.execute("UPDATE contacts SET contact_type=?,full_name=?,organisation=?,email=?,phone=?,notes=?,updated_at=? WHERE id=?",
                (d["contact_type"],d["full_name"],d["organisation"],d["email"],d["phone"],d["notes"],now(),cid))
        log("CONTACT_UPDATED","contact",cid)
        flash("Contact updated.","success"); return redirect(url_for("dashboard"))
    return render_template("contact_form.html",contact=item,mode="edit",cid=cid)

@app.post("/contacts/<int:cid>/delete")
@roles("admin")
def delete_contact(cid):
    with db() as c:
        item=c.execute("SELECT full_name FROM contacts WHERE id=?",(cid,)).fetchone()
        if not item: abort(404)
        c.execute("DELETE FROM contacts WHERE id=?",(cid,))
    log("CONTACT_DELETED","contact",cid,"name="+item["full_name"][:100])
    flash("Contact deleted.","success"); return redirect(url_for("dashboard"))

@app.route("/import", methods=["GET", "POST"])
@roles("admin", "editor")
def import_contacts():
    """Preview CSV rows, identify likely duplicates, then import confirmed rows."""
    if request.method == "POST" and request.form.get("action") == "confirm":
        token = request.form.get("preview_token", "")
        if not token or not token.isalnum() or len(token) > 80:
            flash("Import preview expired or invalid. Upload the CSV again.", "danger")
            return redirect(url_for("import_contacts"))
        pending_dir = Path(BASE) / ".pending_imports"
        pending_file = pending_dir / f"{token}.json"
        try:
            if not pending_file.exists():
                flash("Import preview expired. Upload the CSV again.", "danger")
                return redirect(url_for("import_contacts"))
            payload = json.loads(pending_file.read_text(encoding="utf-8"))
            pending_file.unlink(missing_ok=True)
            if payload.get("user_id") != session["user"]["id"]:
                abort(403)
            rows = payload.get("rows", [])
            inserted = 0
            with db() as c:
                for item in rows:
                    if item.get("duplicate"):
                        continue
                    d = item["data"]; t = now()
                    c.execute("INSERT INTO contacts(contact_type,full_name,organisation,email,phone,notes,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (d["contact_type"], d["full_name"], d["organisation"], d["email"], d["phone"], d["notes"], session["user"]["id"], t, t))
                    inserted += 1
            log("CONTACTS_IMPORTED", "contact", details=f"inserted={inserted}; duplicates_skipped={payload.get('duplicates', 0)}; invalid_rows={payload.get('invalid_count', 0)}")
            flash(f"Import complete: {inserted} contact(s) imported; {payload.get('duplicates', 0)} likely duplicate(s) skipped; {payload.get('invalid_count', 0)} invalid row(s) rejected.", "success")
            if payload.get("errors"):
                flash("Some rows were rejected: " + " | ".join(payload["errors"][:8]), "warning")
            return redirect(url_for("dashboard"))
        except (OSError, ValueError, KeyError, TypeError):
            flash("Could not complete the import preview. Upload the CSV again.", "danger")
            return redirect(url_for("import_contacts"))

    if request.method == "POST":
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            flash("Choose a CSV file to preview.", "danger"); return render_template("import_contacts.html")
        if not uploaded.filename.lower().endswith(".csv"):
            flash("Please upload a .csv file.", "danger"); return render_template("import_contacts.html")
        try:
            raw = uploaded.stream.read(2_000_001)
            if len(raw) > 2_000_000:
                flash("The file is too large. Maximum file size is 2 MB.", "danger"); return render_template("import_contacts.html")
            reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
            if not reader.fieldnames:
                flash("The CSV file is empty or has no header row.", "danger"); return render_template("import_contacts.html")
            normalize = lambda value: (value or "").strip().lower().replace("_", " ")
            aliases = {"contact_type": {"type", "contact type"}, "full_name": {"full name", "name"}, "organisation": {"organisation", "organization"}, "email": {"email", "email address"}, "phone": {"phone", "phone number", "telephone"}, "notes": {"notes", "note"}}
            column_map = {}
            for header in reader.fieldnames:
                for key, choices in aliases.items():
                    if normalize(header) in choices: column_map[key] = header
            if "full_name" not in column_map or "phone" not in column_map:
                flash("CSV headers must include Full name and Phone.", "danger"); return render_template("import_contacts.html")
            parsed, errors = [], []
            for row_num, row in enumerate(reader, start=2):
                if len(parsed) + len(errors) >= 1000:
                    errors.append("Import stopped: maximum 1,000 data rows per upload."); break
                d = {key: (row.get(column_map[key]) or "").strip() if key in column_map else "" for key in ("contact_type", "full_name", "organisation", "email", "phone", "notes")}
                if not any(d.values()): continue
                if not d["contact_type"]: d["contact_type"] = "Staff"
                d, row_errors = clean_contact(d)
                if row_errors: errors.append(f"Row {row_num}: " + " ".join(row_errors))
                else: parsed.append({"row_num": row_num, "data": d})
            with db() as c: existing = c.execute("SELECT email, phone FROM contacts").fetchall()
            existing_emails = {r["email"].strip().casefold() for r in existing if r["email"].strip()}
            existing_phones = {re.sub(r"\D", "", r["phone"]) for r in existing if r["phone"].strip()}
            seen_emails, seen_phones = set(), set()
            for item in parsed:
                d=item["data"]; email=d["email"].strip().casefold(); phone=re.sub(r"\D", "", d["phone"])
                item["duplicate"] = bool((email and (email in existing_emails or email in seen_emails)) or (phone and (phone in existing_phones or phone in seen_phones)))
                if email: seen_emails.add(email)
                if phone: seen_phones.add(phone)
            token = secrets.token_urlsafe(24).replace("-", "").replace("_", "")
            pending_dir = Path(BASE) / ".pending_imports"; pending_dir.mkdir(mode=0o700, exist_ok=True)
            cutoff=time.time()-7200
            for old in pending_dir.glob("*.json"):
                try:
                    if old.stat().st_mtime < cutoff: old.unlink()
                except OSError: pass
            payload={"user_id":session["user"]["id"],"rows":parsed,"duplicates":sum(1 for x in parsed if x["duplicate"]),"invalid_count":len(errors),"errors":errors}
            pending_file=pending_dir/f"{token}.json"; pending_file.write_text(json.dumps(payload,ensure_ascii=False),encoding="utf-8")
            try: os.chmod(pending_file,0o600)
            except OSError: pass
            return render_template("import_contacts.html", preview=parsed, preview_token=token, invalid_count=len(errors), errors=errors)
        except (UnicodeDecodeError, csv.Error):
            flash("Could not read the CSV file. Save it as UTF-8 CSV and try again.", "danger"); return render_template("import_contacts.html")
    return render_template("import_contacts.html")

@app.get("/backup/database")
@roles("admin")
def backup_database():
    """Download a consistent SQLite backup; admin-only."""
    backup_dir=Path(BASE)/"backups"; backup_dir.mkdir(parents=True,exist_ok=True)
    fd,temp_name=tempfile.mkstemp(prefix="contacts_backup_",suffix=".db",dir=str(backup_dir)); os.close(fd)
    try:
        source=sqlite3.connect(DB_PATH); target=sqlite3.connect(temp_name)
        try: source.backup(target)
        finally: target.close(); source.close()
        log("DATABASE_BACKUP_CREATED","database",details="SQLite backup downloaded by administrator")
        return send_file(temp_name,as_attachment=True,download_name=f"contacts_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db",mimetype="application/octet-stream",max_age=0)
    except Exception:
        try: os.unlink(temp_name)
        except OSError: pass
        app.logger.exception("Database backup failed"); abort(500)

@app.route("/admin/backup/restore", methods=["GET", "POST"])
@roles("admin")
def restore_database():
    """Admin-only validated SQLite restore with an automatic pre-restore backup."""
    if request.method == "GET":
        return render_template("restore_backup.html")

    uploaded = request.files.get("backup_file")
    if not uploaded or not uploaded.filename:
        flash("Choose a database backup file first.", "danger")
        return render_template("restore_backup.html")
    if not uploaded.filename.lower().endswith((".db", ".sqlite", ".sqlite3")):
        flash("Upload a SQLite backup file ending in .db, .sqlite, or .sqlite3.", "danger")
        return render_template("restore_backup.html")

    db_path = Path(DB_PATH).resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    backup_dir = db_path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    staged_path = None
    try:
        # Bound upload size to 50 MB and stage in the database directory so os.replace is atomic.
        fd, staged_name = tempfile.mkstemp(prefix="restore_staged_", suffix=".db", dir=str(db_path.parent))
        os.close(fd)
        staged_path = Path(staged_name)
        raw = uploaded.stream.read(50 * 1024 * 1024 + 1)
        if len(raw) > 50 * 1024 * 1024:
            flash("Backup file exceeds the 50 MB upload limit.", "danger")
            return render_template("restore_backup.html")
        staged_path.write_bytes(raw)

        # Validate the SQLite file, integrity, and expected application schema before changing anything.
        check = sqlite3.connect(f"file:{staged_path.as_posix()}?mode=ro", uri=True)
        try:
            integrity = check.execute("PRAGMA quick_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise ValueError("Database integrity check failed.")
            tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required = {"users", "contacts", "audit_logs"}
            if not required.issubset(tables):
                raise ValueError("The file is missing required application tables.")
            # Require the core fields needed to authenticate and display existing records.
            # Optional fields introduced in later versions may be added by the app on startup.
            required_columns = {
                "users": {"id", "username", "password_hash", "role"},
                "contacts": {"id", "full_name"},
                "audit_logs": {"id", "action"},
            }
            for table, columns in required_columns.items():
                actual = {r[1] for r in check.execute(f"PRAGMA table_info({table})")}
                if not columns.issubset(actual):
                    raise ValueError(f"The backup's {table} table is missing required columns: {', '.join(sorted(columns - actual))}.")
            if check.execute("SELECT COUNT(*) FROM users").fetchone()[0] < 1:
                raise ValueError("The backup contains no user accounts; restore was cancelled.")
        finally:
            check.close()

        # Make a consistent automatic backup of the current DB before replacing it.
        if db_path.exists():
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pre_restore = backup_dir / f"pre_restore_{timestamp}.db"
            source = sqlite3.connect(str(db_path))
            target = sqlite3.connect(str(pre_restore))
            try:
                source.backup(target)
            finally:
                target.close()
                source.close()
            try:
                os.chmod(pre_restore, 0o600)
            except OSError:
                pass

        # Promote only after validation and a pre-restore backup.
        # On Windows, os.replace can fail if the database file is held open or rename
        # permission is denied. In that case, use SQLite's backup API to write the
        # validated staged database into the existing database file without renaming it.
        try:
            os.replace(staged_path, db_path)
            staged_path = None
        except PermissionError:
            app.logger.warning("os.replace was denied during restore; trying SQLite backup API fallback")
            staged_conn = sqlite3.connect(str(staged_path), timeout=10)
            target_conn = sqlite3.connect(str(db_path), timeout=10)
            try:
                staged_conn.backup(target_conn)
                target_conn.commit()
            finally:
                target_conn.close()
                staged_conn.close()
            try:
                staged_path.unlink(missing_ok=True)
            except OSError:
                app.logger.warning("Could not remove staged restore file: %s", staged_path)
            staged_path = None
        try:
            log("DATABASE_RESTORED", "database", details="Administrator restored a validated SQLite backup; pre-restore backup saved")
        except Exception:
            app.logger.exception("Restore succeeded, but audit event could not be written to restored database")
        session.clear()
        flash("Database restored successfully. For security, you have been signed out. Please sign in using the username and password saved in the restored backup.", "success")
        return redirect(url_for("login"))
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        app.logger.exception("Database restore rejected or failed")
        # Give the administrator a useful reason without exposing filesystem paths.
        flash(f"Restore failed: {exc} The existing database was not replaced.", "danger")
        return render_template("restore_backup.html")
    except Exception as exc:
        app.logger.exception("Unexpected database restore error")
        flash(f"Restore failed because of an unexpected application error ({type(exc).__name__}). The existing database was not replaced.", "danger")
        return render_template("restore_backup.html")
    finally:
        if staged_path is not None:
            try:
                staged_path.unlink(missing_ok=True)
            except OSError:
                pass


@app.get("/export.csv")
@login_required
def export_csv():
    q=request.args.get("q","").strip()[:120]; typ=request.args.get("type","")
    where=[]; params=[]
    if q: where.append("(full_name LIKE ? OR organisation LIKE ? OR email LIKE ? OR phone LIKE ?)"); params += [f"%{q}%"]*4
    if typ in TYPES: where.append("contact_type=?"); params.append(typ)
    clause=(" WHERE "+" AND ".join(where)) if where else ""
    with db() as c:
        rows=c.execute("SELECT contact_type,full_name,organisation,email,phone,notes,created_at,updated_at FROM contacts"+clause+" ORDER BY full_name",params).fetchall()
    s=io.StringIO(); w=csv.writer(s); w.writerow(["Type","Full name","Organisation","Email","Phone","Notes","Created UTC","Updated UTC"])
    w.writerows([tuple(r) for r in rows])
    resp=make_response(s.getvalue()); resp.headers["Content-Type"]="text/csv; charset=utf-8"
    resp.headers["Content-Disposition"]='attachment; filename="contacts_export.csv"'
    log("CONTACTS_EXPORTED","contact",details=f"rows={len(rows)}")
    return resp

@app.route("/admin/users", methods=["GET","POST"])
@roles("admin")
def users_page():
    if request.method=="POST":
        name=request.form.get("username","").strip(); password=request.form.get("password",""); role=request.form.get("role","")
        if not name or len(name)>80 or not name.replace("_","").replace("-","").isalnum(): flash("Use a username with letters, numbers, hyphens or underscores.","danger")
        elif len(password)<12: flash("Password must be at least 12 characters.","danger")
        elif role not in ROLES: flash("Choose a valid role.","danger")
        else:
            try:
                with db() as c:
                    cur=c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(name,generate_password_hash(password),role,now()))
                log("USER_CREATED","user",cur.lastrowid,"role="+role); flash("User created.","success"); return redirect(url_for("users_page"))
            except sqlite3.IntegrityError: flash("Username already exists.","danger")
    with db() as c: rows=c.execute("SELECT id,username,role,active,created_at FROM users ORDER BY username").fetchall()
    return render_template("users.html",users=rows)

@app.post("/admin/users/<int:uid>/toggle")
@roles("admin")
def toggle_user(uid):
    if uid==session["user"]["id"]:
        flash("You cannot deactivate your own account.","danger"); return redirect(url_for("users_page"))
    with db() as c:
        target=c.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
        if not target: abort(404)
        active=0 if target["active"] else 1
        c.execute("UPDATE users SET active=? WHERE id=?",(active,uid))
    log("USER_ACTIVATED" if active else "USER_DEACTIVATED","user",uid)
    return redirect(url_for("users_page"))

@app.get("/audit")
@roles("admin")
def audit_page():
    q = request.args.get("q", "").strip()[:120]
    user_filter = request.args.get("user", "").strip()[:80]
    action_filter = request.args.get("action", "").strip()[:80]
    date_filter = request.args.get("date", "").strip()
    page = max(1, request.args.get("page", 1, type=int) or 1)
    per_page = request.args.get("per_page", 25, type=int) or 25
    if per_page not in (10, 25, 50, 100):
        per_page = 25

    clauses, params = [], []
    if q:
        clauses.append("(username LIKE ? OR action LIKE ? OR entity_type LIKE ? OR details LIKE ?)")
        term = f"%{q}%"
        params.extend([term, term, term, term])
    if user_filter:
        clauses.append("username = ?")
        params.append(user_filter)
    if action_filter:
        clauses.append("action = ?")
        params.append(action_filter)
    if date_filter:
        date_sql = {
            "today": "date(created_at) = date('now','localtime')",
            "7days": "datetime(created_at) >= datetime('now','-7 days')",
            "30days": "datetime(created_at) >= datetime('now','-30 days')",
            "365days": "datetime(created_at) >= datetime('now','-365 days')",
        }.get(date_filter)
        if date_sql:
            clauses.append(date_sql)
    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db() as c:
        total = c.execute("SELECT COUNT(*) FROM audit_logs" + where_sql, params).fetchone()[0]
        rows = c.execute(
            "SELECT * FROM audit_logs" + where_sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per_page, (page - 1) * per_page]
        ).fetchall()
        users = [r[0] for r in c.execute(
            "SELECT DISTINCT username FROM audit_logs WHERE username IS NOT NULL AND username != '' ORDER BY username"
        ).fetchall()]
        actions = [r[0] for r in c.execute(
            "SELECT DISTINCT action FROM audit_logs WHERE action IS NOT NULL AND action != '' ORDER BY action"
        ).fetchall()]
    pages = max(1, (total + per_page - 1) // per_page)
    return render_template("audit.html", logs=rows, q=q, user_filter=user_filter,
        action_filter=action_filter, date_filter=date_filter, users=users,
        actions=actions, page=page, pages=pages, per_page=per_page, total=total)

@app.get("/audit/export.csv")
@roles("admin")
def audit_export_csv():
    q = request.args.get("q", "").strip()[:120]
    user_filter = request.args.get("user", "").strip()[:80]
    action_filter = request.args.get("action", "").strip()[:80]
    date_filter = request.args.get("date", "").strip()
    clauses, params = [], []
    if q:
        clauses.append("(username LIKE ? OR action LIKE ? OR entity_type LIKE ? OR details LIKE ?)")
        term = f"%{q}%"; params.extend([term, term, term, term])
    if user_filter:
        clauses.append("username = ?"); params.append(user_filter)
    if action_filter:
        clauses.append("action = ?"); params.append(action_filter)
    if date_filter:
        date_sql = {"today":"date(created_at) = date('now','localtime')",
                    "7days":"datetime(created_at) >= datetime('now','-7 days')",
                    "30days":"datetime(created_at) >= datetime('now','-30 days')",
                    "365days":"datetime(created_at) >= datetime('now','-365 days')"}.get(date_filter)
        if date_sql: clauses.append(date_sql)
    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db() as c:
        rows = c.execute("SELECT * FROM audit_logs" + where_sql + " ORDER BY id DESC", params).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Timestamp", "User", "Action", "Entity type", "Entity ID", "Details"])
    for r in rows:
        writer.writerow([r["id"], r["created_at"], r["username"], r["action"], r["entity_type"], r["entity_id"], r["details"]])
    response = make_response("\\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="user_actions_log.csv"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message="The request could not be validated. Refresh the page and try again."), 400

@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You do not have permission to access this page."),403
@app.errorhandler(404)
def missing(e): return render_template("error.html",code=404,message="The requested page or record was not found."),404

@app.cli.command("init-db")
def init_command():
    init_db()
    with db() as c: count=c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count:
        print("Database ready; existing user accounts found."); return
    name=os.environ.get("BOOTSTRAP_ADMIN_USER","admin")
    password=os.environ.get("BOOTSTRAP_ADMIN_PASSWORD","")
    if len(password)<12:
        print("Database created. Set BOOTSTRAP_ADMIN_PASSWORD (12+ characters), then run: flask --app app bootstrap-admin"); return
    with db() as c: c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(name,generate_password_hash(password),"admin",now()))
    print("Database ready and first administrator created.")

@app.cli.command("bootstrap-admin")
def bootstrap_admin():
    init_db()
    with db() as c:
        if c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            print("Refusing to create another bootstrap administrator."); return
        name=os.environ.get("BOOTSTRAP_ADMIN_USER","admin"); password=os.environ.get("BOOTSTRAP_ADMIN_PASSWORD","")
        if len(password)<12: print("Set BOOTSTRAP_ADMIN_PASSWORD to at least 12 characters."); return
        c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(name,generate_password_hash(password),"admin",now()))
    print("First administrator created.")


def initialize_database_on_startup():
    """Initialise database tables when the application starts."""
    init_db()

    with db() as c:
        user_count = c.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if user_count == 0:
            username = os.environ.get(
                "BOOTSTRAP_ADMIN_USER", "admin"
            ).strip()

            password = os.environ.get(
                "BOOTSTRAP_ADMIN_PASSWORD", ""
            )

            if not username or len(username) > 80:
                app.logger.error("Invalid bootstrap administrator username.")
                return

            if len(password) < 12:
                app.logger.warning(
                    "Database created, but administrator not created. "
                    "Set BOOTSTRAP_ADMIN_PASSWORD to at least 12 characters."
                )
                return

            c.execute(
                """
                INSERT OR IGNORE INTO users
                (username, password_hash, role, created_at)
                VALUES (?, ?, 'admin', ?)
                """,
                (username, generate_password_hash(password), now())
            )

            app.logger.info("Database initialisation completed.")


# Automatically initialise database when Gunicorn imports app.py.
initialize_database_on_startup()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
