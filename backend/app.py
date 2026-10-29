import re
from datetime import date, timedelta
from pathlib import Path

from flask import Flask, jsonify, request

from db import get_db, init_db

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

# Flask serves the frontend files and the JSON API from the same address,
# so the browser pages can call /api/... without extra setup.
app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class BadRequest(Exception):
    pass


@app.errorhandler(BadRequest)
def bad_request(err):
    return jsonify({"error": str(err)}), 400


@app.errorhandler(404)
def not_found(err):
    return jsonify({"error": "Not found"}), 404


# ---------- input validation (threat T05) ----------

def text_field(data, name, max_len, required=True):
    value = data.get(name)
    if value is None or (isinstance(value, str) and value.strip() == ""):
        if required:
            raise BadRequest(f"'{name}' is required")
        return None
    if not isinstance(value, str):
        raise BadRequest(f"'{name}' must be text")
    value = value.strip()
    if len(value) > max_len:
        raise BadRequest(f"'{name}' must be {max_len} characters or fewer")
    return value


def date_field(value):
    if not value or not DATE_RE.match(value):
        raise BadRequest("Dates must use the format YYYY-MM-DD")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise BadRequest("Invalid date")
    return value


def current_user_id():
    # Phase 1: the page says who is acting through this header.
    # This is NOT secure (threat T09, spoofing). Phase 2 replaces it with a Cognito login token.
    raw = request.headers.get("X-User-Id", "")
    if not raw.isdigit():
        raise BadRequest("Choose who you are acting as first")
    return int(raw)


def rows(cursor):
    return [dict(r) for r in cursor.fetchall()]


# ---------- pages ----------

@app.route("/")
def index():
    return app.send_static_file("index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


# ---------- users ----------
# All queries use "?" placeholders, never string building (threat T14, SQL injection).

@app.get("/api/users")
def list_users():
    with get_db() as conn:
        return jsonify(rows(conn.execute("SELECT id, name FROM users ORDER BY name")))


@app.post("/api/users")
def create_user():
    data = request.get_json(silent=True) or {}
    name = text_field(data, "name", 50)
    email = text_field(data, "email", 100).lower()
    if not EMAIL_RE.match(email):
        raise BadRequest("Enter a valid email address")
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            raise BadRequest("That email is already registered")
        cur = conn.execute("INSERT INTO users (name, email) VALUES (?, ?)", (name, email))
        return jsonify({"id": cur.lastrowid, "name": name}), 201


# ---------- households ----------

@app.get("/api/my/households")
def my_households():
    uid = current_user_id()
    with get_db() as conn:
        return jsonify(rows(conn.execute(
            """SELECT h.id, h.name, h.type, m.role
               FROM households h JOIN memberships m ON m.household_id = h.id
               WHERE m.user_id = ? ORDER BY h.name""", (uid,))))


@app.post("/api/households")
def create_household():
    uid = current_user_id()
    data = request.get_json(silent=True) or {}
    name = text_field(data, "name", 60)
    htype = text_field(data, "type", 20)
    if htype not in ("house", "apartment"):
        raise BadRequest("Type must be 'house' or 'apartment'")
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO households (name, type, created_by) VALUES (?, ?, ?)", (name, htype, uid))
        hid = cur.lastrowid
        # whoever creates a household becomes its owner
        conn.execute(
            "INSERT INTO memberships (user_id, household_id, role) VALUES (?, ?, 'owner')", (uid, hid))
        return jsonify({"id": hid, "name": name, "type": htype, "role": "owner"}), 201


@app.get("/api/households/<int:hid>/members")
def list_members(hid):
    # TODO Phase 3 (T08): check the current user belongs to this household
    with get_db() as conn:
        return jsonify(rows(conn.execute(
            """SELECT u.id, u.name, m.role
               FROM memberships m JOIN users u ON u.id = m.user_id
               WHERE m.household_id = ? ORDER BY m.role DESC, u.name""", (hid,))))


@app.post("/api/households/<int:hid>/members")
def add_member(hid):
    # TODO Phase 3 (T12): only an owner of this household may add members
    data = request.get_json(silent=True) or {}
    email = text_field(data, "email", 100).lower()
    role = text_field(data, "role", 10, required=False) or "member"
    if role not in ("owner", "member"):
        raise BadRequest("Role must be 'owner' or 'member'")
    with get_db() as conn:
        user = conn.execute("SELECT id, name FROM users WHERE email = ?", (email,)).fetchone()
        if not user:
            raise BadRequest("No user has that email. They need to create an account first.")
        if conn.execute("SELECT 1 FROM memberships WHERE user_id = ? AND household_id = ?",
                        (user["id"], hid)).fetchone():
            raise BadRequest(f"{user['name']} is already in this household")
        conn.execute("INSERT INTO memberships (user_id, household_id, role) VALUES (?, ?, ?)",
                     (user["id"], hid, role))
        return jsonify({"id": user["id"], "name": user["name"], "role": role}), 201


# ---------- chores ----------

@app.get("/api/households/<int:hid>/chores")
def list_chores(hid):
    # TODO Phase 3 (T08): check the current user belongs to this household
    day = request.args.get("date") or date.today().isoformat()
    day = date_field(day)
    with get_db() as conn:
        return jsonify(rows(conn.execute(
            """SELECT c.id, c.title, c.instructions, c.due_date, c.status,
                      c.assigned_to, u.name AS assigned_name
               FROM chores c LEFT JOIN users u ON u.id = c.assigned_to
               WHERE c.household_id = ? AND c.due_date = ?
               ORDER BY c.status DESC, c.title""", (hid, day))))


@app.post("/api/households/<int:hid>/chores")
def add_chore(hid):
    # TODO Phase 3 (T12): only an owner of this household may add chores
    data = request.get_json(silent=True) or {}
    title = text_field(data, "title", 80)
    instructions = text_field(data, "instructions", 1000, required=False)
    due = date_field(data.get("due_date") or date.today().isoformat())
    assigned = data.get("assigned_to")
    with get_db() as conn:
        if assigned is not None:
            if not conn.execute("SELECT 1 FROM memberships WHERE user_id = ? AND household_id = ?",
                                (assigned, hid)).fetchone():
                raise BadRequest("A chore can only be assigned to a member of this household")
        cur = conn.execute(
            """INSERT INTO chores (household_id, assigned_to, title, instructions, due_date)
               VALUES (?, ?, ?, ?, ?)""", (hid, assigned, title, instructions, due))
        return jsonify({"id": cur.lastrowid}), 201


@app.post("/api/chores/<int:cid>/done")
def mark_done(cid):
    # TODO Phase 3 (T06): only the assigned member (or an owner) may mark this chore done
    with get_db() as conn:
        cur = conn.execute("UPDATE chores SET status = 'done' WHERE id = ?", (cid,))
        if cur.rowcount == 0:
            return jsonify({"error": "Chore not found"}), 404
        return jsonify({"id": cid, "status": "done"})


if __name__ == "__main__":
    init_db()
    app.run(debug=True)   # debug mode is for local use only, never in the cloud (threat T13)
