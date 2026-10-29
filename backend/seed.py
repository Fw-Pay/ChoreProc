"""Fill the local database with demo data: python backend/seed.py"""
from datetime import date, timedelta

from db import DB_PATH, get_db, init_db

if DB_PATH.exists():
    DB_PATH.unlink()          # start fresh each time
init_db()

today = date.today().isoformat()
tomorrow = (date.today() + timedelta(days=1)).isoformat()

with get_db() as conn:
    users = [("Alex Owner", "alex@example.com"), ("Sam Member", "sam@example.com"),
             ("Jordan Roommate", "jordan@example.com")]
    conn.executemany("INSERT INTO users (name, email) VALUES (?, ?)", users)
    conn.execute("INSERT INTO households (name, type, created_by) VALUES ('Maple Street House', 'house', 1)")
    conn.execute("INSERT INTO households (name, type, created_by) VALUES ('Unit 4B', 'apartment', 3)")
    conn.executemany("INSERT INTO memberships (user_id, household_id, role) VALUES (?, ?, ?)",
                     [(1, 1, "owner"), (2, 1, "member"), (3, 2, "owner")])
    conn.executemany(
        "INSERT INTO chores (household_id, assigned_to, title, instructions, due_date) VALUES (?, ?, ?, ?, ?)",
        [(1, 2, "Take out trash", "Kitchen and bathroom bins. Recycling goes in the blue can.", today),
         (1, 2, "Load dishwasher", "Run it on the normal cycle when full.", today),
         (1, 1, "Vacuum living room", None, tomorrow),
         (2, 3, "Clean bathroom", "Sink, mirror, and tub.", today)])

print("Demo data loaded. Act as Alex (owner) or Sam (member) in Maple Street House.")
