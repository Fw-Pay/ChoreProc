from pathlib import Path

from flask import Flask, jsonify

from db import init_db

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

# Flask serves the frontend files and the JSON API from the same address,
# so the browser pages can call /api/... without extra setup.
app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")


@app.route("/")
def index():
    return app.send_static_file("index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


# TODO (task T5): add the chore API routes here, for example
#   POST /api/households                      create a household
#   POST /api/households/<id>/members         add a member
#   POST /api/households/<id>/chores          add a chore
#   GET  /api/households/<id>/chores/today    list today's chores
#   POST /api/chores/<id>/done                mark a chore done


if __name__ == "__main__":
    init_db()
    app.run(debug=True)   # debug mode is for local use only, never in the cloud
