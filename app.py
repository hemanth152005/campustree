import csv
import io
import os
import sqlite3
import uuid
import hashlib
import hmac
import re
from datetime import date
from functools import wraps

from flask import (Flask, render_template, request, jsonify, session,
                   redirect, url_for, Response)

app = Flask(__name__)
app.secret_key = os.environ.get("TREE_SECRET", "change-this-to-any-long-random-text")

ADMIN_USER = os.environ.get("TREE_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("TREE_ADMIN_PASS", "admin123")   # change before the review
UPLOAD_DIR = os.path.join(app.root_path, "static", "uploads")
DB_PATH = os.path.join(app.root_path, "trees.db")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


with get_db() as conn:
    conn.execute("""CREATE TABLE IF NOT EXISTS trees (
        id TEXT PRIMARY KEY,
        species TEXT,
        height REAL,
        age INTEGER,
        health TEXT,
        latitude REAL,
        longitude REAL,
        photo TEXT,
        remarks TEXT,
        last_inspected TEXT
    )""")
    conn.execute("CREATE TABLE IF NOT EXISTS students (email TEXT PRIMARY KEY, name TEXT NOT NULL, password_hash TEXT NOT NULL)")


def password_hash(password):
    salt = uuid.uuid4().hex
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200000).hex()


def password_matches(password, stored):
    try:
        salt, digest = stored.split("$", 1)
        return hmac.compare_digest(digest, hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200000).hex())
    except (ValueError, AttributeError):
        return False


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify(error="Please log in as admin first"), 401
        return f(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    return render_template("index.html", is_admin=session.get("role") == "admin", role=session.get("role"))


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", is_admin=session.get("role") == "admin")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        action = request.form.get("action", "login")
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if action == "register":
            name = request.form.get("name", "").strip()
            if not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                error = "Enter your name and a valid email address."
            elif len(password) < 8:
                error = "Password must be at least 8 characters."
            else:
                try:
                    with get_db() as conn:
                        conn.execute("INSERT INTO students(email,name,password_hash) VALUES(?,?,?)", (email, name, password_hash(password)))
                    session["role"] = "student"
                    session["student_email"] = email
                    return redirect(url_for("home"))
                except sqlite3.IntegrityError:
                    error = "That email already has an account. Please log in."
        elif (request.form.get("username") == ADMIN_USER
                and password == ADMIN_PASS):
            session["role"] = "admin"
            return redirect(url_for("home"))
        else:
            with get_db() as conn:
                student = conn.execute("SELECT * FROM students WHERE email=?", (email,)).fetchone()
            if student and password_matches(password, student["password_hash"]):
                session["role"] = "student"
                session["student_email"] = email
                return redirect(url_for("home"))
            error = error or "Email or password is incorrect."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("role", None)
    session.pop("student_email", None)
    return redirect(url_for("home"))


@app.route("/api/trees")
def get_trees():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM trees ORDER BY id").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/trees", methods=["POST"])
@admin_required
def save_tree():
    """Adds a new tree, or updates it if the ID already exists (edit)."""
    f = request.form
    tree_id = f.get("id", "").strip()
    if not tree_id or not f.get("latitude") or not f.get("longitude"):
        return jsonify(error="ID, latitude and longitude are required"), 400
    try:
        lat = float(f["latitude"])
        lon = float(f["longitude"])
        height = float(f["height"]) if f.get("height") else None
        age = int(f["age"]) if f.get("age") else None
    except ValueError:
        return jsonify(error="Numbers are not valid"), 400
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return jsonify(error="Latitude/longitude out of range"), 400
    health = f.get("health", "Healthy")
    if health not in ("Healthy", "Moderate", "Unhealthy"):
        return jsonify(error="Invalid health status"), 400

    photo = None
    file = request.files.get("photo")
    if file and file.filename:
        ext = file.filename.rsplit(".", 1)[-1].lower()
        if ext not in ("jpg", "jpeg", "png"):
            return jsonify(error="Photo must be jpg or png"), 400
        photo = uuid.uuid4().hex + "." + ext
        file.save(os.path.join(UPLOAD_DIR, photo))

    with get_db() as conn:
        conn.execute("""
            INSERT INTO trees (id, species, height, age, health, latitude,
                               longitude, photo, remarks, last_inspected)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                species=excluded.species, height=excluded.height,
                age=excluded.age, health=excluded.health,
                latitude=excluded.latitude, longitude=excluded.longitude,
                photo=COALESCE(excluded.photo, trees.photo),
                remarks=excluded.remarks,
                last_inspected=excluded.last_inspected
        """, (tree_id, f.get("species", "").strip(), height, age, health,
              lat, lon, photo, f.get("remarks", "").strip(),
              date.today().isoformat()))
    return jsonify(ok=True)


@app.route("/api/trees/<tree_id>", methods=["DELETE"])
@admin_required
def delete_tree(tree_id):
    with get_db() as conn:
        row = conn.execute("SELECT photo FROM trees WHERE id=?", (tree_id,)).fetchone()
        conn.execute("DELETE FROM trees WHERE id=?", (tree_id,))
    if row and row["photo"]:
        try:
            os.remove(os.path.join(UPLOAD_DIR, row["photo"]))
        except OSError:
            pass
    return jsonify(ok=True)


@app.route("/api/stats")
def stats():
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM trees").fetchone()[0]
        by_health = {r[0]: r[1] for r in conn.execute(
            "SELECT health, COUNT(*) FROM trees GROUP BY health")}
        species = [{"name": r[0], "count": r[1]} for r in conn.execute(
            "SELECT species, COUNT(*) c FROM trees WHERE species<>'' "
            "GROUP BY species ORDER BY c DESC LIMIT 8")]
        attention = [dict(r) for r in conn.execute(
            "SELECT id, species, health, remarks, last_inspected FROM trees "
            "WHERE health IN ('Unhealthy','Moderate') "
            "ORDER BY health DESC, id")]
        avg_h = conn.execute("SELECT AVG(height) FROM trees").fetchone()[0]
    return jsonify(total=total,
                   healthy=by_health.get("Healthy", 0),
                   moderate=by_health.get("Moderate", 0),
                   unhealthy=by_health.get("Unhealthy", 0),
                   avg_height=round(avg_h, 1) if avg_h else None,
                   species=species, attention=attention)


@app.route("/export.csv")
def export_csv():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, species, height, age, health, latitude, longitude, "
            "remarks, last_inspected FROM trees ORDER BY id").fetchall()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Tree ID", "Species", "Height (m)", "Age", "Health",
                "Latitude", "Longitude", "Remarks", "Last inspected"])
    for r in rows:
        w.writerow(list(r))
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=campus_trees.csv"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
