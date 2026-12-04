import os
import secrets
import sqlite3
from datetime import date
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
DB_PATH = os.path.join(os.path.dirname(__file__), "expenses.db")
CATEGORIES = ["Food", "Travel", "Bills", "Shopping", "Health", "Other"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    amount REAL NOT NULL CHECK (amount > 0),
    category TEXT NOT NULL,
    spent_on TEXT NOT NULL,          -- YYYY-MM-DD
    note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_expenses_user_date ON expenses(user_id, spent_on);
"""


# ---------- database helpers ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.executescript(SCHEMA)


# ---------- security: CSRF token + login guard ----------
@app.before_request
def check_csrf():
    if request.method == "POST":
        if request.form.get("csrf") != session.get("csrf"):
            abort(400, "Invalid or missing form token.")


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf": session["csrf"], "categories": CATEGORIES,
            "username": session.get("username")}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def parse_expense_form():
    """Validate the add/edit form. Returns (data, error)."""
    try:
        amount = round(float(request.form.get("amount", "")), 2)
    except ValueError:
        return None, "Enter the amount as a number."
    if amount <= 0:
        return None, "Amount must be greater than zero."
    category = request.form.get("category", "")
    if category not in CATEGORIES:
        return None, "Choose a category from the list."
    try:
        spent_on = date.fromisoformat(request.form.get("spent_on", "")).isoformat()
    except ValueError:
        return None, "Enter a valid date."
    note = request.form.get("note", "").strip()[:120]
    return (amount, category, spent_on, note), None


# ---------- auth ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3:
            flash("Username needs at least 3 characters.")
        elif len(password) < 6:
            flash("Password needs at least 6 characters.")
        else:
            try:
                db = get_db()
                db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                           (username, generate_password_hash(password)))
                db.commit()
                flash("Account created. Log in to start tracking.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is taken. Try another.")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = get_db().execute("SELECT * FROM users WHERE username = ?",
                               (request.form.get("username", "").strip(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user_id"], session["username"] = row["id"], row["username"]
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- expenses ----------
@app.route("/")
@login_required
def dashboard():
    month = request.args.get("month") or date.today().strftime("%Y-%m")
    uid, db = session["user_id"], get_db()

    expenses = db.execute(
        "SELECT * FROM expenses WHERE user_id = ? AND substr(spent_on,1,7) = ? "
        "ORDER BY spent_on DESC, id DESC", (uid, month)).fetchall()
    by_category = db.execute(
        "SELECT category, SUM(amount) AS total FROM expenses "
        "WHERE user_id = ? AND substr(spent_on,1,7) = ? GROUP BY category "
        "ORDER BY total DESC", (uid, month)).fetchall()
    trend = db.execute(
        "SELECT substr(spent_on,1,7) AS m, SUM(amount) AS total FROM expenses "
        "WHERE user_id = ? GROUP BY m ORDER BY m DESC LIMIT 6", (uid,)).fetchall()[::-1]

    return render_template(
        "dashboard.html", month=month, expenses=expenses,
        month_total=sum(r["total"] for r in by_category),
        cat_labels=[r["category"] for r in by_category],
        cat_values=[round(r["total"], 2) for r in by_category],
        trend_labels=[r["m"] for r in trend],
        trend_values=[round(r["total"], 2) for r in trend],
        today=date.today().isoformat())


@app.route("/add", methods=["POST"])
@login_required
def add():
    data, error = parse_expense_form()
    if error:
        flash(error)
    else:
        db = get_db()
        db.execute("INSERT INTO expenses (user_id, amount, category, spent_on, note) "
                   "VALUES (?, ?, ?, ?, ?)", (session["user_id"], *data))
        db.commit()
        return redirect(url_for("dashboard", month=data[2][:7]))
    return redirect(url_for("dashboard"))


@app.route("/edit/<int:expense_id>", methods=["GET", "POST"])
@login_required
def edit(expense_id):
    db = get_db()
    row = db.execute("SELECT * FROM expenses WHERE id = ? AND user_id = ?",
                     (expense_id, session["user_id"])).fetchone()
    if row is None:
        abort(404)
    if request.method == "POST":
        data, error = parse_expense_form()
        if error:
            flash(error)
        else:
            db.execute("UPDATE expenses SET amount=?, category=?, spent_on=?, note=? "
                       "WHERE id=? AND user_id=?", (*data, expense_id, session["user_id"]))
            db.commit()
            return redirect(url_for("dashboard", month=data[2][:7]))
    return render_template("edit.html", e=row)


@app.route("/delete/<int:expense_id>", methods=["POST"])
@login_required
def delete(expense_id):
    db = get_db()
    db.execute("DELETE FROM expenses WHERE id = ? AND user_id = ?",
               (expense_id, session["user_id"]))
    db.commit()
    return redirect(request.referrer or url_for("dashboard"))


init_db()

if __name__ == "__main__":
    app.run(debug=True)
