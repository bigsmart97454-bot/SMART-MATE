from functools import wraps
import secrets
import sqlite3

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, abort
)
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db, init_db

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-to-a-long-random-secret-before-deployment"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

init_db()


@app.before_request
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)


@app.context_processor
def inject_csrf():
    return {"csrf_token": session.get("csrf_token", "")}


def verify_csrf():
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("csrf_token"):
        abort(400, "Invalid form token. Refresh the page and try again.")


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        verify_csrf()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        student_number = request.form.get("student_number", "").strip().upper()
        department = request.form.get("department", "").strip()
        course = request.form.get("course", "").strip()
        level = request.form.get("level", "").strip()
        phone = request.form.get("phone", "").strip()

        if not all([full_name, email, password, student_number, department, course, level]):
            flash("Please complete all required fields.", "danger")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return render_template("register.html")

        try:
            with get_db() as db:
                cur = db.execute(
                    """INSERT INTO users (full_name, email, password_hash, role)
                       VALUES (?, ?, ?, 'student')""",
                    (full_name, email, generate_password_hash(password))
                )
                db.execute(
                    """INSERT INTO students
                       (user_id, student_number, department, course, level, phone)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (cur.lastrowid, student_number, department, course, level, phone)
                )
            flash("Your student account has been created. You can now log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That email address or student number is already registered.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        verify_csrf()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")

        if role not in ("admin", "student"):
            flash("Please select a valid account type.", "danger")
            return redirect(url_for("login"))

        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()

        if (user and user["role"] == role
                and check_password_hash(user["password_hash"], password)):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_hex(32)

            return redirect(url_for("dashboard"))

        flash("Invalid email, password or account type.", "danger")

    selected_role = request.args.get("role", "student")

    if selected_role not in ("admin", "student"):
        selected_role = "student"

    return render_template(
        "login.html",
        selected_role=selected_role
    )

@app.route("/logout", methods=["POST"])
@login_required()
def logout():
    verify_csrf()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required()
def dashboard():
    with get_db() as db:
        if session["role"] == "admin":
            total_students = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
            total_results = db.execute("SELECT COUNT(*) FROM results").fetchone()[0]
            recent = db.execute("""
                SELECT s.student_number, u.full_name, s.department, s.course
                FROM students s JOIN users u ON u.id = s.user_id
                ORDER BY s.id DESC LIMIT 5
            """).fetchall()
            return render_template(
                "dashboard.html", total_students=total_students,
                total_results=total_results, recent=recent
            )

        student = db.execute("""
            SELECT s.*, u.full_name, u.email
            FROM students s JOIN users u ON u.id = s.user_id
            WHERE s.user_id = ?
        """, (session["user_id"],)).fetchone()
        results = db.execute(
            "SELECT * FROM results WHERE student_id = ? ORDER BY id DESC",
            (student["id"],)
        ).fetchall()
        return render_template("dashboard.html", student=student, results=results)


@app.route("/students")
@login_required("admin")
def students():
    search = request.args.get("q", "").strip()
    with get_db() as db:
        rows = db.execute("""
            SELECT s.*, u.full_name, u.email
            FROM students s JOIN users u ON u.id = s.user_id
            WHERE u.full_name LIKE ? OR s.student_number LIKE ?
               OR s.department LIKE ? OR s.course LIKE ?
            ORDER BY s.id DESC
        """, tuple([f"%{search}%"] * 4)).fetchall()
    return render_template("students.html", students=rows, search=search)


@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@login_required("admin")
def edit_student(student_id):
    with get_db() as db:
        student = db.execute("""
            SELECT s.*, u.full_name, u.email
            FROM students s JOIN users u ON u.id = s.user_id
            WHERE s.id = ?
        """, (student_id,)).fetchone()
        if student is None:
            abort(404)

        if request.method == "POST":
            verify_csrf()
            values = (
                request.form.get("full_name", "").strip(),
                request.form.get("email", "").strip().lower(),
                request.form.get("student_number", "").strip().upper(),
                request.form.get("department", "").strip(),
                request.form.get("course", "").strip(),
                request.form.get("level", "").strip(),
                request.form.get("phone", "").strip(),
            )
            if not all(values[:6]):
                flash("Complete all required fields.", "danger")
            else:
                try:
                    db.execute("UPDATE users SET full_name=?, email=? WHERE id=?",
                               (values[0], values[1], student["user_id"]))
                    db.execute("""UPDATE students SET student_number=?, department=?,
                               course=?, level=?, phone=? WHERE id=?""",
                               (values[2], values[3], values[4], values[5], values[6], student_id))
                    flash("Student record updated.", "success")
                    return redirect(url_for("students"))
                except sqlite3.IntegrityError:
                    flash("Email or student number is already in use.", "danger")

    return render_template("student_form.html", student=student, editing=True)


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required("admin")
def delete_student(student_id):
    verify_csrf()
    with get_db() as db:
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
    flash("Student record deleted.", "success")
    return redirect(url_for("students"))


@app.route("/results")
@login_required()
def results():
    with get_db() as db:
        if session["role"] == "admin":
            rows = db.execute("""
                SELECT r.*, s.student_number, u.full_name
                FROM results r
                JOIN students s ON s.id = r.student_id
                JOIN users u ON u.id = s.user_id
                ORDER BY r.id DESC
            """).fetchall()
        else:
            rows = db.execute("""
                SELECT r.*, s.student_number, u.full_name
                FROM results r
                JOIN students s ON s.id = r.student_id
                JOIN users u ON u.id = s.user_id
                WHERE s.user_id = ? ORDER BY r.id DESC
            """, (session["user_id"],)).fetchall()
    return render_template("results.html", results=rows)


@app.route("/results/add", methods=["GET", "POST"])
@login_required("admin")
def add_result():
    with get_db() as db:
        student_rows = db.execute("""
            SELECT s.id, s.student_number, u.full_name
            FROM students s JOIN users u ON u.id = s.user_id
            ORDER BY u.full_name
        """).fetchall()

        if request.method == "POST":
            verify_csrf()
            try:
                student_id = int(request.form["student_id"])
                score = float(request.form["score"])
                course_code = request.form["course_code"].strip()
                course_title = request.form["course_title"].strip()
                semester = request.form["semester"].strip()
                if not 0 <= score <= 100 or not all([course_code, course_title, semester]):
                    raise ValueError
                db.execute("""INSERT INTO results
                    (student_id, course_code, course_title, score, semester)
                    VALUES (?, ?, ?, ?, ?)""",
                    (student_id, course_code, course_title, score, semester))
                flash("Academic result saved.", "success")
                return redirect(url_for("results"))
            except (ValueError, KeyError, sqlite3.IntegrityError):
                flash("Check the form fields. Score must be between 0 and 100.", "danger")

    return render_template("result_form.html", students=student_rows)


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="The page or record could not be found."), 404


if __name__ == "__main__":
    app.run(debug=True)
