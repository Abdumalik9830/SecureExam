
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime
import os
import time
import hmac

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "secure-exam-development-key"
)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secure_exam.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# =========================
# DATABASE MODELS
# =========================

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default="student")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class SecurityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100))
    action = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Question(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    question = db.Column(db.Text, nullable=False)
    option_a = db.Column(db.String(255), nullable=False)
    option_b = db.Column(db.String(255), nullable=False)
    option_c = db.Column(db.String(255), nullable=False)
    option_d = db.Column(db.String(255), nullable=False)
    correct_answer = db.Column(db.String(1), nullable=False)


class ExamResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    total_questions = db.Column(db.Integer, nullable=False)
    correct_answers = db.Column(db.Integer, nullable=False)
    score = db.Column(db.Float, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


# =========================
# SECURITY FUNCTIONS
# =========================

def log_action(username, action):
    log = SecurityLog(
        username=username,
        action=action
    )
    db.session.add(log)
    db.session.commit()


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Avval tizimga kiring!", "error")
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


def role_required(required_role):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Avval tizimga kiring!", "error")
                return redirect(url_for("login"))

            if session.get("role") != required_role:
                flash("Sizda ushbu sahifaga kirish huquqi yo‘q!", "error")
                return redirect(url_for("dashboard"))

            return func(*args, **kwargs)
        return wrapper
    return decorator


# =========================
# HOME PAGE
# =========================

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return render_template("index.html")


# =========================
# REGISTER
# =========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Login kamida 3 ta belgidan iborat bo‘lsin!", "error")
            return redirect(url_for("register"))

        if len(password) < 12:
            flash("Parol kamida 12 ta belgidan iborat bo‘lishi kerak!", "error")
            return redirect(url_for("register"))

        existing_user = User.query.filter_by(
            username=username
        ).first()

        if existing_user:
            flash("Bu login allaqachon mavjud!", "error")
            return redirect(url_for("register"))

        new_user = User(
            username=username,
            password=generate_password_hash(password),
            role="student"
        )

        db.session.add(new_user)
        db.session.commit()

        log_action(username, "Yangi foydalanuvchi ro‘yxatdan o‘tdi")

        flash("Ro‘yxatdan muvaffaqiyatli o‘tdingiz. Tizimga kiring!", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# =========================
# LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(
            username=username
        ).first()

        if user and check_password_hash(user.password, password):

            session.clear()
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            session["exam_started"] = None

            log_action(username, "Tizimga muvaffaqiyatli kirdi")

            flash("Tizimga muvaffaqiyatli kirdingiz!", "success")

            return redirect(url_for("dashboard"))

        log_action(username, "Noto‘g‘ri login yoki parol bilan kirishga urinish")

        flash("Login yoki parol noto‘g‘ri!", "error")

    return render_template("login.html")


# =========================
# ONE-TIME ADMIN SETUP
# =========================

@app.route("/setup-admin", methods=["GET", "POST"])
def setup_admin():

    # Ushbu maxsus kalit Render Environment bo‘limida saqlanadi.
    setup_token = os.environ.get("SETUP_TOKEN", "")

    if not setup_token:
        return "Admin yaratish sozlanmagan.", 403

    # Birinchi admin yaratilgach, bu sahifa yopiladi.
    existing_admin = User.query.filter_by(role="admin").first()

    if existing_admin:
        return "Admin hisobi allaqachon mavjud. Bu sahifa yopilgan.", 403

    if request.method == "POST":

        submitted_token = request.form.get("setup_token", "")

        if not hmac.compare_digest(submitted_token, setup_token):
            flash("Maxfiy kalit noto‘g‘ri!", "error")
            return redirect(url_for("setup_admin"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Login kamida 3 ta belgidan iborat bo‘lsin!", "error")
            return redirect(url_for("setup_admin"))

        if len(password) < 12:
            flash("Parol kamida 12 ta belgidan iborat bo‘lsin!", "error")
            return redirect(url_for("setup_admin"))

        user = User.query.filter_by(username=username).first()

        if user:
            # Mavjud student hisobini admin hisobiga o'tkazish.
            user.password = generate_password_hash(password)
            user.role = "admin"
        else:
            user = User(
                username=username,
                password=generate_password_hash(password),
                role="admin"
            )
            db.session.add(user)

        db.session.commit()

        log_action(username, "Admin hisobi yaratildi yoki admin roliga o'tkazildi")

        flash("Admin hisobi muvaffaqiyatli yaratildi!", "success")
        return redirect(url_for("login"))

    return render_template("setup_admin.html")


# =========================
# DASHBOARD
# =========================

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


# =========================
# ADMIN PANEL
# =========================

@app.route("/admin")
@role_required("admin")
def admin():

    users = User.query.order_by(User.id.desc()).all()

    logs = SecurityLog.query.order_by(
        SecurityLog.created_at.desc()
    ).limit(100).all()

    results = ExamResult.query.order_by(
        ExamResult.created_at.desc()
    ).all()

    return render_template(
        "admin.html",
        users=users,
        logs=logs,
        results=results
    )


# =========================
# ADD QUESTION
# =========================

@app.route("/add_question", methods=["GET", "POST"])
@role_required("admin")
def add_question():

    if request.method == "POST":

        question_text = request.form.get("question", "").strip()
        option_a = request.form.get("option_a", "").strip()
        option_b = request.form.get("option_b", "").strip()
        option_c = request.form.get("option_c", "").strip()
        option_d = request.form.get("option_d", "").strip()
        correct_answer = request.form.get(
            "correct_answer", ""
        ).strip().upper()

        if not all([
            question_text, option_a, option_b,
            option_c, option_d
        ]) or correct_answer not in ["A", "B", "C", "D"]:

            flash("Barcha maydonlarni to‘g‘ri to‘ldiring!", "error")
            return redirect(url_for("add_question"))

        new_question = Question(
            question=question_text,
            option_a=option_a,
            option_b=option_b,
            option_c=option_c,
            option_d=option_d,
            correct_answer=correct_answer
        )

        db.session.add(new_question)
        db.session.commit()

        log_action(
            session.get("username"),
            "Yangi imtihon savoli qo‘shildi"
        )

        flash("Savol muvaffaqiyatli qo‘shildi!", "success")
        return redirect(url_for("admin"))

    return render_template("add_question.html")


# =========================
# EXAM PAGE
# =========================

@app.route("/exam")
@role_required("student")
def exam():

    questions = Question.query.order_by(Question.id.asc()).all()

    if not questions:
        flash("Imtihon uchun hali savollar qo‘shilmagan!", "error")
        return redirect(url_for("dashboard"))

    session["exam_started"] = time.time()

    return render_template(
        "exam.html",
        questions=questions
    )


# =========================
# SUBMIT EXAM
# =========================

@app.route("/submit_exam", methods=["POST"])
@role_required("student")
def submit_exam():

    started_at = session.get("exam_started")

    if not started_at:
        flash("Imtihon boshlanmagan yoki muddati tugagan!", "error")
        return redirect(url_for("dashboard"))

    elapsed_time = time.time() - float(started_at)

    if elapsed_time > 600:
        session.pop("exam_started", None)
        flash("Imtihon vaqti tugadi!", "error")
        return redirect(url_for("dashboard"))

    questions = Question.query.order_by(Question.id.asc()).all()

    if not questions:
        session.pop("exam_started", None)
        flash("Imtihon savollari mavjud emas!", "error")
        return redirect(url_for("dashboard"))

    correct_answers = 0

    for question in questions:

        selected_answer = request.form.get(
            f"question_{question.id}", ""
        ).upper()

        if selected_answer == question.correct_answer:
            correct_answers += 1

    total_questions = len(questions)

    score = round(
        (correct_answers / total_questions) * 100,
        2
    )

    exam_result = ExamResult(
        user_id=session["user_id"],
        total_questions=total_questions,
        correct_answers=correct_answers,
        score=score
    )

    db.session.add(exam_result)
    db.session.commit()

    log_action(
        session.get("username"),
        "Imtihonni yakunladi. Natija: " + str(score) + "%"
    )

    session.pop("exam_started", None)

    return render_template(
        "result.html",
        score=score,
        total_questions=total_questions,
        correct_answers=correct_answers
    )


# =========================
# RESULTS
# =========================

@app.route("/results")
@login_required
def results():

    if session.get("role") == "admin":

        exam_results = ExamResult.query.order_by(
            ExamResult.created_at.desc()
        ).all()

    else:

        exam_results = ExamResult.query.filter_by(
            user_id=session["user_id"]
        ).order_by(
            ExamResult.created_at.desc()
        ).all()

    return render_template(
        "results.html",
        results=exam_results
    )


# =========================
# LOGOUT
# =========================

@app.route("/logout")
@login_required
def logout():

    username = session.get("username")

    log_action(username, "Tizimdan chiqdi")

    session.clear()

    flash("Tizimdan muvaffaqiyatli chiqdingiz!", "success")

    return redirect(url_for("index"))


# =========================
# DATABASE INITIALIZATION
# =========================

with app.app_context():
    db.create_all()


# =========================
# RUN APPLICATION
# =========================

if __name__ == "__main__":
    app.run(debug=True)
