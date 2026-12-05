"""Phishing Awareness Simulator - Flask app. Run:  python app.py"""
import hashlib, json, os
from functools import wraps

from dotenv import load_dotenv
load_dotenv()
from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import checker
from database import close_db, get_db, init_db

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-secret-change-me")
app.teardown_appcontext(close_db)
init_db()


def login_required(admin=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            if "user_id" not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))
            if admin and not session.get("is_admin"):
                flash("Administrators only.", "danger")
                return redirect(url_for("index"))
            return f(*a, **k)
        return wrapper
    return deco


@app.route("/")
def index():
    return render_template("index.html")


# ---------- accounts
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        if len(u) < 3 or len(p) < 6:
            flash("Username needs 3+ characters and password 6+.", "danger")
        else:
            try:
                get_db().execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                                 (u, generate_password_hash(p)))
                get_db().commit()
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except Exception:
                flash("That username is taken.", "danger")
    return render_template("auth.html", title="Register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = get_db().execute("SELECT * FROM users WHERE username=?", (request.form["username"].strip(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            session.update(user_id=row["id"], username=row["username"], is_admin=bool(row["is_admin"]))
            return redirect(url_for("check"))
        flash("Wrong username or password.", "danger")
    return render_template("auth.html", title="Login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------- checker
@app.route("/check", methods=["GET", "POST"])
@login_required()
def check():
    if request.method == "POST":
        text, sender = request.form["text"].strip(), request.form.get("sender", "")
        if not text:
            flash("Paste a link or a message first.", "warning")
            return redirect(url_for("check"))
        db = get_db()
        h = hashlib.sha256((text + "|" + sender).encode()).hexdigest()
        # reuse a result from the last hour (saves API quota)
        cached = db.execute("SELECT result_json FROM scans WHERE input_hash=? AND created > datetime('now','-1 hour') "
                            "ORDER BY id DESC LIMIT 1", (h,)).fetchone()
        result = json.loads(cached["result_json"]) if cached else checker.analyze(text, sender)
        cur = db.execute("INSERT INTO scans(user_id,input_hash,input_preview,score,verdict,result_json) VALUES(?,?,?,?,?,?)",
                         (session["user_id"], h, text[:120], result["score"], result["verdict"], json.dumps(result)))
        db.executemany("INSERT INTO scan_flags VALUES(?,?)", [(cur.lastrowid, f["code"]) for f in result["flags"]])
        db.commit()
        return redirect(url_for("scan", scan_id=cur.lastrowid))
    return render_template("check.html")


@app.route("/scan/<int:scan_id>")
@login_required()
def scan(scan_id):
    row = get_db().execute("SELECT * FROM scans WHERE id=? AND user_id=?", (scan_id, session["user_id"])).fetchone()
    if not row:
        return redirect(url_for("history"))
    return render_template("result.html", r=json.loads(row["result_json"]), row=row)


@app.route("/history")
@login_required()
def history():
    rows = get_db().execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    return render_template("history.html", rows=rows)


# ---------- awareness
@app.route("/tips")
def tips():
    rows = get_db().execute("SELECT * FROM tips ORDER BY category, id").fetchall()
    groups = {}
    for r in rows:
        groups.setdefault(r["category"], []).append(r)
    return render_template("tips.html", groups=groups)


@app.route("/quiz", methods=["GET", "POST"])
@login_required()
def quiz():
    db = get_db()
    qs = db.execute("SELECT * FROM quiz_questions ORDER BY id LIMIT 10").fetchall()
    if request.method == "POST":
        review, score = [], 0
        for q in qs:
            ans = request.form.get(f"q{q['id']}")
            ok = ans is not None and (ans == "phishing") == bool(q["is_phishing"])
            score += ok
            review.append({"q": q, "ok": ok, "answered": ans})
        db.execute("INSERT INTO quiz_scores(user_id,score,total) VALUES(?,?,?)", (session["user_id"], score, len(qs)))
        db.commit()
        return render_template("quiz_result.html", review=review, score=score, total=len(qs))
    return render_template("quiz.html", qs=qs)


# ---------- admin
@app.route("/admin")
@login_required(admin=True)
def admin():
    db = get_db()
    return render_template("admin.html",
        tips=db.execute("SELECT * FROM tips ORDER BY id").fetchall(),
        qs=db.execute("SELECT * FROM quiz_questions ORDER BY id").fetchall(),
        top=db.execute("SELECT code, COUNT(*) n FROM scan_flags GROUP BY code ORDER BY n DESC LIMIT 8").fetchall(),
        totals=db.execute("SELECT (SELECT COUNT(*) FROM users) users, (SELECT COUNT(*) FROM scans) scans, "
                          "(SELECT COUNT(*) FROM scans WHERE verdict='Phishing') phish, "
                          "(SELECT ROUND(AVG(100.0*score/total)) FROM quiz_scores) quiz_avg").fetchone(),
        flags=checker.FLAGS)


@app.post("/admin/tip")
@login_required(admin=True)
def add_tip():
    f = request.form
    get_db().execute("INSERT INTO tips(category,title,body) VALUES(?,?,?)", (f["category"], f["title"], f["body"]))
    get_db().commit()
    return redirect(url_for("admin"))


@app.post("/admin/question")
@login_required(admin=True)
def add_question():
    f = request.form
    get_db().execute("INSERT INTO quiz_questions(message,is_phishing,explanation) VALUES(?,?,?)",
                     (f["message"], 1 if f["answer"] == "phishing" else 0, f["explanation"]))
    get_db().commit()
    return redirect(url_for("admin"))


@app.post("/admin/delete/<kind>/<int:item_id>")
@login_required(admin=True)
def delete(kind, item_id):
    table = {"tip": "tips", "question": "quiz_questions"}.get(kind)
    if table:
        get_db().execute(f"DELETE FROM {table} WHERE id=?", (item_id,))
        get_db().commit()
    return redirect(url_for("admin"))


if __name__ == "__main__":
    app.run(debug=True)
