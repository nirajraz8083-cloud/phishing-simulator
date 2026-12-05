import os, sqlite3
from flask import g
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "simulator.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, is_admin INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, user_id INTEGER, input_hash TEXT, input_preview TEXT,
    score INTEGER, verdict TEXT, result_json TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS scan_flags(scan_id INTEGER, code TEXT);
CREATE TABLE IF NOT EXISTS tips(id INTEGER PRIMARY KEY, category TEXT, title TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS quiz_questions(id INTEGER PRIMARY KEY, message TEXT, is_phishing INTEGER, explanation TEXT);
CREATE TABLE IF NOT EXISTS quiz_scores(id INTEGER PRIMARY KEY, user_id INTEGER, score INTEGER, total INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP);
"""

TIPS = [
    ("E-mail", "Check the sender address", "The display name can say anything. Look at the actual address and domain, e.g. support@paypa1.com is not PayPal."),
    ("E-mail", "Beware of urgency", "'Your account will be blocked in 24 hours' is a pressure tactic. Real banks do not threaten by e-mail."),
    ("E-mail", "Hover before you click", "Hover over a link to see the real address. If it differs from the text, do not click."),
    ("SMS", "Never share your OTP or UPI PIN", "No bank, payment app or officer will ask for your OTP, PIN or CVV by call or SMS."),
    ("SMS", "Distrust prize and KYC messages", "'You won a lottery' or 'Update KYC now' with a link is a classic scam. Contact your bank through its official app."),
    ("SMS", "Be careful with short links", "Links like bit.ly hide the destination. Ask yourself why a bank would hide its address."),
    ("Website", "Read the domain right to left", "In login.bank.example.com the owner is example.com, not bank. Look at the last two parts."),
    ("Website", "Check for HTTPS, but do not rely on it", "The padlock only means the connection is encrypted. Phishing sites can have it too."),
    ("Website", "Type the address yourself", "For banking and payments, open the official app or type the address instead of following a link."),
]

QUIZ = [  # all messages and brands are fictitious
    ("From: alerts@acme-bank-secure.xyz\nSubject: URGENT: Account suspended\n\nDear customer, your ACME Bank account will be blocked in 24 hours. Click http://acme-bank-secure.xyz/verify and enter your OTP and card number.", 1,
     "Urgent threat, generic greeting, odd .xyz domain, and a request for OTP and card number. All strong red flags."),
    ("From: orders@shopzy.example\nSubject: Your order #48213 has shipped\n\nHi Anita, your order of a blue notebook has shipped. Track it by logging in to the Shopzy app. No action is needed if you placed this order.", 0,
     "Uses your name, mentions a real order, asks for nothing sensitive and sends you to the app rather than a link."),
    ("SMS: Congratulations! You won Rs 50,00,000 in the Lucky Draw. Claim now: http://bit.ly/claim-prize-now", 1,
     "A prize you never entered for, a shortened link and pressure to act. Classic scam."),
    ("From: hr@yourcompany.example\nSubject: Holiday calendar 2027\n\nHello team, the holiday calendar for next year is attached on the company intranet. Regards, HR", 0,
     "Expected internal message, no link to unknown sites, no request for personal details."),
    ("SMS: Dear user, your PayTM-like wallet KYC has expired. Update at http://wallet-kyc-update.top within 2 hours or the account will be closed.", 1,
     "KYC pressure, short deadline, .top domain that is not the wallet's official site."),
    ("From: no-reply@streamly.example\nSubject: New login from Chrome on Windows\n\nWe noticed a login to your Streamly account. If this was you, ignore this. If not, open the Streamly app and change your password there.", 0,
     "Informational, no link, and tells you to use the official app. Safe pattern."),
    ("From: ceo@yourcompany-mail.example\nReply-To: ceo.office@gmail-fake.example\nSubject: Quick favour\n\nI am in a meeting. Buy 5 gift cards of Rs 5000 and send me the codes right now. Keep it confidential.", 1,
     "Reply-To differs from From, urgency, secrecy and a gift-card request are typical of CEO fraud."),
    ("From: library@college.example\nSubject: Book due reminder\n\nHello Rahul, 'Introduction to Networks' is due on Friday. You can renew it at the library desk or from the college portal.", 0,
     "Personal, specific, and no pressure or request for credentials."),
]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(e=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM tips").fetchone():
        db.executemany("INSERT INTO tips(category,title,body) VALUES(?,?,?)", TIPS)
    if not db.execute("SELECT 1 FROM quiz_questions").fetchone():
        db.executemany("INSERT INTO quiz_questions(message,is_phishing,explanation) VALUES(?,?,?)", QUIZ)
    if not db.execute("SELECT 1 FROM users WHERE is_admin=1").fetchone():
        db.execute("INSERT OR IGNORE INTO users(username,password_hash,is_admin) VALUES(?,?,1)",
                   (os.getenv("ADMIN_USER", "admin"), generate_password_hash(os.getenv("ADMIN_PASSWORD", "admin123"))))
    db.commit()
    db.close()
