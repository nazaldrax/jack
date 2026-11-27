"""Jack Vault Terminal - Flask + SQLite (jack_vault.db). No external APIs."""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import wraps

from flask import (Flask, abort, jsonify, redirect, render_template, request,
                   session, url_for)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "jack_vault.db")
MASTER_PASSWORD = "drax123"
MAX_AMOUNT = Decimal("1000000000000")  # sanity cap
CENT = Decimal("0.01")

app = Flask(__name__)
app.secret_key = os.environ.get("JACK_VAULT_SECRET") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

TX_LABELS = {
    "BUY_JACK_BLACK": "Buy Jack Black",
    "CONVERT_BLACK_WHITE": "Black → White",
    "ADD_INR": "Top-up INR",
    "ADD_JACK_BLACK": "Add Jack Black",
    "ADD_JACK_WHITE": "Add Jack White",
}


# ----------------------------------------------------------------- database
def get_db():
    db = sqlite3.connect(DB_PATH, isolation_level=None)  # manual transactions
    db.row_factory = sqlite3.Row
    return db


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    db = get_db()
    try:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS wallets (
                id INTEGER PRIMARY KEY,
                inr_balance REAL NOT NULL DEFAULT 0,
                jack_black_balance REAL NOT NULL DEFAULT 0,
                jack_white_balance REAL NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_hash TEXT NOT NULL UNIQUE,
                tx_type TEXT NOT NULL,
                inr_amount REAL NOT NULL DEFAULT 0,
                jack_amount REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'COMPLETED',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS system_rates (
                id INTEGER PRIMARY KEY,
                inr_unit REAL NOT NULL DEFAULT 7000,
                jack_unit REAL NOT NULL DEFAULT 20000,
                updated_at TEXT NOT NULL
            );
            """
        )
        db.execute("INSERT OR IGNORE INTO wallets (id, updated_at) VALUES (1, ?)", (now(),))
        db.execute(
            "INSERT OR IGNORE INTO system_rates (id, inr_unit, jack_unit, updated_at) "
            "VALUES (1, 7000, 20000, ?)", (now(),))
    finally:
        db.close()


class VaultError(Exception):
    pass


def apply_transaction(tx_type, deltas):
    """Atomically update balances and write the audit record.

    deltas = (inr_delta, black_delta, white_delta, inr_amount, jack_amount), or a
    callable(wallet_row) returning that tuple so it can read the balance inside the lock.
    """
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        w = db.execute("SELECT * FROM wallets WHERE id = 1").fetchone()
        resolved = deltas(w) if callable(deltas) else deltas
        inr_delta, black_delta, white_delta, inr_amount, jack_amount = resolved
        inr = round(w["inr_balance"] + float(inr_delta), 2)
        black = round(w["jack_black_balance"] + float(black_delta), 2)
        white = round(w["jack_white_balance"] + float(white_delta), 2)
        if inr < 0:
            raise VaultError("Insufficient INR balance.")
        if black < 0:
            raise VaultError("Insufficient Jack Black balance.")
        if white < 0:
            raise VaultError("Insufficient Jack White balance.")
        ts = now()
        db.execute(
            "UPDATE wallets SET inr_balance=?, jack_black_balance=?, jack_white_balance=?, "
            "updated_at=? WHERE id=1", (inr, black, white, ts))
        tx_hash = "TX-" + hashlib.sha256(
            f"{secrets.token_hex(8)}{time.time_ns()}".encode()).hexdigest()[:12].upper()
        db.execute(
            "INSERT INTO transactions (tx_hash, tx_type, inr_amount, jack_amount, status, created_at) "
            "VALUES (?, ?, ?, ?, 'COMPLETED', ?)",
            (tx_hash, tx_type, float(inr_amount), float(jack_amount), ts))
        db.execute("COMMIT")
        return tx_hash, resolved
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def parse_amount(raw):
    try:
        value = Decimal((raw or "").replace(",", "").strip()).quantize(CENT, rounding=ROUND_HALF_UP)
    except (InvalidOperation, AttributeError):
        raise VaultError("Enter a valid amount.")
    if value <= 0:
        raise VaultError("Amount must be greater than zero.")
    if value > MAX_AMOUNT:
        raise VaultError("Amount is too large.")
    return value


def fmt(value):
    return f"{float(value):,.2f}"


app.jinja_env.filters["fmt"] = fmt
app.jinja_env.filters["tx_label"] = lambda t: TX_LABELS.get(t, t)


def chart_data(db, wallet):
    pie = {"black": wallet["jack_black_balance"], "white": wallet["jack_white_balance"]}
    rows = db.execute("SELECT * FROM transactions ORDER BY id ASC").fetchall()
    black = white = invest = 0.0
    points = []
    for r in rows:
        t, a = r["tx_type"], r["jack_amount"]
        if t == "BUY_JACK_BLACK":
            black += a
            invest += r["inr_amount"]  # INR spent = investment
        elif t == "ADD_JACK_BLACK":
            black += a
        elif t == "ADD_JACK_WHITE":
            white += a
        elif t == "CONVERT_BLACK_WHITE":
            black -= a
            white += a
        points.append({
            "label": r["created_at"][5:16], "type": TX_LABELS.get(t, t),
            "black": round(black, 2), "white": round(white, 2), "amount": r["jack_amount"],
            "invest": round(invest, 2), "profit": round(white - invest, 2),
        })
    points = points[-20:]
    return {
        "pie": pie,
        "labels": [p["label"] for p in points],
        "types": [p["type"] for p in points],
        "black": [p["black"] for p in points],
        "white": [p["white"] for p in points],
        "amounts": [p["amount"] for p in points],
        "invest": [p["invest"] for p in points],
        "profit": [p["profit"] for p in points],
    }


# ----------------------------------------------------------------- security
def is_bg():
    return request.headers.get("X-Requested-With") == "fetch"


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(expected, sent):
            if is_bg():
                return jsonify(ok=False, error="Session error — reload the page."), 400
            abort(400)


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("unlocked"):
            if is_bg():
                return jsonify(ok=False, locked=True, error="Vault locked."), 401
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------- routes
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("unlocked"):
        return redirect(url_for("index"))
    if request.method == "POST":
        attempt = request.form.get("password", "")
        if hmac.compare_digest(attempt.encode(), MASTER_PASSWORD.encode()):
            session.clear()
            session["unlocked"] = True
            csrf_token()
            return redirect(url_for("index"))
        time.sleep(0.4)  # slow down brute force
        return render_template("login.html", error=True), 401
    return render_template("login.html", error=False)


@app.route("/lock", methods=["POST"])
def lock():
    session.clear()
    return redirect(url_for("login"))


def state_payload(db):
    wallet = dict(db.execute("SELECT * FROM wallets WHERE id=1").fetchone())
    rates = dict(db.execute("SELECT * FROM system_rates WHERE id=1").fetchone())
    rows = db.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 300").fetchall()
    txs = [{"created_at": r["created_at"], "tx_hash": r["tx_hash"], "tx_type": r["tx_type"],
            "label": TX_LABELS.get(r["tx_type"], r["tx_type"]), "inr": r["inr_amount"],
            "jack": r["jack_amount"], "status": r["status"]} for r in rows]
    invested = db.execute(
        "SELECT COALESCE(SUM(inr_amount), 0) FROM transactions WHERE tx_type = 'BUY_JACK_BLACK'"
    ).fetchone()[0]
    white = wallet["jack_white_balance"]
    net = round(white - invested, 2)  # 1 Jack White = 1 INR in value
    profit = {"invested": round(invested, 2), "white": white, "net": net,
              "roi": round(net / invested * 100, 2) if invested > 0 else None}
    return {"wallet": wallet, "rates": rates, "txs": txs, "charts": chart_data(db, wallet),
            "profit": profit}


@app.route("/")
@login_required
def index():
    view = request.args.get("v", "terminal")
    if view not in ("terminal", "graphs", "profit", "ledger"):
        view = "terminal"
    db = get_db()
    try:
        state = state_payload(db)
    finally:
        db.close()
    return render_template("index.html", state=state, rates=state["rates"],
                           view=view, tx_labels=TX_LABELS)


def ok(message):
    db = get_db()
    try:
        return jsonify(ok=True, message=message, state=state_payload(db))
    finally:
        db.close()


def err(message):
    return jsonify(ok=False, error=message), 400


@app.route("/buy", methods=["POST"])
@login_required
def buy():
    try:
        inr = parse_amount(request.form.get("inr"))
        db = get_db()
        r = db.execute("SELECT inr_unit, jack_unit FROM system_rates WHERE id=1").fetchone()
        db.close()
        jack = (inr * Decimal(str(r["jack_unit"])) / Decimal(str(r["inr_unit"]))).quantize(
            CENT, rounding=ROUND_HALF_UP)
        ref, _ = apply_transaction("BUY_JACK_BLACK", (-inr, jack, 0, inr, jack))
        return ok(f"Purchased {fmt(jack)} Jack Black for ₹{fmt(inr)} · {ref}")
    except VaultError as e:
        return err(str(e))


@app.route("/convert", methods=["POST"])
@login_required
def convert():
    """Box 1 'total' (empty = all Jack Black) minus box 2 'reduction' = amount converted.
    Only the converted amount leaves Jack Black and lands in Jack White (1:1);
    the reduction simply stays in Jack Black."""
    try:
        raw_total = (request.form.get("total") or "").strip()
        raw_red = (request.form.get("reduction") or "").strip()
        total = parse_amount(raw_total) if raw_total else None
        red = parse_amount(raw_red) if raw_red else Decimal("0.00")

        def deltas(w):
            bal = Decimal(str(w["jack_black_balance"])).quantize(CENT, rounding=ROUND_HALF_UP)
            t = total if total is not None else bal
            if t <= 0:
                raise VaultError("No Jack Black to convert.")
            if t > bal:
                raise VaultError("Total exceeds your Jack Black balance.")
            if red >= t:
                raise VaultError("Reduction must be less than the total.")
            conv = t - red
            return (0, -conv, conv, 0, conv)

        ref, resolved = apply_transaction("CONVERT_BLACK_WHITE", deltas)
        note = f" (reduction {fmt(red)} kept in Jack Black)" if red > 0 else ""
        return ok(f"Converted {fmt(resolved[4])} Jack Black → Jack White{note} · {ref}")
    except VaultError as e:
        return err(str(e))


@app.route("/add", methods=["POST"])
@login_required
def add():
    asset = request.form.get("asset")
    try:
        amt = parse_amount(request.form.get("amount"))
        if asset == "inr":
            ref, _ = apply_transaction("ADD_INR", (amt, 0, 0, amt, 0))
            msg = f"Added ₹{fmt(amt)} to INR balance · {ref}"
        elif asset == "black":
            ref, _ = apply_transaction("ADD_JACK_BLACK", (0, amt, 0, 0, amt))
            msg = f"Added {fmt(amt)} Jack Black · {ref}"
        elif asset == "white":
            ref, _ = apply_transaction("ADD_JACK_WHITE", (0, 0, amt, 0, amt))
            msg = f"Added {fmt(amt)} Jack White · {ref}"
        else:
            raise VaultError("Select an asset.")
        return ok(msg)
    except VaultError as e:
        return err(str(e))


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
