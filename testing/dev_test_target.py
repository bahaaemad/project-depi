"""
Throwaway local Flask app with DELIBERATE bugs, used only to sanity-check
VulnInsight's detection logic before pointing it at DVWA / PortSwigger / a real
target. Not part of the shipped tool - keep it on localhost only.
"""
import re
import secrets
import sqlite3
import time

from flask import Flask, request, g

app = Flask(__name__)
DB = ":memory:_shared"


def get_db():
    if "db" not in g.__dict__:
        g.db = sqlite3.connect("/tmp/dev_test_target.db")
    return g.db


@app.before_request
def setup():
    conn = sqlite3.connect("/tmp/dev_test_target.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, name TEXT)")
    conn.execute("DELETE FROM users")
    conn.execute("INSERT INTO users VALUES (1, 'alice')")
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return """
    <a href="/xss?name=guest">reflected xss page</a><br>
    <a href="/sqli?id=1">sqli page</a><br>
    <a href="/form">form page (csrf token)</a>
    """


@app.route("/xss")
def xss():
    name = request.args.get("name", "guest")
    # deliberately vulnerable: no escaping
    return f"<html><body>Hello {name}!</body></html>"


@app.route("/sqli")
def sqli():
    pid = request.args.get("id", "1")
    conn = sqlite3.connect("/tmp/dev_test_target.db")

    # simulate a time-based blind condition without needing a real DB engine
    # that supports SLEEP() - we just honor it ourselves if present in input.
    m = re.search(r"sleep\((\d+(?:\.\d+)?)\)", pid, re.I)
    if m:
        time.sleep(min(float(m.group(1)), 10))
        return "ok"

    try:
        cur = conn.execute(f"SELECT name FROM users WHERE id = {pid}")
        rows = cur.fetchall()
        if "1" in pid and "=" in pid and ("or" in pid.lower() or "'" in pid):
            # crude emulation of a tautology bypass returning more rows
            rows = rows * 3
        return f"<html><body>Rows: {rows}</body></html>"
    except sqlite3.OperationalError as exc:
        return f"<html><body>sqlite3.OperationalError: {exc}</body></html>", 500


_tokens = {}


@app.route("/form", methods=["GET", "POST"])
def form():
    if request.method == "POST":
        token = request.form.get("csrf_token")
        sid = request.cookies.get("sid", "anon")
        if _tokens.get(sid) != token:
            return "<html><body>CSRF token invalid</body></html>", 403
        comment = request.form.get("comment", "")
        _tokens[sid] = secrets.token_hex(8)  # rotate token after each submit
        resp = app.make_response(f"<html><body>Saved: {comment}</body></html>")
        resp.set_cookie("sid", sid)
        return resp

    sid = request.cookies.get("sid") or secrets.token_hex(4)
    token = secrets.token_hex(8)
    _tokens[sid] = token
    resp = app.make_response(
        f"""
        <html><body>
        <form method="POST" action="/form">
          <input type="hidden" name="csrf_token" value="{token}">
          <input type="text" name="comment" value="hi">
          <input type="submit">
        </form>
        </body></html>
        """
    )
    resp.set_cookie("sid", sid)
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055)
