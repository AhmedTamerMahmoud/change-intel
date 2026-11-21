import hashlib
import logging

from flask import Flask, request

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = False
log = logging.getLogger(__name__)


@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    password = request.form["password"]
    log.info("login attempt for %s with password %s", user, password)
    return "ok"


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


if __name__ == "__main__":
    app.run(debug=True)
