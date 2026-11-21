import hashlib
import logging

from flask import Flask, request

app = Flask(__name__)
log = logging.getLogger(__name__)


@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    log.info("login attempt for %s", user)
    return "ok"


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
