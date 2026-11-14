# Semgrep test cases for security-config.yml ("ruleid:" = must match, "ok:" = must not match).
import os
import ssl

import requests
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)

# ruleid: cors-wildcard-with-credentials
CORS(app, origins="*", supports_credentials=True)
# ruleid: cors-wildcard
CORS(app, origins="*")
# ok: cors-wildcard
CORS(app, origins=["https://notes.example"])

# ruleid: session-cookie-flags-disabled
app.config["SESSION_COOKIE_HTTPONLY"] = False
# ok: session-cookie-flags-disabled
app.config["SESSION_COOKIE_HTTPONLY"] = True

# ruleid: csrf-protection-disabled
app.config["WTF_CSRF_ENABLED"] = False

session = requests.Session()
# ruleid: tls-verification-disabled-in-config
session.verify = False
# ruleid: tls-verification-disabled-in-config
ctx = ssl._create_unverified_context()

# ruleid: flask-debug-from-env-default-true
app.config["DEBUG"] = True


def view(resp):
    # ruleid: session-cookie-flags-disabled
    resp.set_cookie("sid", "x", httponly=False)
    # ok: session-cookie-flags-disabled
    resp.set_cookie("sid", "x", httponly=True, samesite="Lax")
    return resp


if __name__ == "__main__":
    # ruleid: flask-debug-from-env-default-true
    app.run(debug=os.environ.get("DEBUG", True))
