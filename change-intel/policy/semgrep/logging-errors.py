# Semgrep test cases for logging-errors.yml ("ruleid:" = must match, "ok:" = must not match).
import logging
import traceback

import jwt
from flask import jsonify

log = logging.getLogger(__name__)


def login(user, password, token):
    # ruleid: secret-in-log-call
    log.info("login attempt", password)
    # ruleid: secret-in-log-call
    logging.debug(f"token is {token}")
    # ruleid: secret-in-log-call
    print("api key:", user.api_key)
    # ok: secret-in-log-call
    log.info("login attempt for %s", user.name)
    # ok: secret-in-log-call
    log.info("password changed for user %s", user.id)


def handler(do_work):
    try:
        return do_work()
    except Exception as exc:
        log.exception("work failed")
        # ruleid: exception-text-returned-to-client
        return jsonify(error=str(exc)), 500


def handler2(do_work):
    try:
        return do_work()
    except ValueError as err:
        # ruleid: exception-text-returned-to-client
        return f"bad input: {err}"


def handler_ok(do_work):
    try:
        return do_work()
    except Exception:
        log.exception("work failed")
        # ok: exception-text-returned-to-client
        return jsonify(error="internal error"), 500


def debug_view():
    # ruleid: traceback-in-response
    return traceback.format_exc()


def check(token, key):
    # ruleid: security-exception-silenced
    try:
        jwt.decode(token, key, algorithms=["HS256"])
    except jwt.InvalidSignatureError:
        pass
    # ok: security-exception-silenced
    try:
        int(token)
    except ValueError:
        pass
