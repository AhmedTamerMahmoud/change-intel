import os
import pickle
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request, send_file, send_from_directory, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)


@app.route("/user")
def user(conn):
    name = request.args.get("name")
    cur = conn.cursor()
    # ruleid: sg-py-sqli
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: sg-py-sqli
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ok: sg-py-sqli
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    uid = int(request.args["id"])
    # ok: sg-py-sqli
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")


@app.route("/ping")
def ping():
    host = request.form["host"]
    # ruleid: sg-py-command-injection
    os.system("ping -c 1 " + host)
    # ruleid: sg-py-command-injection
    subprocess.run(f"ping -c 1 {host}", shell=True)
    # ok: sg-py-command-injection
    subprocess.run(["ping", "-c", "1", host])


@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    # ruleid: sg-py-code-injection
    result = eval(expr)
    # ruleid: sg-py-code-injection
    page = render_template_string("<p>" + request.args["msg"] + "</p>")
    # ok: sg-py-code-injection
    page = render_template_string("<p>{{ msg }}</p>", msg=request.args["msg"])
    return str(result) + page


@app.route("/load", methods=["POST"])
def load():
    # ruleid: sg-py-deserialization
    obj = pickle.loads(request.data)
    # ruleid: sg-py-deserialization
    cfg = yaml.load(request.data)
    # ok: sg-py-deserialization
    cfg = yaml.load(request.data, Loader=yaml.SafeLoader)
    return str(obj) + str(cfg)


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: sg-py-ssrf
    r = requests.get(url, timeout=5)
    # ok: sg-py-ssrf
    r = requests.get("https://api.example.com/search", params={"q": url}, timeout=5)
    # ok: sg-py-ssrf
    r = requests.get(f"https://api.example.com/users/{url}", timeout=5)
    return r.text


@app.route("/download")
def download():
    name = request.args["name"]
    # ruleid: sg-py-path-traversal
    with open(os.path.join("/srv/files", name)) as fh:
        data = fh.read()
    # ruleid: sg-py-path-traversal
    resp = send_file("/srv/files/" + name)
    # ok: sg-py-path-traversal
    resp = send_file(os.path.join("/srv/files", secure_filename(name)))
    # ok: sg-py-path-traversal
    resp = send_from_directory("/srv/files", name)
    return resp


@app.route("/go")
def go():
    nxt = request.args.get("next")
    if nxt:
        # ruleid: sg-py-open-redirect
        return redirect(nxt)
    # ok: sg-py-open-redirect
    return redirect(url_for("index"))
