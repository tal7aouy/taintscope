"""Example: a small Flask-style app with realistic taint vulnerabilities.

Point TaintScope at this file to see cross-function data-flow detection and
the full category/CWE coverage::

    taintscope scan examples/flask_app_style.py
"""

import os
import subprocess
from urllib.request import urlopen

from flask import request, redirect


# SQLi (CWE-89): request data concatenated into a query.
def get_user(conn):
    uid = request.args["id"]
    conn.cursor().execute("SELECT * FROM users WHERE id = %s" % uid)


# Safe: int() neutralizes SQLi for this flow.
def get_user_safe(conn):
    uid = int(request.args["id"])
    conn.cursor().execute("SELECT * FROM users WHERE id = %d" % uid)


# RCE (CWE-78), interprocedural: taint flows through run_cmd().
def handle_ping():
    host = request.args["host"]
    run_cmd(host)


def run_cmd(arg):
    subprocess.run(arg, shell=True)


# SSRF (CWE-918): env-controlled URL fetched server-side.
def fetch_webhook():
    url = os.getenv("WEBHOOK_URL")
    return urlopen(url)


# Open redirect (CWE-601): user controls the redirect target.
def go():
    return redirect(request.args["next"])
