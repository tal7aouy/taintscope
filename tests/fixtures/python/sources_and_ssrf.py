"""Fixture exercising call-style sources (input/getenv) and an SSRF sink."""

import os
from urllib.request import urlopen


def ssrf_from_env():
    target = os.getenv("CALLBACK_URL")  # call-style source
    urlopen(target)                     # SSRF sink -> CWE-918


def rce_from_input():
    cmd = input()                       # call-style source
    os.system(cmd)                      # RCE sink -> CWE-78
