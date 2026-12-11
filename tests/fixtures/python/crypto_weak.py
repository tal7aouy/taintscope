"""Fixture for the weak-crypto analyzer (Python)."""

import hashlib
import random


def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()   # weak hash on a secret


def make_token():
    return random.randint(1000, 9999)             # non-CSPRNG token
