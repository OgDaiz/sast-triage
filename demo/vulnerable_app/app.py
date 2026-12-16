"""A deliberately mixed demo app.

Some of the code below is genuinely dangerous. Some of it only *looks*
dangerous to a scanner. sast-triage should tell them apart.

DO NOT deploy this file. It exists only to be scanned.
"""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests

USERS_TABLE = "users"
API_BASE = "https://api.example.com"

# REAL problem: a real-looking secret committed to source code.
DB_PASSWORD = "Sup3rS3cret!2024"

# Not a problem: an empty placeholder that is filled from the environment.
SMTP_PASSWORD = ""


def get_db():
    return sqlite3.connect("app.db")


# ---------------------------------------------------------------- SQL -----

def find_user_unsafe(name):
    """REAL SQL injection: user input is glued straight into the query."""
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


def find_user_safe(user_id):
    """Looks scary, but is safe: only a constant table name is concatenated,
    and the user's value is passed separately as a bound parameter."""
    cur = get_db().cursor()
    query = "SELECT * FROM " + USERS_TABLE + " WHERE id = ?"
    cur.execute(query, (user_id,))
    return cur.fetchone()


# --------------------------------------------------------------- shell ----

def ping_host(host):
    """REAL command injection: `host` could be `8.8.8.8; rm -rf /`."""
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def disk_usage():
    """Safe: shell=True, but the command is a fixed string with no user input."""
    return subprocess.run("df -h", shell=True, capture_output=True)


# -------------------------------------------------------------- random ----

def make_password_reset_token():
    """REAL problem: `random` is predictable; reset tokens need `secrets`."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(alphabet) for _ in range(32))


def shuffle_quiz_questions(questions):
    """Safe: shuffling quiz order has nothing to do with security."""
    order = list(questions)
    random.shuffle(order)
    return random.sample(order, k=min(5, len(order)))


# -------------------------------------------------------------- hashing ---

def cache_key_for(url):
    """Safe: MD5 is only used to build a short cache key, not to protect data."""
    return hashlib.md5(url.encode()).hexdigest()


def hash_user_password(password):
    """REAL problem: MD5 is far too weak for storing passwords."""
    return hashlib.md5(password.encode()).hexdigest()


# -------------------------------------------------------------- pickle ----

def load_session(request):
    """REAL problem: unpickling attacker-controlled bytes runs their code."""
    blob = request.cookies.get("session")
    return pickle.loads(bytes.fromhex(blob))


# ----------------------------------------------------------------- TLS ----

def fetch_profile(user_id):
    """REAL problem: certificate checking is switched off."""
    return requests.get(f"{API_BASE}/profile/{user_id}", verify=False, timeout=5)
