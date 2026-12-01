import hashlib
import pickle
import sqlite3
import subprocess

def sqli_bad(cur, uid):
    # ruleid: tirscr.py.sqli.dynamic-execute
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")

def sqli_good(cur, uid):
    # ok: tirscr.py.sqli.dynamic-execute
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))

def cmdi_bad(host):
    # ruleid: tirscr.py.cmdi.subprocess-shell-true
    subprocess.run(f"ping -c 1 {host}", shell=True)

def cmdi_good(host):
    # ok: tirscr.py.cmdi.subprocess-shell-true
    subprocess.run(["ping", "-c", "1", host], shell=False)

def deser_bad(raw):
    # ruleid: tirscr.py.deserialization.pickle
    return pickle.loads(raw)

def hash_bad(data):
    # ruleid: tirscr.py.crypto.weak-hash
    return hashlib.md5(data).hexdigest()

def hash_good(data):
    # ok: tirscr.py.crypto.weak-hash
    return hashlib.sha256(data).hexdigest()