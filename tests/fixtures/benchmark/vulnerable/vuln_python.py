import hashlib
import pickle
import sqlite3
import subprocess
import yaml

def get_user(uid: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
    return cur.fetchall()

def run_ping(host: str):
    return subprocess.run(f"ping -c 1 {host}", shell=True)

def load_blob(raw: bytes):
    return pickle.loads(raw)

def parse_cfg(doc: str):
    return yaml.load(doc)

def legacy_hash(val: str) -> str:
    return hashlib.md5(val.encode()).hexdigest()