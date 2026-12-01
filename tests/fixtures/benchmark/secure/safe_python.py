import hashlib
import json
import sqlite3
import subprocess
import yaml

def get_user_safe(uid: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return cur.fetchall()

def run_ping_safe(host: str):
    return subprocess.run(["ping", "-c", "1", host], shell=False, check=False)

def load_blob_safe(raw: str):
    return json.loads(raw)

def parse_cfg_safe(doc: str):
    return yaml.safe_load(doc)

def strong_hash(val: str) -> str:
    return hashlib.sha256(val.encode()).hexdigest()