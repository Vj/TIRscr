from flask import Flask, request
import sqlite3

app = Flask(__name__)
API_KEY = "sk_live_TEST_SECRET_VALUE_987654321"

@app.route("/user")
def get_user():
    uid = request.args.get("id", "")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
    return str(cur.fetchall())

if __name__ == "__main__":
    app.run(debug=True)
