import os
import sqlite3
import datetime
from flask import Flask, request, jsonify

app = Flask(__name__)
DB_FILE = "licenses.db"

# Initialize SQLite database for storing keys
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS licenses (
            key TEXT PRIMARY KEY,
            hwid TEXT,
            expires_at TEXT,
            status TEXT DEFAULT 'active'
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# Helper to add a new license key (for administration)
# Format of expires_at: 'YYYY-MM-DD'
def add_key(key, expires_at_str):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    try:
        c.execute("INSERT INTO licenses (key, expires_at) VALUES (?, ?)", (key, expires_at_str))
        conn.commit()
        print(f"[+] Key created: {key} (Expires: {expires_at_str})")
    except sqlite3.IntegrityError:
        print(f"[!] Key {key} already exists.")
    finally:
        conn.close()

# API Endpoint to verify license key status
@app.route('/api/verify', methods=['POST'])
def verify_license():
    data = request.json or {}
    key = data.get('license_key', '').strip()
    hwid = data.get('hwid', '').strip()

    if not key or not hwid:
        return jsonify({'status': 'invalid', 'message': 'Missing parameters.'}), 400

    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT hwid, expires_at, status FROM licenses WHERE key = ?", (key,))
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({'status': 'invalid', 'message': 'License key not found.'})

    db_hwid, expires_at, status = row

    if status != 'active':
        return jsonify({'status': 'revoked', 'message': 'This license has been suspended.'})

    # Check expiration date
    today = datetime.date.today()
    exp_date = datetime.datetime.strptime(expires_at, "%Y-%m-%d").date()
    if today > exp_date:
        return jsonify({'status': 'expired', 'message': 'This license has expired.'})

    # First-time activation: bind HWID to key
    if not db_hwid:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("UPDATE licenses SET hwid = ? WHERE key = ?", (hwid, key))
        conn.commit()
        conn.close()
        return jsonify({'status': 'success', 'message': 'License activated successfully!'})

    # Subsequent verifications: check if HWID matches
    if db_hwid == hwid:
        return jsonify({'status': 'success', 'message': 'License verified.'})
    else:
        return jsonify({'status': 'invalid_hwid', 'message': 'License key already in use on another computer.'})

# Admin Endpoint to generate keys (Protect this using basic auth or a secret token)
@app.route('/api/admin/generate', methods=['POST'])
def generate_key():
    data = request.json or {}
    secret = data.get('admin_secret', '')
    
    # Change 'my_super_secret_token' to your chosen admin security token
    if secret != 'my_super_secret_token':
        return jsonify({'error': 'Unauthorized'}), 403

    import uuid
    new_key = f"KEY-{uuid.uuid4().hex[:16].upper()}"
    days = data.get('days', 30) # Default to 30 days validation
    exp_date = (datetime.date.today() + datetime.timedelta(days=days)).strftime("%Y-%m-%d")

    add_key(new_key, exp_date)
    return jsonify({
        'license_key': new_key,
        'expires_at': exp_date
    })

if __name__ == '__main__':
    # Run the licensing server (Deploy this to Render, PythonAnywhere, VPS, etc.)
    # Make sure to run it with HTTPS enabled for security!
    print("=========================================")
    print("      License Server System Starting     ")
    print("=========================================")
    app.run(host='0.0.0.0', port=8080, debug=False)
