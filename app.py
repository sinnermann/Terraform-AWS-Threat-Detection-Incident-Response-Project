import sqlite3
import subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)

# Creates a local SQLite database on the EC2 server with one admin user
def init_db():
    conn = sqlite3.connect('/tmp/tour.db')
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT, password TEXT)')
    c.execute("INSERT OR IGNORE INTO admins (id, username, password) VALUES (1, 'starship_admin', 'SuperSecretIVE2026!')")
    conn.commit()
    conn.close()

# Web page layout: shows the Login form first, then the Ping Diagnostics tool after login
HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>IVE Tour Admin Portal</title>
  <style>
    body { font-family: Arial, sans-serif; background: #090913; color: #f8fafc; display: flex; justify-content: center; padding: 50px; }
    .box { background: #131326; border: 1px solid #ff2e93; border-radius: 14px; padding: 30px; width: 620px; }
    h2 { color: #ff2e93; margin-top: 0; }
    input { width: 100%; padding: 10px; margin: 8px 0 16px; border-radius: 8px; border: 1px solid #334155; background: #090913; color: #fff; box-sizing: border-box; }
    button { background: #ff2e93; color: #fff; border: none; padding: 12px 20px; border-radius: 8px; font-weight: bold; cursor: pointer; width: 100%; }
    pre { background: #090913; border: 1px solid #06b6d4; padding: 14px; border-radius: 8px; overflow-x: auto; color: #06b6d4; white-space: pre-wrap; font-size: 12px; }
    .err { color: #f87171; }
  </style>
</head>
<body>
  <div class="box">
    <h2>IVE WORLD TOUR — STAFF ADMIN PORTAL</h2>
    {% if not logged_in %}
      <p>Sign in to manage VIP backstage passes and server health.</p>
      {% if error %}<p class="err">{{ error }}</p>{% endif %}
      <form method="POST">
        <label>Admin Username</label>
        <input type="text" name="username" placeholder="Enter username" required />
        <label>Password</label>
        <input type="password" name="password" placeholder="Enter password" required />
        <button type="submit">Login</button>
      </form>
    {% else %}
      <p style="color:#4ade80;">Authenticated as: <strong>{{ user }}</strong></p>
      <hr style="border-color:#334155; margin: 20px 0;" />
      <h3>Server Network Diagnostics (Ping Host)</h3>
      <form method="POST" action="/diag">
        <input type="text" name="host" placeholder="e.g. 8.8.8.8" required />
        <button type="submit">Run Diagnostic</button>
      </form>
      {% if output %}<pre>{{ output }}</pre>{% endif %}
    {% endif %}
  </div>
</body>
</html>
"""

# VULNERABILITY #1 (SQL Injection): Glues raw user input directly into the SQL query
@app.route('/', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        u = request.form.get('username', '')
        p = request.form.get('password', '')
        conn = sqlite3.connect('/tmp/tour.db')
        c = conn.cursor()
        query = f"SELECT username FROM admins WHERE username = '{u}' AND password = '{p}'"
        try:
            row = c.execute(query).fetchone()
            if row:
                return render_template_string(HTML, logged_in=True, user=row[0], output=None)
            error = "Invalid credentials."
        except Exception as e:
            error = f"SQL Error: {e}"
        finally:
            conn.close()
    return render_template_string(HTML, logged_in=False, error=error)

# VULNERABILITY #2 (OS Command Injection / RCE): Runs user input directly in a Linux shell
@app.route('/diag', methods=['POST'])
def diag():
    host = request.form.get('host', '')
    try:
        out = subprocess.check_output(f"ping -c 1 {host}", shell=True, stderr=subprocess.STDOUT, timeout=5).decode()
    except subprocess.CalledProcessError as e:
        out = e.output.decode()
    except Exception as e:
        out = str(e)
    return render_template_string(HTML, logged_in=True, user="starship_admin", output=out)

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=80)
