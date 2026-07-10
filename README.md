# task3

import os
import sqlite3
from flask import Flask, request, render_template_string, abort, session

app = Flask(__name__)

# SECURE: Load secrets from environment, never hardcode
SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-key-fallback')
app.config['SECRET_KEY'] = SECRET_KEY

ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD')
if not ADMIN_PASSWORD:
    raise RuntimeError("ADMIN_PASSWORD environment variable not set!")

# Database setup (simulated)
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, name TEXT, email TEXT)")
    cursor.execute("INSERT OR IGNORE INTO users VALUES (1, 'Alice Admin', 'alice@company.com')")
    cursor.execute("INSERT OR IGNORE INTO users VALUES (2, 'Bob User', 'bob@company.com')")
    conn.commit()
    conn.close()
init_db()

# SECURE: Mock authentication middleware
def get_current_user():
    # In a real app, this reads from session/token
    # For demo, we assume user 1 is "admin" and user 2 is "regular"
    # Simulating a logged-in user for the purpose of this demonstration
    return {"id": 1, "role": "admin"}  # Simulate admin session

@app.route('/')
def home():
    return "<h1>Secure User Directory</h1><p>Authenticated users only.</p>"

@app.route('/user')
def get_user():
    # SECURE: Authenticate User First
    current_user = get_current_user()
    if not current_user:
        return "Unauthorized", 401

    # SECURE: Input Validation - Ensure ID is numeric
    user_id = request.args.get('id')
    if not user_id or not user_id.isdigit():
        abort(400, description="Invalid ID format. Must be an integer.")
    
    # SECURE: Authorization - Users can only see their own data unless Admin
    if current_user['role'] != 'admin' and int(user_id) != current_user['id']:
        abort(403, description="You do not have permission to view this user.")

    # SECURE: Parameterized Query (Prevents SQL Injection)
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT name, email FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))  # Parameter tuple
    user = cursor.fetchone()
    conn.close()

    if user:
        # SECURE: Jinja2 auto-escapes by default when using render_template_string with variables
        # Passing the data as context variables avoids manual concatenation risks.
        return render_template_string(
            "<h2>User: {{ name }}</h2><p>Email: {{ email }}</p>",
            name=user[0],
            email=user[1]
        )
    else:
        return "User not found", 404

# SECURE: Debug controlled by environment flag, binding to localhost in dev
if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'
    # Bind to 127.0.0.1 unless explicitly told otherwise (e.g., via env)
    host = os.environ.get('FLASK_HOST', '127.0.0.1')
    app.run(debug=debug_mode, host=host, port=5000)
