import sqlite3

def init_db():
    conn = sqlite3.connect("vault.db")
    cur = conn.cursor()

    # Users table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        salt BLOB NOT NULL,
        password_verifier BLOB NOT NULL,
        wrapped_fernet_key BLOB NOT NULL
    )
    """)

    # Passwords table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS passwords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        service TEXT NOT NULL,
        encrypted_password BLOB NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    # Audit table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    conn.commit()
    conn.close()

def get_connection():
    return sqlite3.connect("vault.db")

def log_action(user_id, action):
    conn = sqlite3.connect("vault.db")
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO audit (user_id, action) VALUES (?, ?)",
        (user_id, action)
    )
    conn.commit()
    conn.close()
