from db import get_connection, log_action
from crypto_utils import create_wrapped_fernet, verify_password, unwrap_fernet

session = {"user_id": None, "fernet_key": None, "is_admin": False}

def register(username: str, password: str):
    conn = get_connection()
    cur = conn.cursor()
    salt, verifier, wrapped = create_wrapped_fernet(password)
    try:
        cur.execute(
            "INSERT INTO users (username, salt, password_verifier, wrapped_fernet_key) VALUES (?, ?, ?, ?)",
            (username, salt, verifier, wrapped)
        )
        conn.commit()
        print("Registered")
        log_action(None, f"User registered: {username}")
    except:
        print("Username exists")
    finally:
        conn.close()

def login(username: str, password: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, salt, password_verifier, wrapped_fernet_key FROM users WHERE username=?",
        (username,)
    )
    user = cur.fetchone()
    conn.close()

    if not user:
        log_action(None, f"Failed login attempt for {username}")
        print("User not found")
        return False

    user_id, salt, verifier, wrapped = user
    if not verify_password(password, verifier, salt):
        log_action(user_id, "Failed login attempt")
        print("Incorrect password")
        return False

    try:
        fernet_key = unwrap_fernet(password, salt, wrapped)
        session["user_id"] = user_id
        session["fernet_key"] = fernet_key
        log_action(user_id, "Login successful")
        print("Login successful")
        return True
    except:
        log_action(user_id, "Failed decryption on login")
        print("Decryption failed")
        return False

def logout():
    if session["user_id"]:
        log_action(session["user_id"], "Logout")
    session["user_id"] = None
    session["fernet_key"] = None
    session["is_admin"] = False
