import os
from db import init_db, get_connection, log_action
from auth import register, login, logout, session
from crypto_utils import encrypt_password, decrypt_password

# Clear terminal helper
def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def add_password():
    clear_screen()
    service = input("Service: ")
    pwd = input("Password: ")
    encrypted = encrypt_password(session["fernet_key"], pwd)
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO passwords (user_id, service, encrypted_password) VALUES (?, ?, ?)",
        (session["user_id"], service, encrypted)
    )
    conn.commit()
    conn.close()
    log_action(session["user_id"], f"Added password for {service}")
    print("Saved")
    input("Press Enter to continue...")

def view_passwords():
    clear_screen()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT service, encrypted_password FROM passwords WHERE user_id=?",
        (session["user_id"],)
    )
    rows = cur.fetchall()
    conn.close()
    log_action(session["user_id"], "Viewed passwords")
    if not rows:
        print("No passwords stored")
    else:
        for service, enc in rows:
            try:
                print(service, ":", decrypt_password(session["fernet_key"], enc))
            except:
                print(service, ": [failed]")
    input("\nPress Enter to continue...")

def delete_password():
    clear_screen()
    service = input("Service to delete: ")
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "DELETE FROM passwords WHERE user_id=? AND service=?",
        (session["user_id"], service)
    )
    conn.commit()
    conn.close()
    log_action(session["user_id"], f"Deleted password for {service}")
    print("Deleted if existed")
    input("Press Enter to continue...")

def view_audit_logs():
    clear_screen()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT user_id, action, timestamp FROM audit ORDER BY timestamp DESC")
    logs = cur.fetchall()
    conn.close()
    print("\n=== Audit Logs ===")
    for user_id, action, timestamp in logs:
        print(f"UserID {user_id} | {action} | {timestamp}")
    print("=================\n")
    input("Press Enter to continue...")

def main_menu():
    while True:
        clear_screen()
        print("\nVault Menu")
        print("1. Add password")
        print("2. View passwords")
        print("3. Delete password")
        if session.get("is_admin"):
            print("4. View audit logs")
            print("5. Logout")
            choice = input("Choice: ")
            if choice == "1":
                add_password()
            elif choice == "2":
                view_passwords()
            elif choice == "3":
                delete_password()
            elif choice == "4":
                view_audit_logs()
            elif choice == "5":
                logout()
                break
            else:
                print("Invalid choice")
                input("Press Enter to continue...")
        else:
            print("4. Logout")
            choice = input("Choice: ")
            if choice == "1":
                add_password()
            elif choice == "2":
                view_passwords()
            elif choice == "3":
                delete_password()
            elif choice == "4":
                logout()
                break
            else:
                print("Invalid choice")
                input("Press Enter to continue...")

def main():
    init_db()
    while True:
        clear_screen()
        print("=== Vault CLI ===")
        username = input("Username: ")
        password = input("Password: ")

        if not login(username, password):
            choice = input("User not found or incorrect password. Register instead? (y/n): ")
            if choice.lower() == "y":
                register(username, password)
            continue

        # Mark admin user for audit log access
        session["is_admin"] = username.lower() == "admin"

        main_menu()  # user logged in, show menu

if __name__ == "__main__":
    main()
