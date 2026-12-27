import hashlib
import hmac
import sqlite3
import getpass
import secrets
import sys
from contextlib import closing


DB_PATH = "users.db"
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1


def initialize_database(db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL
                )
                """
            )


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)

    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password, encoded_hash):
    try:
        algorithm, n, r, p, salt_hex, digest_hex = encoded_hash.split("$")
        if algorithm != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, OverflowError):
        return False


def login(username, password, db_path=DB_PATH):
    if not username or not password:
        print("Invalid Login")
        return False

    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

    authenticated = row is not None and verify_password(password, row[0])
    print("Login Successful" if authenticated else "Invalid Login")
    return authenticated


def register(username, password, db_path=DB_PATH):
    username = username.strip()
    if not username or not password:
        print("Username and password cannot be empty.")
        return False

    try:
        with closing(sqlite3.connect(db_path)) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, hash_password(password)),
                )
        print("Account created successfully.")
        return True
    except sqlite3.IntegrityError:
        print("That username is already in use.")
        return False


def prompt_password(prompt):
    if sys.stdin.isatty():
        return getpass.getpass(prompt)

    print("Warning: This session cannot hide password input; typed characters will be visible.")
    return input(prompt)


def main():
    initialize_database()

    while True:
        print("\n1. Create account")
        print("2. Login")
        print("3. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            username = input("Enter a new username: ").strip()
            password = prompt_password("Enter new password: ")
            confirmation = prompt_password("Confirm new password: ")
            if password != confirmation:
                print("Passwords do not match.")
            else:
                register(username, password)
        elif choice == "2":
            username = input("Enter username: ").strip()
            password = prompt_password("Enter password: ")
            print("Checking credentials...")
            login(username, password)
        elif choice == "3":
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()