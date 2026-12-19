"""Creates the two databases: vuln.db (plaintext passwords) and secure.db (argon2 hashes)."""
import sqlite3
from argon2 import PasswordHasher
from common import db_path

USERS = [("alice", "sunshine1", "customer", 1000.0),
         ("bob", "bobpass99", "customer", 500.0),
         ("admin", "S3cretAdm!n", "admin", 99999.0)]

SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS transactions;
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, balance REAL);
CREATE TABLE transactions(id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, amount REAL, memo TEXT);
"""

def build(dbfile, hashed):
    ph = PasswordHasher()
    con = sqlite3.connect(db_path(dbfile))
    con.executescript(SCHEMA)
    for u, p, role, bal in USERS:
        stored = ph.hash(p) if hashed else p
        con.execute("INSERT INTO users(username,password,role,balance) VALUES (?,?,?,?)", (u, stored, role, bal))
    con.execute("INSERT INTO transactions(sender,receiver,amount,memo) VALUES ('alice','bob',25,'lunch')")
    con.commit()
    con.close()
    print(f"  [init] {dbfile}: {len(USERS)} users, passwords {'argon2-hashed' if hashed else 'PLAINTEXT'}")

if __name__ == "__main__":
    build("vuln.db", hashed=False)
    build("secure.db", hashed=True)
