import sqlite3

conn = sqlite3.connect("recipes.db")
row = conn.execute(
    "SELECT id, username, email, password_hash FROM users WHERE username = ?",
    ("tyler",),
).fetchone()
print(row)
conn.close()