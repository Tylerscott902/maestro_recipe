
"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes.
"""

import sqlite3
import os
import jwt

from functools import wraps
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta, timezone
from flask import Flask, g, jsonify, request


load_dotenv()
JWT_SECRET = os.getenv("JWT_SECRET")

if JWT_SECRET is None:
    raise RuntimeError("JWT_SECRET is not set")


DATABASE = "recipes.db"

app = Flask(__name__)


def hash_password(password: str) -> str:
    return generate_password_hash(password)


# Authentication decorator
def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization")

        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({
                "error": "Missing or invalid Authorization header"
            }), 401

        token = auth_header.split(" ", 1)[1]

        try:
            payload = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=["HS256"]
            )
        except jwt.ExpiredSignatureError:
            return jsonify({
                "error": "Token expired. Please log in again."
            }), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        user_id = payload.get("sub")
        role = payload.get("role", "user")

        if not user_id:
            return jsonify({"error": "Invalid token payload"}), 401

        g.user_id = user_id
        g.role = role

        return f(*args, **kwargs)

    return wrapper


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# Add owner_id to existing recipes table if it does not exist
def migrate_database():
    db = sqlite3.connect(DATABASE)
    columns = db.execute("PRAGMA table_info(recipes)").fetchall()

    if "owner_id" not in [column[1] for column in columns]:
        db.execute(
            "ALTER TABLE recipes ADD COLUMN owner_id INTEGER REFERENCES users(id)"
        )
        db.commit()

    db.close()


migrate_database()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute(
        "SELECT * FROM recipes ORDER BY id"
    ).fetchall()

    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?",
        (recipe_id,)
    ).fetchone()

    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
@require_auth
def create_recipe():
    print("AUTH user_id:", g.user_id)

    data = request.get_json(silent=True)

    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({
            "error": "title and ingredients are required"
        }), 400

    db = get_db()

    try:
        cur = db.execute(
            "INSERT INTO recipes "
            "(title, ingredients, instructions, is_public, owner_id) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                g.user_id,
            ),
        )
        db.commit()

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "a recipe with that title already exists"
        }), 409

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?",
        (cur.lastrowid,)
    ).fetchone()

    return jsonify(recipe_to_dict(row)), 201


@app.patch("/recipes/<int:recipe_id>")
@require_auth
def update_recipe(recipe_id):
    db = get_db()

    # Check that the recipe exists
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?",
        (recipe_id,)
    ).fetchone()

    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    # Admin or owner authorization
    if g.role != "admin" and str(row["owner_id"]) != str(g.user_id):
        return jsonify({
            "error": "forbidden: you do not own this recipe"
        }), 403

    data = request.get_json(silent=True)
    print("RAW JSON DATA:", data)

    if not data:
        return jsonify({"error": "a JSON body is required"}), 400

    fields, values = [], []

    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])

    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)

    if not fields:
        return jsonify({"error": "nothing to update"}), 400

    values.append(recipe_id)

    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?",
            values
        )
        db.commit()

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "a recipe with that title already exists"
        }), 409

    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?",
        (recipe_id,)
    ).fetchone()

    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
@require_auth
def delete_recipe(recipe_id):
    db = get_db()

    # Check that the recipe exists
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?",
        (recipe_id,)
    ).fetchone()

    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    # Admin or owner authorization
    if g.role != "admin" and str(row["owner_id"]) != str(g.user_id):
        return jsonify({
            "error": "forbidden: you do not own this recipe"
        }), 403

    cur = db.execute(
        "DELETE FROM recipes WHERE id = ?",
        (recipe_id,)
    )
    db.commit()

    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404

    return "", 204


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}

    print("CONTENT TYPE:", request.content_type)
    print("RAW BODY:", request.get_data(as_text=True))
    print("PARSED JSON:", data)

    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = (data.get("password") or "").strip()

    if not username:
        return jsonify({"error": "username is required"}), 400

    if not email:
        return jsonify({"error": "email is required"}), 400

    if not password:
        return jsonify({"error": "password is required"}), 400

    password_hash = hash_password(password)

    db = get_db()

    try:
        cur = db.execute(
            """
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (username, email, password_hash),
        )
        db.commit()

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "username or email already in use"
        }), 409

    return jsonify({
        "id": cur.lastrowid,
        "username": username,
        "email": email,
    }), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({
            "error": "username and password are required"
        }), 400

    db = get_db()

    user = db.execute(
        "SELECT id, username, password_hash, role "
        "FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({
            "error": "Invalid username or password"
        }), 401

    # Generate JWT after successful authentication
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=10)

    payload = {
        "sub": str(user["id"]),
        "username": user["username"],
        "role": user["role"],
        "exp": expires_at
    }

    token = jwt.encode(
        payload,
        JWT_SECRET,
        algorithm="HS256"
    )

    return jsonify({
        "id": user["id"],
        "username": user["username"],
        "token": token
    }), 200


if __name__ == "__main__":
    app.run(debug=True)
