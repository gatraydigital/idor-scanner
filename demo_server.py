from flask import Flask, request, redirect, session

app = Flask(__name__)
app.secret_key = "demo-only-not-a-real-secret"

USERS = {
    1: {"name": "Alice", "email": "alice@example.com", "orders": ["Blue jumper - £24"]},
    2: {"name": "Bob", "email": "bob@example.com", "orders": ["Red scarf - £12"]},
    3: {"name": "Carol", "email": "carol@example.com", "orders": ["Green hat - £18"]},
    4: {"name": "Dan", "email": "dan@example.com", "orders": ["Black boots - £45"]},
    5: {"name": "Eve", "email": "eve@example.com", "orders": ["White socks - £6"]},
}


@app.route("/login/<int:user_id>")
def login(user_id):
    if user_id not in USERS:
        return "no such user", 404
    session["user_id"] = user_id
    return f"logged in as {USERS[user_id]['name']} — now visit /account?id={user_id}"


@app.route("/account")
def account():
    user_id = request.args.get("id", type=int)
    if user_id is None:
        return "missing ?id=", 400
    user = USERS.get(user_id)
    if not user:
        return "no such account", 404
    return (
        f"<h1>{user['name']}</h1>"
        f"<p>Email: {user['email']}</p>"
        f"<p>Orders: {', '.join(user['orders'])}</p>"
    )


@app.route("/")
def index():
    return (
        "Demo shop (vulnerable on purpose, local only).<br>"
        "1. Visit <a href='/login/2'>/login/2</a> to log in as Bob.<br>"
        "2. Then try <a href='/account?id=2'>/account?id=2</a> (yours), "
        "then <a href='/account?id=1'>/account?id=1</a> (Alice's). "
        "It shows her account with no check. That is the bug."
    )


if __name__ == "__main__":
    app.run(port=5000)
