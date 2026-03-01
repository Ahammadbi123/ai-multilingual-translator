from flask import Flask, redirect, url_for, session, render_template, request
from flask import session
from flask_sqlalchemy import SQLAlchemy
from deep_translator import GoogleTranslator
from flask import request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
import os

# -------------------------
# LOAD ENV
# -------------------------
load_dotenv()

app = Flask(__name__)
app.secret_key =("supersecretkey986")

# -------------------------
# DATABASE CONFIG
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# -------------------------
# USER MODEL
# -------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    email = db.Column(db.String(100))
    password = db.Column(db.String(200))

with app.app_context():
    db.create_all()

# -------------------------
# GOOGLE OAUTH SETUP
# -------------------------
oauth = OAuth(app)

google = oauth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'}
)

# -------------------------
# HOME
# -------------------------
@app.route("/")
def home():
    return render_template("home.html")

# -------------------------
# REGISTER
# -------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["first_name"] + " " + request.form["last_name"]
        email = request.form["email"]
        password = generate_password_hash(request.form["password"])

        new_user = User(name=name, email=email, password=password)
        db.session.add(new_user)
        db.session.commit()

        return redirect(url_for("login"))

    return render_template("register.html")

# -------------------------
# LOGIN
# -------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):
            session["logged_in"] = True
            session["user_name"] = user.name
            session["user_email"] = user.email
            return redirect(url_for("dashboard"))

        return "Invalid credentials"

    return render_template("login.html")





# -------------------------
# FORGOT PASSWORD
# -------------------------
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]

        user = User.query.filter_by(email=email).first()

        if user:
            # Direct redirect to reset page (simple method)
            return redirect(url_for("reset_password", email=email))
        else:
            return "Email not found"

    return render_template("forgot.html")


# -------------------------
# RESET PASSWORD
# -------------------------
@app.route("/reset-password/<email>", methods=["GET", "POST"])
def reset_password(email):
    user = User.query.filter_by(email=email).first()

    if not user:
        return "Invalid user"

    if request.method == "POST":
        new_password = generate_password_hash(request.form["password"])
        user.password = new_password
        db.session.commit()

        return redirect(url_for("login"))

    return render_template("reset_password.html", email=email)

# -------------------------
# GOOGLE LOGIN
# -------------------------
@app.route("/login/google")
def google_login():
    redirect_uri = url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/login/google/authorized")
def google_callback():
    token = google.authorize_access_token()

    if not token:
        return "Google authentication failed"

    userinfo = token.get("userinfo")

    if not userinfo:
        return "Failed to fetch user info"

    session["logged_in"] = True
    session["user_name"] = userinfo.get("name")
    session["user_email"] = userinfo.get("email")

    return redirect(url_for("dashboard"))



# -------------------------
# -------------------------
# DASHBOARD
# -------------------------
@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        name=session.get("user_name"),
        email=session.get("user_email")
    )


# Translator UI Page
@app.route("/translator")
def translator_page():
    return render_template("translate.html")

# Translation API
@app.route("/translate", methods=["POST"])
def translate():
    data = request.json
    text = data["text"]
    target = data["target"]

    translated = GoogleTranslator(source='auto', target=target).translate(text)
    return jsonify({"translated": translated})


#--------------------------------------------------------------
# LOGOUT
# -------------------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/profile")
def profile():

    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("instance/database.db")
    cursor = conn.cursor()

    cursor.execute("SELECT name, email FROM users WHERE id = ?", (session["user_id"],))
    user = cursor.fetchone()

    conn.close()

    return render_template("profile.html", user=user)

# -------------------------
# RUN
# -------------------------
if __name__ == "__main__":
    app.run(debug=True)