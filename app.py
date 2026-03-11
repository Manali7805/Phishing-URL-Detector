from flask import Flask, render_template, request, redirect, url_for, flash
from urllib.parse import urlparse
import re
import time
from werkzeug.security import generate_password_hash, check_password_hash
from model import db, User   # database imported

app = Flask(__name__)
app.secret_key = "secret123"  

# ---------------------- DATABASE CONFIG ----------------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

# Create DB Tables
with app.app_context():
    db.create_all()

# ---------------------- HOME PAGE ----------------------
@app.route("/")
def home():
    flash("👋 Welcome to PhishShield!", "success")   # ★ FLASH MESSAGE
    return render_template("home.html")

# ---------------------- LOGIN ----------------------
@app.route("/login", methods=["POST"])
def login():
    email = request.form["email"]
    password = request.form["password"]

    # ADMIN LOGIN
    if email == "admin@gmail.com" and password == "12345":
        flash("Login Successful! Redirecting...", "success")
        return redirect(url_for("url_detector"))

    # USER LOGIN
    user = User.query.filter_by(email=email).first()

    if user and check_password_hash(user.password_hash, password):
        flash("✨ User Login Successful!", "success")
        return redirect(url_for("url_detector"))
    else:
        flash("❌ Wrong email or password!", "error")
        return redirect(url_for("home"))


# ---------------------- SIGNUP PAGE ----------------------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]

        existing = User.query.filter_by(email=email).first()
        if existing:
            flash("⚠ Email already exists! Try login.", "error")
            return redirect(url_for("signup"))

        hashed_pw = generate_password_hash(password)

        new_user = User(username=username, email=email, password_hash=hashed_pw)

        db.session.add(new_user)
        db.session.commit()

        flash("🎉 Account created successfully! Login now.", "success")
        return redirect(url_for("home"))

    return render_template("signup.html")


# ---------------------- ABOUT PAGE ----------------------
@app.route("/about")
def about():
    return render_template("about.html")


# ---------------------- CONTACT PAGE ----------------------
@app.route("/contact")
def contact():
    return render_template("contact.html")

@app.route("/submit_contact", methods=["POST"])
def submit_contact():
    name = request.form.get("name")
    email = request.form.get("email")
    message = request.form.get("message")

    print(f"Message from {name} ({email}): {message}")
    flash("✅ Thank you! Your message has been sent.", "success")
    return redirect(url_for("contact"))


# ---------------------- URL DETECTOR LOGIC ----------------------
def is_suspicious(url):
    url = url.lower()
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return True, "URL is not secure (missing HTTPS)."
    if "@" in url:
        return True, "URL contains '@' symbol — suspicious."
    ip_pattern = r"(\d{1,3}\.){3}\d{1,3}"
    if re.search(ip_pattern, parsed.netloc):
        return True, "Uses IP address instead of domain name."
    if parsed.netloc.count('-') >= 2 or parsed.netloc.count('.') > 3:
        return True, "Too many subdomains or hyphens — possible spoofing."
    if len(parsed.netloc) > 40:
        return True, "Unusually long domain name — may be suspicious."

    phishing_keywords = ["secure", "update", "confirm", "free", "bonus",
                         "verify", "account", "login"]

    if any(keyword in url for keyword in phishing_keywords):
        return True, "Contains common phishing keywords."

    return False, "URL appears safe."


@app.route("/url_detector", methods=["GET", "POST"])
def url_detector():
    result = None
    message = None

    if request.method == "POST":
        url = request.form["url"].strip()
        if not url.startswith("http"):
            url = "https://" + url

        time.sleep(1.5)

        suspicious, reason = is_suspicious(url)

        if suspicious:
            result = "⚠️ Phishing Detected!"
            message = reason
        else:
            result = "✅ URL Looks Safe"
            message = reason

    return render_template("url_detector.html", result=result, message=message)


# ---------------------- RUN APP ----------------------
if __name__ == "__main__":
    app.run(debug=True, port=5000)
