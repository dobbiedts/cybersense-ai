"""
CyberSense AI - demo shop.

A small, realistic-looking shop that sits behind ModSecurity and the AI gate,
so attacks can be typed into a real search box during a demo. It has no
database: the routes only exist to be protected. Everything it echoes back
is HTML-escaped, so the shop itself is not vulnerable.

Routes (unchanged from the original demo app, plus pages for browsers):
    /            home page with search and products
    /search?q=   search results
    /product?id= product page
    /login       GET form, POST sign-in (demo only)
    /health      health check for Docker
"""
from flask import Flask, Response, jsonify, request
from markupsafe import escape

app = Flask(__name__)

PRODUCTS = [
    {"id": 1, "name": "Wireless Headphones", "price": 79.99, "tag": "Audio",
     "blurb": "Over-ear, 30-hour battery, active noise cancelling."},
    {"id": 2, "name": "14-inch Laptop", "price": 649.00, "tag": "Computers",
     "blurb": "16 GB RAM, 512 GB SSD, all-day battery."},
    {"id": 3, "name": "Mechanical Keyboard", "price": 89.50, "tag": "Accessories",
     "blurb": "Hot-swappable switches, backlit, USB-C."},
    {"id": 4, "name": "4K Monitor", "price": 279.00, "tag": "Displays",
     "blurb": "27-inch IPS panel, HDR, height-adjustable stand."},
    {"id": 5, "name": "Smart Speaker", "price": 49.99, "tag": "Audio",
     "blurb": "Voice assistant, multi-room audio."},
    {"id": 6, "name": "Webcam HD", "price": 39.99, "tag": "Accessories",
     "blurb": "1080p, auto-focus, privacy shutter."},
]

CSS = """
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2733;background:#f5f7f9}
header{background:#14324a;color:#fff;padding:14px 24px;display:flex;gap:20px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none}.logo{font-weight:800;font-size:20px;letter-spacing:.3px}
form.search{flex:1;display:flex;gap:8px;min-width:240px}form.search input{flex:1;padding:9px 12px;border-radius:6px;border:0;font-size:15px}
button{background:#f0a030;color:#1d2733;border:0;border-radius:6px;padding:9px 16px;font-weight:700;cursor:pointer}
main{max-width:1000px;margin:24px auto;padding:0 16px}h1{font-size:22px;margin:0 0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:16px}
.card{background:#fff;border-radius:10px;padding:16px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.card a{color:inherit;text-decoration:none}.thumb{height:110px;border-radius:8px;background:linear-gradient(135deg,#d7e3ee,#eef3f7);display:flex;align-items:center;justify-content:center;color:#6b7b8a;font-weight:600;margin-bottom:10px}
.price{font-weight:800;color:#14324a}.tag{font-size:12px;color:#6b7b8a}.muted{color:#6b7b8a}
.notice{background:#fff;border-left:4px solid #f0a030;padding:12px 16px;border-radius:6px;margin-bottom:16px}
label{display:block;margin:12px 0 4px;font-weight:600}input.field{width:100%;max-width:340px;padding:9px 12px;border:1px solid #c9d3dc;border-radius:6px;font-size:15px}
footer{text-align:center;color:#6b7b8a;font-size:13px;margin:40px 0}
"""


def page(title, body, status=200):
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | TechNest</title><link rel="stylesheet" href="/shop.css"></head>
<body>
<header>
  <a class="logo" href="/">TechNest</a>
  <form class="search" action="/search" method="get">
    <input name="q" placeholder="Search products" aria-label="Search products">
    <button type="submit">Search</button>
  </form>
  <a href="/login">Sign in</a>
</header>
<main>{body}</main>
<footer>TechNest is a demo shop protected by CyberSense AI. No real products or accounts.</footer>
</body></html>"""
    resp = Response(html, status=status, mimetype="text/html")
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def product_cards(items):
    if not items:
        return '<p class="muted">No products found.</p>'
    cards = []
    for p in items:
        cards.append(f"""<div class="card"><a href="/product?id={p['id']}">
  <div class="thumb">{escape(p['tag'])}</div>
  <strong>{escape(p['name'])}</strong>
  <div class="tag">{escape(p['blurb'])}</div>
  <div class="price">£{p['price']:.2f}</div></a></div>""")
    return '<div class="grid">' + "".join(cards) + "</div>"


@app.route("/shop.css")
def shop_css():
    return Response(CSS, mimetype="text/css")


@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/")
def home():
    return page("Home", "<h1>Popular right now</h1>" + product_cards(PRODUCTS))


@app.route("/search")
def search():
    q = request.args.get("q", "").strip()
    words = [w for w in q.lower().split() if w]
    found = [p for p in PRODUCTS
             if words and any(w in (p["name"] + " " + p["tag"] + " " + p["blurb"]).lower() for w in words)]
    heading = f"Results for &ldquo;{escape(q)}&rdquo;" if q else "Search"
    return page("Search", f"<h1>{heading}</h1>" + product_cards(found))


@app.route("/product")
def product():
    raw = request.args.get("id", "")
    try:
        pid = int(raw)
    except ValueError:
        return page("Not found", '<div class="notice">That product id is not valid.</div>', 400)
    match = next((p for p in PRODUCTS if p["id"] == pid), None)
    if not match:
        return page("Not found", '<div class="notice">Product not found.</div>', 404)
    body = f"""<div class="card"><div class="thumb">{escape(match['tag'])}</div>
<h1>{escape(match['name'])}</h1><p>{escape(match['blurb'])}</p>
<p class="price">£{match['price']:.2f}</p><button type="button">Add to basket</button></div>"""
    return page(match["name"], body)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        message = '<div class="notice">Invalid username or password. (This demo shop has no real accounts.)</div>'
    body = f"""<h1>Sign in</h1>{message}
<form method="post" action="/login" class="card">
  <label for="u">Username</label><input class="field" id="u" name="username" autocomplete="username">
  <label for="p">Password</label><input class="field" id="p" name="password" type="password" autocomplete="current-password">
  <p><button type="submit">Sign in</button></p>
</form>"""
    return page("Sign in", body)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)