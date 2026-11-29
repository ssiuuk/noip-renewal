"""Tiny stand-in for No-IP's login / 2FA / DNS records pages, using the same
element IDs the real site uses. Scenario via MOCK_SCENARIO:
  normal | email | stuck | nobutton | none
Also records webhook POSTs at /hook to hooks.log."""
import os, sys, json, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pyotp
pyotp.OTP.min_secret_length_bits = 0

SECRET = "JBSWY3DPEHPK3PXP"
SCEN = os.getenv("MOCK_SCENARIO", "normal")
STATE_FILE = os.getenv("MOCK_STATE", "/tmp/mock_state.json")
HOOKS = os.getenv("MOCK_HOOKS", "/tmp/hooks.log")


def load():
    if os.path.exists(STATE_FILE):
        return json.load(open(STATE_FILE))
    needs = SCEN != "none"
    return {"hosts": {"home-a.ddns.net": needs, "cams.hopto.org": needs, "fine.ddns.net": False},
            "sessions": [], "logins": 0}


def save(s): json.dump(s, open(STATE_FILE, "w"))


def page(body):
    return f"<!doctype html><html><head><title>mock</title></head><body>{body}</body></html>"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, body="", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def cookies(self):
        c = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1); c[k] = v
        return c

    def authed(self):
        return self.cookies().get("sess") in load()["sessions"]

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}

    def login_page(self, err=""):
        e = f'<div class="alert-danger">{err}</div>' if err else ""
        return page(f'''{e}<form method="post" action="/login">
          <input id="username" name="u"><input id="password" name="p" type="password">
          <button id="clogs-captcha-button" type="submit">Log In</button></form>''')

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            return self.send(200, self.login_page())
        if path == "/2fa":
            if SCEN == "email":
                return self.send(200, page('<form method="post" action="/2fa"><div id="otp-input">'
                    + "".join('<input maxlength=1>' for _ in range(6))
                    + '</div><button name="submit">Verify</button></form>'))
            return self.send(200, page('<form method="post" action="/2fa">'
                '<input id="challenge_code" name="code"><button name="submit" type="submit">Verify</button></form>'))
        if path == "/dashboard":
            if not self.authed(): return self.send(302, "", {"Location": "/login"})
            return self.send(200, page('<div id="main-wrapper"><a class="nav-link">DNS</a></div>'))
        if path == "/dns/records":
            if not self.authed(): return self.send(302, "", {"Location": "/login?ref_url=records"})
            s = load(); banners = ""
            for i, (h, needs) in enumerate(s["hosts"].items()):
                if needs:
                    btn = "" if SCEN == "nobutton" else \
                        f'<button onclick="fetch(\'/api/confirm?host={h}\',{{method:\'POST\'}})">Confirm</button>'
                    banners += f'<div id="expiration-banner-hostname-{i}"><h4>Expires in 5 days - {h}</h4>{btn}</div>'
            rows = "".join(f"<tr><td>{h}</td></tr>" for h in s["hosts"])
            return self.send(200, page(f'<div id="main-wrapper"><div id="zone-collection-wrapper">{banners}<table>{rows}</table></div></div>'))
        self.send(404, "nope")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if path == "/hook":
            with open(HOOKS, "a") as f: f.write(json.dumps(self.form()) + "\n")
            return self.send(200, "ok")
        if path == "/login":
            f = self.form()
            if f.get("u") == "sam@example.com" and f.get("p") == "pa ss":
                return self.send(302, "", {"Location": "/2fa", "Set-Cookie": "pre=1; Path=/"})
            return self.send(200, self.login_page("Invalid username or password"))
        if path == "/2fa":
            f = self.form()
            if pyotp.TOTP(SECRET).verify(f.get("code", ""), valid_window=1):
                s = load(); sid = f"s{len(s['sessions'])}"; s["sessions"].append(sid); s["logins"] += 1; save(s)
                return self.send(302, "", {"Location": "/dashboard", "Set-Cookie": f"sess={sid}; Path=/"})
            return self.send(200, page('<div class="alert-danger">Invalid code</div><form method="post" action="/2fa">'
                '<input id="challenge_code" name="code"><button name="submit" type="submit">Verify</button></form>'))
        if path == "/api/confirm":
            if SCEN != "stuck":
                s = load(); s["hosts"][q["host"][0]] = False; save(s)
            return self.send(200, "ok")
        self.send(404, "nope")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
