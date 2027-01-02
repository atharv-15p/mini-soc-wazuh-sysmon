"""Optional local dashboard hosted by the existing watcher."""
from contextlib import closing
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import threading

if __package__:
    from . import hunt, access, command_center
else:
    import hunt, access, command_center

WEB = Path(__file__).with_name("web")
FILES = {"/center.js": ("center.js", "text/javascript"),
         "/center.css": ("center.css", "text/css"),
         "/compliance.js": ("compliance.js", "text/javascript"),
         "/posture.js": ("posture.js", "text/javascript"),
         "/cases.js": ("cases.js", "text/javascript"),
         "/account.js": ("account.js", "text/javascript"), "/": ("index.html", "text/html"), "/ui.css": ("ui.css", "text/css"),
         "/anomaly.js": ("anomaly.js", "text/javascript"),
         "/soar.js": ("soar.js", "text/javascript"),
         "/hunt.js": ("hunt.js", "text/javascript"),
         "/app.js": ("app.js", "text/javascript")}


def snapshot(db, folder, ir, demo):
    data = {}
    db.execute("BEGIN")
    try:
        for r in db.execute("SELECT * FROM cases ORDER BY id DESC"):
            ticket = r["id"]
            data[ticket] = dict(r, title=ir.TITLES.get(r["rule"], "TCP peer match"),
                                technique=ir.techniques.MAPPING.get(r["rule"]), history=[], hits=[],
                                next=ir.STATES[r["state"]])
        ir.collaboration.populate(db, data)
        for row in db.execute("SELECT ticket,source,indicator FROM matches"):
            data[row[0]]["hits"].append(row[1:])
        for ticket, origin in db.execute("SELECT ticket,origin FROM sequences"):
            data[ticket]["origin"] = origin
        rows = ir.analytics.records(db)
        automation = ir.soar.snapshot(db)
        inventory = ir.fleet.snapshot(db)
        posture = ir.posture.snapshot(db)
        detection = ir.anomaly.snapshot(db)
        now = datetime.now(timezone.utc)
        assessment = command_center.benchmark(db, now)
    finally:
        db.rollback()
    windows = {}
    for days in ir.analytics.WINDOWS:
        stats = ir.analytics.summarize(rows, now, days)
        windows[days] = dict(activity=command_center.activity(rows, now, days, ir.analytics.utc),
                             metrics=ir.analytics.metrics(stats), daily=ir.analytics.buckets(stats, 1),
                             weekly=ir.analytics.buckets(stats, 7), priority=stats["severity"],
                             outcomes=stats["outcomes"], start=str(stats["start"]), end=str(now.date()))
    reports = sorted((p.name for p in folder.glob("report-*.pdf") if
                      re.fullmatch(r"report-\d{4}-\d\d-\d\d.pdf", p.name) and not p.is_symlink()), reverse=True)
    ranking = ir.risk.evaluate(data.values())
    command = command_center.summary(data.values(), inventory, posture, automation, detection, assessment)
    return dict(command=command, cases=list(data.values()), windows=windows, reports=reports, demo=demo, ranking=ranking,
                fleet=inventory, posture=posture, hunts=hunt.saved(db), soar=automation, anomaly=detection,
                mapping=ir.techniques.MAPPING, catalog=ir.techniques.CATALOG,
                status=ir.health(folder), stamp=ir.now())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, data, mime="application/json"):
        if code == 200 and getattr(self, "actor", None):
            self.server.access.record(self.actor, self.path[1:], self.subject)
        if mime == "application/json":
            data = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
                         "frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        srv = self.server
        if self.headers.get("Host") != srv.host:
            return self.send(403, "Invalid host")
        origin = self.headers.get("Origin")
        if origin is not None and origin != srv.url:
            return self.send(403, "Invalid origin")
        if self.command == "GET" and self.path in FILES:
            name, mime = FILES[self.path]
            return self.send(200, (WEB / name).read_bytes(), mime + "; charset=utf-8")
        key = self.headers.get("Authorization", "")
        auth = srv.access
        ir, folder = srv.ir, srv.folder
        self.actor = None
        try:
            if self.command == "GET":
                if self.path == "/setup":
                    return self.send(200, auth.setup())
                user = auth.session(key)
                if not user:
                    return self.send(401, "Sign in again.")
                if self.path == "/users":
                    if user["role"] != "admin":
                        return self.send(403, "Administrator required.")
                    return self.send(200, auth.directory())
                brief = re.fullmatch(r"/briefing-(7|28|84)\.pdf", self.path)
                if brief:
                    with closing(ir.database(folder)) as db:
                        report = snapshot(db, folder, ir, srv.demo)
                    try:
                        return self.send(200, command_center.briefing(report, int(brief[1])), "application/pdf")
                    except ImportError:
                        return self.send(503, "Install the report dependencies to generate a briefing.")
                if self.path == "/compliance":
                    with closing(ir.database(folder)) as db:
                        return self.send(200, ir.compliance.snapshot(db))
                if self.path == "/api":
                    with closing(ir.database(folder)) as db:
                        return self.send(200, dict(snapshot(db, folder, ir, srv.demo), user=user,
                                                   people=auth.people()))
                if self.path == "/anomaly-demo":
                    return self.send(200, ir.anomaly.exercise())
                if re.fullmatch(r"/report-\d{4}-\d\d-\d\d.pdf", self.path):
                    file = folder / self.path[1:]
                    if file.is_file() and not file.is_symlink():
                        return self.send(200, file.read_bytes(), "application/pdf")
            elif self.command == "POST":
                if origin != srv.url or self.headers.get("Content-Type") != "application/json":
                    return self.send(403, "Same-origin JSON required.")
                size = int(self.headers.get("Content-Length", "0"))
                if not 1 <= size <= 8192:
                    return self.send(400, "Invalid request size")
                request = json.loads(self.rfile.read(size))
                if not isinstance(request, dict):
                    return self.send(400, "Invalid request")
                if self.path in ("/setup", "/login"):
                    setup = self.path == "/setup"
                    if setup and not hmac.compare_digest(key.encode(), srv.key):
                        return self.send(403, "Open the private launcher for setup.")
                    try:
                        return self.send(*auth.login(request, setup))
                    except ValueError as exc:
                        return self.send(400, str(exc))
                with auth.lock:
                    user = auth.session(key)
                    if not user:
                        return self.send(401, "Sign in again.")
                    name = user["name"]
                    required = access.REQUIRED.get(self.path)
                    if not required:
                        return self.send(404, "Unavailable")
                    if access.ROLES.index(user["role"]) < access.ROLES.index(required):
                        auth.record(name, "denied", self.path)
                        return self.send(403, "Your role cannot perform this action.")
                    if self.path == "/logout":
                        auth.sessions.pop(key, None)
                        auth.record(name, "logout")
                        return self.send(200, True)
                    if self.path in ("/users", "/password"):
                        try:
                            return self.send(200, auth.manage(name, request, self.path == "/password"))
                        except ValueError as exc:
                            return self.send(400, str(exc))
                    self.actor = name
                    self.subject = str(request["id"]) if type(request.get("id")) is int else ""
                    return self.operation(ir, folder, srv, request)
            return self.send(404, "Unavailable")
        except (ValueError, TypeError, OverflowError, KeyError):
            return self.send(400, "Check the current case state, note and closure outcome.")
        except Exception:
            return self.send(500, "Check local storage and reporting dependencies.")

    def operation(self, ir, folder, srv, request):
        with closing(ir.database(folder)) as db:
            if self.path == "/remediation":
                try:
                    return self.send(200, ir.posture.change(db, self.actor, request, ir.now()))
                except ValueError as exc:
                    return self.send(409, str(exc))
            if self.path == "/case":
                try:
                    return self.send(200, ir.collaboration.change(db, self.actor, srv.access.people(),
                                                                  request, ir.now()))
                except ValueError as exc:
                    return self.send(409, str(exc))
            if self.path == "/endpoint":
                try:
                    return self.send(200, ir.fleet.manage(db, request))
                except (ValueError, KeyError, TypeError, AttributeError):
                    return self.send(400, "Check the endpoint, group and importance.")
            if self.path == "/hunt":
                try:
                    return self.send(200, hunt.change(db, request))
                except (ValueError, KeyError, TypeError):
                    return self.send(400, "Check the hunt name, filters and dates.")
            if self.path == "/soar":
                try:
                    return self.send(200, ir.soar.action(db, request, ir))
                except ValueError as err:
                    return self.send(400, str(err))
            if self.path == "/context":
                if srv.demo:
                    return self.send(403, "Live lookup is disabled for demo cases.")
                try:
                    return self.send(200, hunt.context(db, ir))
                except (OSError, ir.subprocess.SubprocessError):
                    return self.send(503, "Wazuh unavailable. Stored cases are still searchable.")
            if self.path == "/transition":
                ticket, state, note = request["id"], request["state"], request["note"]
                if type(ticket) is not int or not isinstance(note, str) or not isinstance(state, str):
                    return self.send(400, "Invalid case data")
                try:
                    ir.transition(db, ticket, state, note, request.get("outcome") or None,
                                  self.actor, request.get("revision"))
                except ValueError as exc:
                    return self.send(400, str(exc))
                return self.send(200, True)
            if self.path == "/report":
                path = ir.analytics.generate(db, folder, srv.demo, ir.atomic_write, force=True)
                return self.send(200, path.name)

    do_POST = do_GET


class Dashboard(ThreadingHTTPServer):
    allow_reuse_address = False

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(10)
        return sock, address

    def __init__(self, folder, ir, demo):
        self.access = access.Access(folder)
        super().__init__(("127.0.0.1", 0), Handler)
        self.folder, self.ir, self.demo = folder, ir, demo
        self.host = f"127.0.0.1:{self.server_port}"
        self.url = "http://" + self.host
        token = secrets.token_urlsafe(32)
        self.key = ("Bearer " + token).encode()
        self.launch = folder / "Launch.html"
        try:
            ir.atomic_write(self.launch, '<!doctype html><meta name="referrer" content="no-referrer">'
                            f'<meta http-equiv="refresh" content="0;url={self.url}/#{token}">'
                            f'<title>Mini SOC</title><a href="{self.url}/#{token}">Open Mini SOC</a>')
            threading.Thread(target=self.serve_forever, daemon=True).start()
        except Exception:
            self.server_close()
            raise

    def stop(self):
        self.shutdown()
        self.server_close()
        self.launch.unlink(missing_ok=True)
