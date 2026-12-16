"""A real HTTP server for the Esplora tests: a process of its own, of the
standard library alone, on 127.0.0.1, that answers each route with a body
recorded from public Esplora and logs each path it is asked.

    python -I tests/recorded_server.py LOG

Its first line of stdin is a JSON object of sites, each a JSON object of
routes, each route [status, body], or [status, body, seconds] for one
the server answers only after waiting so many seconds, a POST route named
"POST /route":

    {"signet": {"/block-height/0": [200, "00000008..."]}}

It then prints the port it listens on. A client reads one of them through
the base URL http://127.0.0.1:PORT/SITE/TOKEN, where TOKEN is any word the
test picks, so each client's paths in LOG are its own. A route its SITE does
not hold answers 404. Each path is written to LOG, one a line, before its
answer is sent, so the path of every answer a client read is in LOG. The
server stops when its stdin closes, so it never outlives the test that
started it.
"""

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

type Sites = dict[str, dict[str, tuple[int, str, float]]]


def answer(sites: Sites, path: str, method: str = "GET") -> tuple[int, str, float]:
    """The status, body and wait of the route a path names under
    /SITE/TOKEN; a POST route is held as "POST /route"."""
    _, site, _, route = (path.split("/", 3) + ["", "", ""])[:4]
    key = "/" + route if method == "GET" else f"{method} /{route}"
    return sites.get(site, {}).get(key, (404, "not found", 0.0))


def main() -> None:
    log = Path(sys.argv[1])
    agents = log.with_name(log.name + ".agents")
    sites: Sites = {
        site: {
            route: (given[0], given[1], given[2] if len(given) > 2 else 0.0)
            for route, given in routes.items()
        }
        for site, routes in json.loads(sys.stdin.readline()).items()
    }
    lock = threading.Lock()

    class Answers(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            agent = self.headers.get("User-Agent", "")
            with lock, log.open("a", encoding="ascii") as kept:
                kept.write(self.path + "\n")
            # The User-Agent each path was asked with, in a log of its own.
            with lock, agents.open("a", encoding="utf-8") as kept:
                kept.write(f"{self.path} {agent}\n")
            self.reply(*answer(sites, self.path))

        def do_POST(self) -> None:
            # The path and the body it was sent, on one line.
            sent = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            with lock, log.open("a", encoding="ascii") as kept:
                kept.write(f"{self.path} {sent.decode('ascii')}\n")
            self.reply(*answer(sites, self.path, "POST"))

        def reply(self, status: int, body: str, wait: float) -> None:
            time.sleep(wait)
            data = body.encode("ascii")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            # A client out of time has closed the connection while the server waited.
            except BrokenPipeError, ConnectionResetError:
                pass

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Answers)

    def stop_when_stdin_closes() -> None:
        sys.stdin.read()
        server.shutdown()

    threading.Thread(target=stop_when_stdin_closes, daemon=True).start()
    print(server.server_address[1], flush=True)
    server.serve_forever()
    server.server_close()


if __name__ == "__main__":
    main()
