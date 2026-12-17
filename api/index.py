import os
import sys
from urllib.parse import parse_qs, urlencode

BACKEND_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "BackEnd"
)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import app  # noqa: E402


class VercelPathMiddleware:
    """Restore original /api/... PATH_INFO when Vercel rewrites /api/(.*) to /api/index."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        query_string = environ.get("QUERY_STRING", "")
        if query_string:
            params = parse_qs(query_string, keep_blank_values=True)
            if "__vercel_path" in params:
                subpath = params.pop("__vercel_path")[-1].lstrip("/")
                environ["PATH_INFO"] = f"/api/{subpath}" if subpath else "/api"
                environ["QUERY_STRING"] = urlencode(params, doseq=True)
        return self.wsgi_app(environ, start_response)


app.wsgi_app = VercelPathMiddleware(app.wsgi_app)
