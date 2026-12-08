import backend.api as api

from flask_cors import CORS
from lib.connectors.middleware import PrivacyMiddleWare


app = api.app

if api.conf["env"]["stage"] == "dev":
    raise RuntimeError("Cannot launch production WSGI in development mode")

app.config["DEBUG"] = False
app.config["TESTING"] = False
app.config["JWT_COOKIE_SECURE"] = True

app.register_blueprint(api.public_endpoints)
app.register_blueprint(api.user_endpoints)
app.register_blueprint(api.admin_endpoints)

CORS(
    app,
    resources={
        r"^/(?:user/|admin/)?api/.*$": {
            "origins": r"^https://(?:[a-zA-Z0-9-]+\.)*securelegion\.org$"
        }
    },
    supports_credentials=True,
    allow_headers=["Content-Type", "Authorization", "X-CSRF-TOKEN"],
    methods=["GET", "POST", "OPTIONS"]
)

app.wsgi_app = PrivacyMiddleWare(app.wsgi_app)