import backend.api as api
import lib.connectors.sql as sql

from flask_cors import CORS

app = api.app
app.register_blueprint(api.public_endpoints)
app.register_blueprint(api.user_endpoints)
app.register_blueprint(api.admin_endpoints)


CORS(
    app,
    resources={
        r"/api/*": {"origins": "*"},
        r"/user/api/*": {"origins": "*"},
        r"/admin/*": {"origins": "*"},
    },
    supports_credentials=True,
    allow_headers=["Content-Type", "Authorization", "X-CSRF-TOKEN"],
    methods=["GET", "POST", "OPTIONS"]
)


if __name__ == "__main__":
    sql.create_ticket_search_index(is_debug=True)
    app.run(host="0.0.0.0", port=5132, debug=True)
