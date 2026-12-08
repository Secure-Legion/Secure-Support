class PrivacyMiddleWare(object):

    """
    This middleware object allows us to add a layer of privacy
    to the Flask API by removing headers that we don't need to keep.
    """

    ALLOWED_HEADERS = frozenset({
        "HTTP_HOST",
        "HTTP_AUTHORIZATION",
        "HTTP_COOKIE",
        "HTTP_ORIGIN",
        "HTTP_ACCEPT",
        "HTTP_X_CSRF_TOKEN",
        "HTTP_ACCESS_CONTROL_REQUEST_METHOD",
        "HTTP_ACCESS_CONTROL_REQUEST_HEADERS",
        "HTTP_X_FORWARDED_PROTO",
    })
    REMOVE_ENVIRON = frozenset({
        "REMOTE_ADDR",
        "REMOTE_PORT",
        "REMOTE_HOST",
        "REMOTE_USER",
        "REMOTE_IDENT",
        "SSL_CLIENT_CERT",
        "SSL_CLIENT_S_DN",
        "SSL_CLIENT_I_DN",
        "SSL_CLIENT_M_SERIAL",
        "werkzeug.proxy_fix.orig",
    })

    def __init__(self, app):
        self.app = app


    def __call__(self, environ, start_response):
        for key in tuple(environ):
            if key in self.REMOVE_ENVIRON:
                environ.pop(key, None)
            elif key.startswith("HTTP_"):
                if key not in self.ALLOWED_HEADERS:
                    environ.pop(key, None)
        return self.app(environ, start_response)
