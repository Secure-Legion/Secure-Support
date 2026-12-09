import datetime

from io import BytesIO
from functools import wraps

from bson import ObjectId

import lib.settings as settings
import lib.connectors.sql as sql

from flask import Flask, request, Blueprint, make_response, g, send_file
from flask_limiter import Limiter
from flask_jwt_extended import JWTManager, create_access_token, create_refresh_token, jwt_required, get_jwt_identity, get_jwt, set_access_cookies, set_refresh_cookies, unset_jwt_cookies, verify_jwt_in_request


# The API

conf = settings.load_conf()
app = Flask(__name__)

# The forms can have a max of 12 parts
app.config["MAX_FORM_PARTS"] = 12

# JWT secret is configurable by infrastructure admins
app.config['JWT_SECRET_KEY'] = conf['clients']['users']['user_secret']

# Acceptable locations for the tokens to be
app.config["JWT_TOKEN_LOCATION"] = ["headers", "cookies"]

# Max file size that is acceptable by the API
app.config["MAX_CONTENT_LENGTH"] = settings.MAX_FILE_SIZE_PER_FILE

# Max form size is 64MB total. This provides about 28MB of buffer between max file sizes and max
# form sizes so we should never run into any issues with uploads.
app.config["MAX_FORM_MEMORY_SIZE"] = 64 * 1024 * 1024

# We provide a refresh token, but there is no refresh endpoint, this forces the token to expire at
# the configured time, and acts as a sort of honeypot for people trying to replay JWT tokens or
# create fake ones.
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = datetime.timedelta(hours=conf['clients']['users']['user_min_age'])
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = datetime.timedelta(hours=conf['clients']['users']['user_max_age'])

jwt = JWTManager(app)

# Global rate limiting, this makes it so that we don't have to touch IP addresses or put data into
# Redis or async systems for more complexity. We can store everything into memory and have a single
# global limiter to enforce rate limiting throughout the entire app
limiter = Limiter(
    app=app,
    key_func=lambda: "global",
    default_limits=["300 per minute"],
    application_limits=["10000 per minute"],
    storage_uri="memory://"
)

public_endpoints = Blueprint('public_endpoints', __name__, url_prefix='/api/v1')
user_endpoints = Blueprint('user_endpoints', __name__, url_prefix='/user/api/v1')
admin_endpoints = Blueprint('admin_endpoints', __name__, url_prefix='/admin/api/v1')


def get_admin_id():
    """
    get the admin_id assigned when an admin logs into the administrative dashboard
    and set it in g
    """
    if hasattr(g, "admin_id"):
        return g.admin_id
    g.admin_id = None
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    admin_id = settings.verify_admin_token(token)
    if admin_id:
        g.admin_id = admin_id
    return g.admin_id


def admin_limiter():
    """
    limit administrator requests
    """
    admin_id = get_admin_id()
    if not admin_id:
        return "admin:unauthenticated"
    return f"admin:{admin_id}"


def verify_admin_user(token):
    """
    Verifies an admin token
    """
    if token is None:
        return False
    good_token = settings.verify_admin_token(token)
    if not good_token:
        return False
    return True


def admin_required():
    """
    Provides a wrapper so we can set @admin_required() to endpoints
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            admin_id = get_admin_id()
            if not admin_id:
                return settings.build_json_report(
                    None,
                    is_error=True,
                    error_string="Invalid authorization",
                    return_code=401
                )
            return fn(*args, **kwargs)
        return wrapper
    return decorator


@app.errorhandler(429)
def rate_limit_exceeded(error):
    """
    Handles rate limit 429 status codes
    """
    return settings.build_json_report(None, is_error=True, error_string="Rate limit exceeded. Please try again", return_code=429)


@app.after_request
def apply_security_headers(response):
    """
    Applies security headers to the APIs response
    """
    # completely prevent caching by adding headers
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@public_endpoints.route("/tickets/search", methods=["GET"])
def search_tickets():
    limit = request.args.get('limit', default=20, type=int)
    device = request.args.get("device", default=None)
    query = request.args.get("query", default=None)
    tags = request.args.getlist("tags")
    cursor = request.args.get("cursor", None)

    limit = max(1, min(limit, 100))

    if device and device not in {"android", "ios", "desktop"}:
        return settings.build_json_report(None, is_error=True, error_string="Invalid device type", return_code=400)
    if query and len(query) > 50:
        return settings.build_json_report(None, is_error=True, error_string="Query cannot be over 50 characters", return_code=400)
    if len(tags) > 5 or not all(settings.validate_tag(tag) for tag in tags):
        return settings.build_json_report(None, is_error=True, error_string=f"Cannot have more than 5 tags, and tags must be in: {list(settings.ACCEPTABLE_TICKET_TAGS)}", return_code=400)
    if cursor and not ObjectId.is_valid(cursor):
        return settings.build_json_report(None, is_error=True, error_string="Invalid cursor provided", return_code=400)

    results = sql.search_for_tickets(query, limit, device, tags, cursor)
    return settings.build_json_report(results)


@public_endpoints.route('/tickets', methods=["GET"])
def get_tickets():
    cursor = request.args.get('cursor')
    limit = request.args.get('limit', default=20, type=int)

    try:
        results = sql.get_tickets(cursor=cursor, limit=limit)
        return settings.build_json_report(results)
    except:
        return settings.build_json_report(None, is_error=True, error_string="Unable to get tickets", return_code=400)


@public_endpoints.route("/ticket", methods=["GET"])
def get_ticket_by_id():
    ticket_id = request.args.get('ticket_id')
    if not ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket ID", return_code=400)
    data = sql.get_ticket_by_ticket_id(ticket_id)
    if data is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket ID", return_code=400)
    if data['ticket_visibility'] == "private":
        return settings.build_json_report(None, is_error=True, error_string="Unauthorized to view ticket", return_code=401)
    if data['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Unauthorized to view ticket", return_code=401)
    data.pop('ticket_associated_user', None)
    return settings.build_json_report(data)


@public_endpoints.route('/ticket/create', methods=["POST"])
def create_user_ticket():
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    ticket_password = request.form.get('ticket_password', '')
    visibility = request.form.get('visibility', '').strip()
    device_type = request.form.get("device_type", '').strip()
    files = request.files.getlist('files')

    if not title or len(title) > 250:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket title, title must be under 250 characters and cannot be empty", return_code=400)
    if not description or len(description) > 500000:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket description, description must be under 500,000 characters and cannot be empty", return_code=400)
    # Password must be at least 12 bytes to be considered 'secure' enough
    if not ticket_password or len(ticket_password.encode("utf-8")) > 1024 or len(ticket_password.encode("utf-8")) < 12:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket password, the password must be over 12 char, cannot be empty, and less than 1,024 characters", return_code=400)
    if visibility not in {'public', 'private'}:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket visibility, visibility must be either public or private", return_code=400)
    if device_type not in {"android", "ios", "desktop"}:
        return settings.build_json_report(None, is_error=True, error_string="Invalid device type", return_code=400)
    if len(files) > settings.MAX_FILES_PER_TICKET:
        return settings.build_json_report(None, is_error=True, error_string="Too many attachments on ticket, max of 5", return_code=400)

    validated_files = []

    for file_ in files:
        if not settings.check_file_type(file_):
            return settings.build_json_report(None, is_error=True, error_string="Invalid file type. JPG, PNG, and text files only", return_code=400)
        if not file_.name:
            return settings.build_json_report(None, is_error=True, error_string="Empty files not allowed", return_code=400)
        file_.stream.seek(0, 2)
        size = file_.stream.tell()
        file_.stream.seek(0)
        if size > settings.MAX_FILE_SIZE_PER_FILE:
            return settings.build_json_report(None, is_error=True, error_string="Invalid file. File is too big and not allowed. Max of 5MB per file", return_code=400)
        validated_files.append(file_)

    ticket_id = settings.build_id(is_ticket=True)
    user_id = settings.build_id(is_user=True)
    password_hash = settings.hash_password(ticket_password)

    file_ids = sql.create_ticket_attachments(ticket_id, files)
    is_inserted = sql.create_ticket(
        settings.censor_words(title),
        settings.censor_words(description),
        password_hash,
        ticket_id,
        user_id,
        visibility,
        file_ids,
        device_type
    )
    claims = {
        "ticket_id": ticket_id,
        "role": "creator"
    }
    if is_inserted:
        access_token = create_access_token(user_id, additional_claims=claims)
        refresh_token = create_refresh_token(user_id, additional_claims=claims)
        response = make_response(settings.build_json_report({
            "ticket_info": {
                "ticket_id": ticket_id,
                "attachments": file_ids,
                "user_id": user_id,
            },
            "user_tokens": {
                "access_token": access_token,
                "refresh_token": refresh_token,
            }
        }, return_status=False))
        set_access_cookies(response, access_token)
        set_refresh_cookies(response, refresh_token)
        return response, 200
    else:
        return settings.build_json_report(None, is_error=True, error_string="Failed to create ticket", return_code=400)


@user_endpoints.route("/ticket/login", methods=["POST"])
def ticket_login():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    password = data.get('password', None)

    if ticket_id is None or password is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID and password required", return_code=400)

    ticket_data = sql.get_ticket_by_ticket_id(ticket_id, include_password_hash=True)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    hashes_match = settings.verify_password(ticket_data['ticket_password_hash'], password)
    if not hashes_match:
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=400)
    claims = {
        "ticket_id": ticket_id,
        "role": "creator"
    }
    access_token = create_access_token(ticket_data['ticket_associated_user'], additional_claims=claims)
    refresh_token = create_refresh_token(ticket_data['ticket_associated_user'], additional_claims=claims)
    response = make_response(settings.build_json_report({"ticket_id": ticket_id, "access_token": access_token}, return_status=False))
    set_access_cookies(response, access_token)
    set_refresh_cookies(response, refresh_token)
    response.headers['Cache-Control'] = "no-store"
    return response, 200


@user_endpoints.route("/logout", methods=["GET"])
@jwt_required()
def user_logout():
    response = make_response(settings.build_json_report({"logged_out": True}))
    unset_jwt_cookies(response)
    return response


@user_endpoints.route("/ticket/file", methods=["POST"])
@jwt_required()
def view_attached_file():
    data = request.get_json(force=True, silent=True) or {}
    claims = get_jwt()
    user_id = get_jwt_identity()
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    if ticket_data['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Ticket is locked", return_code=401)
    if user_id != ticket_data['ticket_associated_user']:
        return settings.build_json_report(None, is_error=True, error_string="This ticket is not publicly viewable", return_code=401)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=401)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="This ticket is not publicly viewable", return_code=401)
    attachment_id = data.get('attachment_id', None)
    if attachment_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Attachment ID not found", return_code=400)
    attachment = sql.get_ticket_attachment(attachment_id, ticket_id)
    if attachment is None:
        return settings.build_json_report(None, is_error=True, error_string="Attachment not found", return_code=404)
    response = send_file(
        BytesIO(attachment['data']),
        mimetype=attachment['content_type'],
        as_attachment=True,
        download_name=attachment['filename'],
        conditional=False,
        etag=False,
    )
    response.headers['Cache-Control'] = "no-store"
    response.headers['Pragma'] = "no-cache"
    response.headers['Expires'] = "-1"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@user_endpoints.route("/ticket/file/update", methods=["POST"])
@jwt_required()
def upload_new_file():
    files = request.files.getlist("file")
    claims = get_jwt()
    user_id = get_jwt_identity()
    ticket_id = request.form.get("ticket_id", None)
    if not files:
        return settings.build_json_report(None, is_error=True, error_string="No file selected", return_code=400)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=403)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=403)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    if user_id != ticket_exists['ticket_associated_user']:
        return settings.build_json_report(None, is_error=True, error_string="This ticket cannot be accessed", return_code=403)
    if ticket_exists['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="This ticket is locked", return_code=403)
    uploaded_files = ticket_exists.get('ticket_attachments', [])
    max_allowed = min(settings.MAX_FILES_PER_TICKET, settings.TOTAL_MAX_FILES_PER_TICKET - len(uploaded_files))
    if len(files) > max_allowed:
        return settings.build_json_report(None, is_error=True, error_string=f"You can upload a max of {max(0, max_allowed)} additional files", return_code=400)

    validated_files = []

    for file_ in files:
        if not settings.check_file_type(file_):
            return settings.build_json_report(None, is_error=True, error_string="One or more file types are not supported", return_code=400)
        if not file_.filename:
            return settings.build_json_report(None, is_error=True, error_string="File name is required", return_code=400)
        file_.stream.seek(0, 2)
        size = file_.stream.tell()
        file_.stream.seek(0)
        if not 0 < size <= settings.MAX_FILE_SIZE_PER_FILE:
            return settings.build_json_report(None, is_error=True, error_string="One or more files are too large", return_code=400)
        file_.stream.seek(0)
        validated_files.append(file_)

    file_ids = sql.create_ticket_attachments(ticket_id, validated_files)
    is_updated = sql.update_ticket_attachments(ticket_id, file_ids)
    if is_updated:
        return settings.build_json_report({"uploaded": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not updated", return_code=400)


@user_endpoints.route("/ticket/access", methods=["POST"])
@jwt_required()
def view_ticket_as_creator():
    data = request.get_json(force=True, silent=True) or {}
    claims = get_jwt()
    user_id = get_jwt_identity()
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    if ticket_data['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Ticket is locked", return_code=401)
    if user_id != ticket_data['ticket_associated_user']:
        return settings.build_json_report(None, is_error=True, error_string="This ticket is not publicly viewable", return_code=401)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=401)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="This ticket is not publicly viewable", return_code=401)
    return settings.build_json_report(ticket_data)


@user_endpoints.route('/ticket/update', methods=["POST"])
@jwt_required()
def update_user_ticket():
    claims = get_jwt()
    user_id = get_jwt_identity()
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    visibility = request.form.get('visibility', '').strip()
    ticket_id = request.form.get('ticket_id', None)

    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    associated_user = ticket_data['ticket_associated_user']
    if user_id != associated_user:
        return settings.build_json_report(None, is_error=True, error_string="Unable to modify ticket", return_code=400)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to modify ticket", return_code=400)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="Unable to modify ticket", return_code=400)
    if not title or len(title) > 250:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket title, title must be under 250 characters and cannot be empty", return_code=400)
    if not description or len(description) > 500000:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket description, description must be under 500,000 characters and cannot be empty", return_code=400)
    if visibility not in {'public', 'private'}:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket visibility", return_code=400)
    is_updated = sql.update_ticket(ticket_id, title, description, visibility, actor="creator")
    if is_updated:
        return settings.build_json_report({"ticket_id": ticket_id, "updated": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to update ticket", return_code=400)


@user_endpoints.route('/ticket/comments', methods=["GET"])
@jwt_required()
def get_user_comments():
    claims = get_jwt()
    user_id = get_jwt_identity()
    ticket_id = request.args.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to get comments", return_code=401)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="No comments available", return_code=401)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    if ticket_data['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Ticket is locked", return_code=401)
    if user_id != ticket_data['ticket_associated_user']:
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=401)
    comments = sql.get_comments_by_ticket_id(ticket_id)
    return settings.build_json_report(comments)


@user_endpoints.route('/ticket/comment', methods=["POST"])
@jwt_required()
def leave_user_comment():
    claims = get_jwt()
    user_id = get_jwt_identity()
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    if claims['role'] != "creator":
        return settings.build_json_report(None, is_error=True, error_string="Unable to comment on ticket", return_code=401)
    if claims.get("ticket_id") != ticket_id:
        return settings.build_json_report(None, is_error=True, error_string="Unable to comment on ticket", return_code=401)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    if ticket_data['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Ticket is locked", return_code=401)
    if user_id != ticket_data['ticket_associated_user']:
        return settings.build_json_report(None, is_error=True, error_string="Unable to access ticket", return_code=401)
    comment = data.get("comment", '').strip()
    if not comment:
        return settings.build_json_report(None, is_error=True, error_string="Comment cannot be empty", return_code=400)
    if len(comment) > 50000:
        return settings.build_json_report(None, is_error=True, error_string="Comment cannot be more than 50,000 characters", return_code=400)
    comment_id = settings.build_id(is_message=True)
    blob, wrapped_dek, message_nonce, key_nonce = settings.encrypt_comment(comment, ticket_id, comment_id)
    commented = sql.add_comment_to_ticket(blob, wrapped_dek, key_nonce, message_nonce, comment_id, ticket_id, "creator")
    if commented:
        return settings.build_json_report({"accepted": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to comment on ticket", return_code=400)


@admin_endpoints.route("/login", methods=["POST"])
@limiter.limit("3 per minute", key_func=admin_limiter)
def admin_user_login():
    data = request.get_json(force=True, silent=True) or {}
    conf = settings.load_conf()
    password = data.get("password", None)
    username = data.get("username", None)
    if password is None or username is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid credentials", return_code=400)
    stored_password = conf['clients']['admins']['admin_password']
    stored_username = conf['clients']['admins']['admin_username']
    if not settings.verify_password(stored_password, password):
        return settings.build_json_report(None, is_error=True, error_string="Invalid credentials", return_code=400)
    if not settings.verify_password(stored_username, username):
        return settings.build_json_report(None, is_error=True, error_string="Invalid credentials", return_code=400)
    token = settings.create_admin_login_token(username)
    return settings.build_json_report({"token": token})


@admin_endpoints.route("/view/all", methods=["POST"])
@admin_required()
@limiter.limit("50 per second", key_func=admin_limiter)
def view_all_data():
    data = request.get_json(force=True, silent=True) or {}
    view_type = data.get('type', None)
    cursor = data.get('cursor', None)
    limit = data.get('limit', 20)
    try:
        limit = int(limit)
    except:
        limit = 20
    if limit < 1:
        limit = 20
    if view_type == "tickets":
        data = sql.get_all_tickets(cursor=cursor, limit=limit)
    elif view_type == "comments":
        data = sql.get_all_comments(cursor=cursor, limit=limit)
    else:
        return settings.build_json_report(None, is_error=True, error_string="Invalid view type", return_code=400)
    return settings.build_json_report(data)


@admin_endpoints.route("/ticket/comment", methods=["POST"])
@admin_required()
@limiter.limit("40 per minute", key_func=admin_limiter)
def admin_post_comment():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    comment = data.get("comment", '').strip()
    if not comment or comment.isspace():
        return settings.build_json_report(None, is_error=True, error_string="Comment cannot be empty", return_code=400)
    if len(comment) > 50000:
        return settings.build_json_report(None, is_error=True, error_string="Comment cannot be more than 50,000 characters",)
    comment_id = settings.build_id(is_message=True)
    blob, wrapped_dek, message_nonce, key_nonce = settings.encrypt_comment(comment, ticket_id, comment_id)
    commented = sql.add_comment_to_ticket(blob, wrapped_dek, key_nonce, message_nonce, comment_id, ticket_id, "admin")
    if commented:
        return settings.build_json_report({"accepted": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to comment on ticket", return_code=400)


@admin_endpoints.route("/ticket/lock", methods=["POST"])
@admin_required()
@limiter.limit("15 per minute", key_func=admin_limiter)
def admin_lock_ticket():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    locked = sql.lock_ticket(ticket_id, ticket_exists)
    if locked:
        return settings.build_json_report({"accepted": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to lock ticket", return_code=400)


@admin_endpoints.route("/ticket/unlock", methods=["POST"])
@admin_required()
@limiter.limit("15 per minute", key_func=admin_limiter)
def admin_unlock_ticket():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    if not ticket_exists['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Ticket is not locked", return_code=400)
    unlocked = sql.unlock_ticket(ticket_id)
    if unlocked:
        return settings.build_json_report({"accepted": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to unlock ticket", return_code=400)


@admin_endpoints.route("/ticket/tags", methods=["POST"])
@admin_required()
@limiter.limit("15 per minute", key_func=admin_limiter)
def admin_add_and_remove_tags():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    requested_tags = data.get('tags', [])
    tags_to_add = []
    tags_to_remove = []
    for tag in requested_tags:
        if settings.validate_tag(tag):
            if tag in ticket_exists['ticket_tags']:
                tags_to_remove.append(tag)
            else:
                tags_to_add.append(tag)
    updated = sql.update_ticket_tags(ticket_id, tags_to_add, tags_to_remove)
    if updated:
        return settings.build_json_report({"accepted": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to update tags", return_code=400)


@admin_endpoints.route("/ticket/wipe", methods=["POST"])
@admin_required()
@limiter.limit("15 per minute", key_func=admin_limiter)
def admin_wipe_ticket():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    reason = data.get("reason", None)
    if reason is None:
        reason = "secure.wipe.admin.removal"
    if reason not in list(settings.TICKET_WIPE_REASONS):
        reason = "secure.wipe.admin.removal"
    attachments_wiped = sql.wipe_ticket_attachments(ticket_id)
    comments_wiped = sql.wipe_ticket_messages(ticket_id)
    ticket_wiped = sql.wipe_ticket_data(ticket_id, reason)
    return settings.build_json_report({
        "ticket_data_wiped": ticket_wiped,
        "ticket_attachments_wiped": attachments_wiped,
        "ticket_comments_wiped": comments_wiped
    })


@admin_endpoints.route("/ticket/access", methods=["GET"])
@admin_required()
@limiter.limit("50 per minute", key_func=admin_limiter)
def admin_get_ticket():
    ticket_id = request.args.get("ticket_id", None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_comments = sql.get_comments_by_ticket_id(ticket_id)
    return settings.build_json_report({"ticket": ticket_exists, "comments": ticket_comments})


@admin_endpoints.route("/ticket/files", methods=["POST"])
@admin_required()
@limiter.limit("50 per minute", key_func=admin_limiter)
def admin_get_ticket_file():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket ID not found", return_code=400)
    ticket_data = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_data is None:
        return settings.build_json_report(None, is_error=True, error_string="Ticket not found", return_code=400)
    attachment_id = data.get('attachment_id', None)
    if attachment_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Attachment ID not found", return_code=400)
    attachment = sql.get_ticket_attachment(attachment_id, ticket_id)
    if attachment is None:
        return settings.build_json_report(None, is_error=True, error_string="Attachment not found", return_code=404)
    response = send_file(
        BytesIO(attachment['data']),
        mimetype=attachment['content_type'],
        as_attachment=True,
        download_name=attachment['filename'],
        conditional=False,
        etag=False,
    )
    response.headers['Cache-Control'] = "no-store"
    response.headers['Pragma'] = "no-cache"
    response.headers['Expires'] = "-1"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@admin_endpoints.route("/ticket/visibility", methods=["POST"])
@admin_required()
@limiter.limit("50 per minute", key_func=admin_limiter)
def admin_change_ticket_visibility():
    data = request.get_json(force=True, silent=True) or {}
    ticket_id = data.get('ticket_id', None)
    if ticket_id is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    ticket_exists = sql.get_ticket_by_ticket_id(ticket_id)
    if ticket_exists is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid ticket id", return_code=400)
    if ticket_exists['ticket_is_locked']:
        return settings.build_json_report(None, is_error=True, error_string="Cannot change ticket status on locked tickets", return_code=400)
    visibility = data.get('visibility', None)
    if visibility is None:
        return settings.build_json_report(None, is_error=True, error_string="Invalid visibility", return_code=400)
    if visibility not in ["private", "public"]:
        return settings.build_json_report(None, is_error=True, error_string="Invalid visibility", return_code=400)
    current_visibility = ticket_exists['ticket_visibility']
    if current_visibility == visibility:
        return settings.build_json_report(None, is_error=True, error_string="Ticket visibility is already the requested", return_code=400)
    title = ticket_exists['ticket_title']
    description = ticket_exists['ticket_description']
    is_updated = sql.update_ticket(
        ticket_id,
        title,
        description,
        visibility,
        actor="admin",
        event="secure.admin.ticket.update"
    )
    if is_updated:
        return settings.build_json_report({"updated": True})
    else:
        return settings.build_json_report(None, is_error=True, error_string="Unable to update ticket", return_code=400)
