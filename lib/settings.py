import re
import os
import uuid
import json
import hashlib
import datetime

from pathlib import Path

import lib.connectors.moderation as moderation

from argon2 import PasswordHasher
from argon2.low_level import Type
from itsdangerous import URLSafeTimedSerializer
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt, crypto_aead_xchacha20poly1305_ietf_decrypt


HOME = Path.cwd()
BLOCKED_WORDS = HOME / "data" / "blocked_words.json"
MAX_FILES_PER_TICKET = 5
TOTAL_MAX_FILES_PER_TICKET = 8
MAX_FILE_SIZE_PER_FILE = 5 * 1024 * 1024
MAX_TOTAL_REQUEST_SIZE = 35 * 1024 * 1024
TICKET_WIPE_REASONS = frozenset([
    "secure.wipe.information.sensitive",
    "secure.wipe.information.personal",
    "secure.wipe.credentials.exposed",
    "secure.wipe.content.illegal",
    "secure.wipe.content.spam",
    "secure.wipe.content.abuse",
    "secure.wipe.attachment.malicious",
    "secure.wipe.submission.accident",
    "secure.wipe.submission.duplicate",
    "secure.wipe.admin.removal",
    "secure.wipe.user.requested",
    "secure.wipe.retention.expired"
])
ACCEPTABLE_TICKET_TAGS = frozenset([
    "bug",
    "crash",
    "connection",
    "messaging",
    "encryption",
    "authentication",
    "privacy",
    "security",
    "performance",
    "notification",
    "sync",
    "compatibility",
    "ui-ux",
    "feature-request",
    "question",
    "account",
    "other",
    "installation",
    "update",
    "data-loss",
    "backup-recovery",
    "attachments",
    "contacts",
    "group-chat",
    "wallet",
    "payments",
    "spam-abuse",
    "accessibility",
    "documentation",
    "new",
    "locked"
])


def load_conf():
    conf_exists = os.path.isfile("conf.json") or os.path.isfile("config.json")
    if conf_exists:
        return json.load(open("conf.json"))
    else:
        raise FileNotFoundError("configuration file not found on server")


def build_id(**kwargs):
    is_user = kwargs.get('is_user', False)
    is_ticket = kwargs.get('is_ticket', False)
    is_request = kwargs.get('is_request', False)
    is_file = kwargs.get('is_file', False)
    is_event = kwargs.get('is_event', False)
    is_message = kwargs.get("is_message", False)
    is_wipe = kwargs.get("is_wipe", False)

    if is_user:
        template = "usr_"
    elif is_ticket:
        template = "tck_"
    elif is_request:
        template = "req_"
    elif is_file:
        template = "fle_"
    elif is_event:
        template = "evt_"
    elif is_message:
        template = "cmt_"
    elif is_wipe:
        template = "wpe_"
    else:
        template = "id_"

    return f"{template}{uuid.uuid4().hex}"


def build_new_user_id():
    return build_id(is_user=True)


def create_password_hasher_config():
    conf = load_conf()
    return PasswordHasher(type=Type.ID, **conf['cryptography']['argon2'])


def hash_password(password):
    ph = create_password_hasher_config()
    return ph.hash(password)


def verify_password(stored_password, sent_password):
    try:
        ph = create_password_hasher_config()
        return ph.verify(stored_password, sent_password)
    except (VerificationError, InvalidHashError):
        return False


def hash_string(s):
    h = hashlib.sha256()
    h.update(s.encode())
    return h.hexdigest()


def build_json_report(output, **kwargs):
    is_error = kwargs.get("is_error", False)
    error_string = kwargs.get("error_string", None)
    return_code = kwargs.get("return_code", 200)
    return_status = kwargs.get("return_status", True)

    report = {
        "metadata": {
            "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
            "request_id": build_id(is_request=True)
        }
    }

    if is_error:
        if error_string is None:
            error_string = "Unexpected exception occurred, no information provided by backend"
        report["success"] = False
        report["error"] = {
            "error_string": error_string,
        }
        report['code'] = return_code
        report['output'] = None
    else:
        report["success"] = True
        report["output"] = output
        report["code"] = return_code
        report["error"] = None
    if return_status:
        return report, return_code
    else:
        return report


def __is_text_file(fh, sample=4096):
    sample = fh.read(sample)
    fh.seek(0)
    if not sample:
        return True
    if b"\x00" in sample:
        return False

    try:
        sample.decode("utf-8")
        return True
    except:
        return False


def check_file_type(file_to_check):
    acceptable_magics = (b"\xff\xd8\xff", b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a")
    is_text_file = __is_text_file(file_to_check)
    acceptable = None
    if is_text_file:
        return True
    for magic in acceptable_magics:
        sample = file_to_check.read(len(magic))
        file_to_check.seek(0)
        if magic != sample:
            acceptable = False
        else:
            return True
    return acceptable


def hash_file_object(fh):
    sha256 = hashlib.sha256()
    fh.stream.seek(0)
    for chunk in iter(lambda: fh.stream.read(65536), b""):
        sha256.update(chunk)
    fh.stream.seek(0)
    return sha256.hexdigest()


def get_master_key(is_comment=False):
    conf = load_conf()
    if not is_comment:
        return bytes.fromhex(conf['cryptography']['file_encryption']['master_key'])
    else:
        return bytes.fromhex(conf['cryptography']['comments_encryption']['master_key'])


def encrypt_file(file_data, ticket_id, file_id):
    dek = AESGCM.generate_key(bit_length=256)
    file_nonce = os.urandom(12)
    key_nonce = os.urandom(12)
    aad = f"{ticket_id}:{file_id}".encode("utf-8")
    encrypted_file_data = AESGCM(dek).encrypt(
        file_nonce,
        file_data,
        aad
    )
    wrapped_dek = AESGCM(get_master_key()).encrypt(
        key_nonce,
        dek,
        aad
    )
    return encrypted_file_data, wrapped_dek, key_nonce, file_nonce


def decrypt_file(encrypted_data, wrapped_dek, key_nonce, file_nonce, ticket_id, file_id):
    aad = f"{ticket_id}:{file_id}".encode("utf-8")
    dek = AESGCM(get_master_key()).decrypt(
        key_nonce,
        wrapped_dek,
        aad
    )
    return AESGCM(dek).decrypt(
        file_nonce,
        encrypted_data,
        aad
    )


def comment_aad(ticket_id, message_id):
    return json.dumps(
        ["secure.support.messages.v1", ticket_id, message_id], separators=(',', ':')
    ).encode("utf-8")


def encrypt_comment(message, ticket_id, message_id):
    message = censor_words(message)
    plaintext = message.encode("utf-8")
    aad = comment_aad(ticket_id, message_id)
    dek = os.urandom(32)
    message_nonce = os.urandom(24)
    encrypted_message = crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext,
        aad,
        message_nonce,
        dek
    )
    key_nonce = os.urandom(12)
    wrapped_dek = AESGCM(get_master_key(is_comment=True)).encrypt(
        key_nonce,
        dek,
        aad
    )
    return encrypted_message, wrapped_dek, message_nonce, key_nonce


def decrypt_comment(encrypted, ticket_id, message_id):
    aad = comment_aad(ticket_id, message_id)
    dek = AESGCM(get_master_key(is_comment=True)).decrypt(
        encrypted['key_nonce'],
        encrypted['wrapped_dek'],
        aad
    )
    plaintext = crypto_aead_xchacha20poly1305_ietf_decrypt(
        encrypted['ciphertext'],
        aad,
        encrypted['message_nonce'],
        dek
    )
    return plaintext.decode("utf-8")


def make_admin_serial():
    conf = load_conf()
    admin_secret = conf['clients']['admins']['admin_secret']
    admin_secret_salt = conf['clients']['admins']['admin_secret_salt']
    return URLSafeTimedSerializer(admin_secret, salt=admin_secret_salt)


def create_admin_login_token(username):
    serializer = make_admin_serial()
    return serializer.dumps({
        "admin_id": str(uuid.uuid4()),
        "username": username,
        "version": 1,
        "type": "admin_session",
        "is_active": True,
    })


def verify_admin_token(token):
    try:
        serializer = make_admin_serial()
        conf = load_conf()
        admin_ttl = int(conf['clients']['admins']['admin_token_ttl'])
        data = serializer.loads(token, max_age=admin_ttl)
        if not isinstance(data, dict):
            return None
        if data.get("type") != "admin_session":
            return None
        if data.get("version") != 1:
            return None
        if not data.get("is_active"):
            return None
        if data.get("username") != conf['clients']['admins']['admin_check_username']:
            return None
        admin_id = data.get("admin_id")
        if not isinstance(admin_id, str) or not admin_id:
            return None
        return admin_id
    except:
        return None


def validate_tag(tag):
    if len(tag) > 15:
        return False
    if tag not in ACCEPTABLE_TICKET_TAGS:
        return False
    if len(tag) < 3:
        return False
    return True


def censor_words(words):
    content_filter = moderation.ContentFilter(json.load(open(BLOCKED_WORDS, encoding="utf-8")))
    return content_filter.censor(words)


def parse_timestamp_value(value):
    value = value.replace("T", " ", 1)
    value = re.sub(
        r" ([+-]\d{2}:?\d{2})$",
        r"\1",
        value
    )
    fmt = "%Y-%m-%d %H:%M:%S"
    if "." in value:
        fmt += ".%f"
    return datetime.datetime.strptime(value, fmt + "%z")
