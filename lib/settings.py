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


# The directory that the API is running in
HOME = Path.cwd()

# Words that are considered "bad" and are filtered out
BLOCKED_WORDS = HOME / "data" / "blocked_words.json"

# 5 files total sent at onetime per ticket
MAX_FILES_PER_TICKET = 5

# Max of 8 files per ticket in total
TOTAL_MAX_FILES_PER_TICKET = 8

# 5MB per file
MAX_FILE_SIZE_PER_FILE = 5 * 1024 * 1024

# 35MB total file size
MAX_TOTAL_REQUEST_SIZE = 35 * 1024 * 1024

# Acceptable reasons why the ticket can be wiped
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

# Acceptable tags for the tickets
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
    """
    Loads the configuration file into a dict
    """
    conf_exists = os.path.isfile("conf.json") or os.path.isfile("config.json")
    if conf_exists:
        return json.load(open("conf.json"))
    else:
        raise FileNotFoundError("configuration file not found on server")


def build_id(**kwargs):
    """
    Builds random UUID4s and uses the hex value of them to provide random unguessable ID types
    """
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
    """
    Creates a new user ID
    """
    return build_id(is_user=True)


def create_password_hasher_config():
    """
    Creates a password hash configuration for Argon2id hashing
    """
    conf = load_conf()
    return PasswordHasher(type=Type.ID, **conf['cryptography']['argon2'])


def hash_password(password):
    """
    Hashes a password using the configured Argon2id hashing configuration.
    """
    ph = create_password_hasher_config()
    return ph.hash(password)


def verify_password(stored_password, sent_password):
    """
    Verifies that a password sent to the API is the same password as the stored hash
    """
    try:
        ph = create_password_hasher_config()
        return ph.verify(stored_password, sent_password)
    except (VerificationError, InvalidHashError):
        return False


def hash_string(s):
    """
    Hashes a string into an SHA-256 oneway digest
    """
    h = hashlib.sha256()
    h.update(s.encode())
    return h.hexdigest()


def build_json_report(output, **kwargs):
    """
    Creates a simple reusable report function that can be called to build the output report
    """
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
    """
    Checks is a file is a readable text file or a binary file
    """
    try:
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
    except TypeError:
        return False


def check_file_type(file_to_check):
    """
    Checks the password file type
    """
    # JPG and PNG are accepted
    acceptable_magics = (
        # JPG
        b"\xff\xd8\xff",
        # PNG
        b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a"
    )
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
    """
    Hashes a file object from memory based objects
    """
    sha256 = hashlib.sha256()
    fh.stream.seek(0)
    for chunk in iter(lambda: fh.stream.read(65536), b""):
        sha256.update(chunk)
    fh.stream.seek(0)
    return sha256.hexdigest()


def get_master_key(is_comment=False):
    """
    Grabs the master encryption keys from the configuration file
    """
    conf = load_conf()
    if not is_comment:
        return bytes.fromhex(conf['cryptography']['file_encryption']['master_key'])
    else:
        return bytes.fromhex(conf['cryptography']['comments_encryption']['master_key'])


def encrypt_file(file_data, ticket_id, file_id):
    """
    Encrypts a file before storage
    """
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
    """
    Decrypts a file from the storage
    """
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
    """
    Creates a comment AAD for encryption
    """
    return json.dumps(
        ["secure.support.messages.v1", ticket_id, message_id], separators=(',', ':')
    ).encode("utf-8")


def encrypt_comment(message, ticket_id, message_id):
    """
    Encrypts a comment for storage
    """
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
    """
    Decrypts an already encrypted comment from storage
    """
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
    """
    Creates a time based serializer for administrator tokens
    """
    conf = load_conf()
    admin_secret = conf['clients']['admins']['admin_secret']
    admin_secret_salt = conf['clients']['admins']['admin_secret_salt']
    return URLSafeTimedSerializer(admin_secret, salt=admin_secret_salt)


def create_admin_login_token(username):
    """
    Creates a time based admin login token from a admin serializer
    """
    serializer = make_admin_serial()
    return serializer.dumps({
        "admin_id": str(uuid.uuid4()),
        "username": username,
        "version": 1,
        "type": "admin_session",
        "is_active": True,
    })


def verify_admin_token(token):
    """
    Verifies the login token and determines if it serializes correctly using the admin secret
    """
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
    """
    Validates that the tags sent to the backend are valid
    :param tag:
    :return:
    """
    if len(tag) > 15:
        return False
    if tag not in ACCEPTABLE_TICKET_TAGS:
        return False
    if len(tag) < 3:
        return False
    return True


def censor_words(words):
    """
    Censors words using the built-in moderation filter
    """
    content_filter = moderation.ContentFilter(json.load(open(BLOCKED_WORDS, encoding="utf-8")))
    return content_filter.censor(words)


def parse_timestamp_value(value):
    """
    Parse a timestamp and convert it to a datetime object
    """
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
