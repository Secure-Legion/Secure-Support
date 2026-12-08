import datetime

from io import BytesIO

import pymongo
import gridfs
from bson import ObjectId
from bson.errors import InvalidId

import lib.settings as settings
import lib.connectors.privacy as privacy

from mongo_secure import sanitize
from mongo_secure.sanitizer import replace_blocked_mongo_operators


# I'm not commenting all of this due to the nature of it, but this is the database schema.
# It uses NoSQL Mongodb and allows a lot of functionality internally to the database.
#
# For security, it sanitizes all the arguments given to the functions before being inserted
# into the database.


def get_client():
    conf = settings.load_conf()
    database_conf = conf['database']
    connection_string = (
        f"mongodb://{database_conf['username']}:{database_conf['password']}@"
        f"{database_conf['host']}:{database_conf['port']}/{database_conf['name']}"
        f"?authSource=admin"
    )
    client = pymongo.MongoClient(connection_string)
    try:
        _ = client[database_conf['name']]
        return client
    except:
        return None


def get_gridsfs_client():
    conf = settings.load_conf()
    client = get_client()
    fs = gridfs.GridFS(client[conf['database']['collections']['attachments']])
    return fs


def create_ticket_search_index(is_debug=False):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    if is_debug:
        try:
            collection.drop_index("ticket_search_index")
            collection.drop_index("ticket_wipe_id_index")
        except:
            pass
    collection.create_index(
        [("ticket_title", pymongo.TEXT), ("ticket_description", pymongo.TEXT)],
        weights={"ticket_title": 5, "ticket_description": 5},
        name="ticket_search_index", default_language="none"
    )
    collection.create_index(
        [("ticket_wipe.wipe_id", pymongo.ASCENDING)],
        name="ticket_wipe_id_index",
        unique=True,
        partialFilterExpression={
            "ticket_wipe.wipe_id": {"$exists": True}
        }
    )


def get_all_comments(cursor=None, limit=20):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['messages']]
    retval = []
    limit = max(1, min(int(limit), 50))
    if cursor is not None:
        cursor = replace_blocked_mongo_operators(cursor)
    query = {}
    if cursor:
        try:
            query["_id"] = {"$lt": ObjectId(cursor)}
        except (InvalidId, TypeError):
            return None
    comments = list(
        collection.find(query).sort("_id", pymongo.DESCENDING).limit(limit + 1)
    )
    has_next = len(comments) > limit
    comments = comments[:limit]
    next_cursor = (str(comments[-1]["_id"]) if has_next and comments else None)
    for comment in comments:
        try:
            comment.pop("_id", None)
            encryption = comment["comment_encryption"]
            plaintext = settings.decrypt_comment(
                {
                    "ciphertext": encryption["comment_ciphertext"],
                    "wrapped_dek": encryption["comment_wrapped_dek"],
                    "key_nonce": encryption["comment_key_nonce"],
                    "message_nonce": encryption["comment_message_nonce"]
                },
                comment['comment_associated_ticket_id'],
                comment["comment_id"]
            )
            retval.append({
                "comment_id": comment["comment_id"],
                "sender": comment["comment_sender_type"],
                "timestamp": comment["commented_timestamp"],
                "comment": plaintext,
                "associated_ticket": comment['comment_associated_ticket_id']
            })
        except:
            continue
    return {
        "data": retval,
        "pagination": {
            "limit": limit,
            "next_cursor": next_cursor,
            "has_next": has_next
        }
    }


@sanitize("ticket_id")
def get_comments_by_ticket_id(ticket_id, limit=50):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['messages']]
    limit = max(1, min(int(limit), 50))
    cursor = collection.find({"comment_associated_ticket_id": ticket_id}).sort("_id", pymongo.DESCENDING).limit(limit)
    comments = []
    for document in cursor:
        encryption = document["comment_encryption"]
        plaintext = settings.decrypt_comment(
            {
                "ciphertext": encryption["comment_ciphertext"],
                "wrapped_dek": encryption["comment_wrapped_dek"],
                "key_nonce": encryption["comment_key_nonce"],
                "message_nonce": encryption["comment_message_nonce"]
            },
            ticket_id,
            document["comment_id"]
        )
        comments.append({
            "comment_id": document["comment_id"],
            "sender": document["comment_sender_type"],
            "timestamp": document["commented_timestamp"],
            "comment": plaintext
        })
    return list(reversed(comments))


@sanitize("blob", "wrapped_dek", "key_nonce", "message_nonce", "comment_id", "ticket_id", "sender")
def add_comment_to_ticket(blob, wrapped_dek, key_nonce, message_nonce, comment_id, ticket_id, sender):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['messages']]
    try:
        collection.insert_one({
            "comment_id": comment_id,
            "comment_associated_ticket_id": ticket_id,
            "comment_sender_type": sender,
            "commented_timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
            "comment_encryption": {
                "comment_algorithm": "XChaCha20-Poly1305",
                "comment_key_id": "master-messages-v1",
                "comment_ciphertext": blob,
                "comment_message_nonce": message_nonce,
                "comment_key_nonce": key_nonce,
                "comment_wrapped_dek": wrapped_dek
            }
        })
        return True
    except:
        return False


@sanitize("ticket_id", "title", "description", "visibility")
def update_ticket(ticket_id, title, description, visibility, actor="creator", event="secure.creator.ticket.update"):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]

    ts = datetime.datetime.now(tz=datetime.timezone.utc).isoformat()
    try:
        results = collection.update_one({
            "ticket_id": ticket_id, "ticket_is_locked": False
        }, {
            "$set": {
                "ticket_title": title, "ticket_description": description, "ticket_visibility": visibility,
                "ticket_last_update_at": ts
            },
            "$push": {
                "ticket_history": {
                    "event": event,
                    "timestamp": ts,
                    "actor": actor,
                    "event_id": settings.build_id(is_event=True),
                    "changes": {
                        "title": True,
                        "description": True,
                        "visibility": visibility,
                    }
                }
            }
        })
        return results.modified_count == 1
    except:
        return False


@sanitize("ticket_id")
def get_ticket_by_ticket_id(ticket_id, include_password_hash=False):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    try:
        if not include_password_hash:
            results = collection.find_one({"ticket_id": ticket_id}, {"_id": 0, "ticket_password_hash": 0})
        else:
            results = collection.find_one({"ticket_id": ticket_id}, {"_id": 0})
        return results
    except:
        return None


@sanitize("ticket_id", "tags_to_add", "tags_to_remove")
def update_ticket_tags(ticket_id, tags_to_add, tags_to_remove):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    filter_ = {"ticket_id": ticket_id}
    event = {
        "event": "secure.admin.ticket.update.tags",
        "timestamp": datetime.datetime.now(
            tz=datetime.timezone.utc
        ).isoformat(),
        "actor": "admin",
        "event_id": settings.build_id(is_event=True),
        "changes": {
            "tags_added": tags_to_add,
            "tags_removed": tags_to_remove
        }
    }
    update = [
        {
            "$set": {
                "ticket_tags": {
                    "$setUnion": [
                        {
                            "$setDifference": [
                                {"$ifNull": ["$ticket_tags", []]},
                                {"$literal": tags_to_remove}
                            ]
                        },
                        {"$literal": tags_to_add}
                    ]
                },
                "ticket_history": {
                    "$concatArrays": [
                        {"$ifNull": ["$ticket_history", []]},
                        {"$literal": [event]}
                    ]
                }
            }
        }
    ]
    try:
        result = collection.update_one(filter_, update)
        return result.modified_count == 1
    except:
        return False


@sanitize("ticket_id")
def unlock_ticket(ticket_id):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    filter_ = {"ticket_id": ticket_id, "ticket_is_locked": True}
    update = {
        "$push": {
            "ticket_history": {
                "event": "secure.admin.ticket.unlock",
                "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
                "actor": "admin",
                "event_id": settings.build_id(is_event=True),
                "changes": {
                    "ticket_is_locked": False,
                    "ticket_status": "open"
                }
            }
        },
        "$pull": {
            "ticket_tags": "locked"
        },
        "$set": {
            "ticket_status": "open",
            "ticket_is_locked": False
        }
    }
    try:
        result = collection.update_one(filter_, update)
        return result.modified_count == 1
    except:
        return False


@sanitize("ticket_id")
def lock_ticket(ticket_id, ticket_data):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    filter_ = {"ticket_id": ticket_id, "ticket_is_locked": {"$ne": True}}
    update = {
        "$push": {
            "ticket_history": {
                "event": "secure.admin.ticket.lock",
                "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
                "actor": "admin",
                "event_id": settings.build_id(is_event=True),
                "changes": {
                    "ticket_locked": True
                }
            }
        },
        "$addToSet": {
            "ticket_tags": "locked"
        },
        "$set": {
            "ticket_status": "locked",
            "ticket_is_locked": True
        }
    }
    try:
        results = collection.update_one(filter_, update)
        return results.modified_count == 1
    except:
        return False


def get_all_tickets(cursor=None, limit=20):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    limit = max(1, min(int(limit), 50))
    if cursor is not None:
        cursor = replace_blocked_mongo_operators(cursor)
    query = {}
    if cursor:
        try:
            query["_id"] = {"$lt": ObjectId(cursor)}
        except (InvalidId, TypeError):
            return None
    ticket_projection = {
        "ticket_password_hash": 0
    }
    tickets = list(
        collection.find(query, ticket_projection).sort("_id", pymongo.DESCENDING).limit(limit + 1)
    )
    has_next = len(tickets) > limit
    tickets = tickets[:limit]
    next_cursor = (str(tickets[-1]["_id"]) if has_next and tickets else None)
    for ticket in tickets:
        ticket.pop("_id", None)
    return {
        "data": tickets,
        "pagination": {
            "limit": limit,
            "next_cursor": next_cursor,
            "has_next": has_next
        }
    }


@sanitize("query", "limit", "device", "tags", "cursor")
def search_for_tickets(query, limit, device, tags, cursor):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]

    filter_ = {
        "ticket_visibility": "public",
        "ticket_status": "open",
        "ticket_is_locked": False
    }

    if device:
        filter_["ticket_device_type"] = device
    if query and query.strip():
        filter_["$text"] = {"$search": query.strip()}
    if tags:
        filter_["ticket_tags"] = {"$in": tags}
    if cursor:
        filter_["_id"] = {"$lt": ObjectId(cursor)}

    search_projection = {
        "_id": 1,
        "ticket_id": 1,
        "ticket_title": 1,
        "ticket_description": 1,
        "ticket_device_type": 1,
        "ticket_tags": 1,
        "ticket_status": 1,
        "ticket_added_at": 1
    }

    result = list(collection.find(filter_, search_projection).sort("_id", -1).limit(limit + 1))
    has_next = len(result) > limit
    results = result[:limit]
    next_cursor = (str(results[-1]["_id"]) if has_next else None)

    for res in results:
        res.pop("_id", None)

    return {
        "tickets": results,
        "pagination": {
            "next_cursor": next_cursor,
            "has_next": has_next
        }
    }


def get_tickets(cursor=None, limit=20):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    limit = max(1, min(int(limit), 50))
    query = {"ticket_visibility": "public", "ticket_status": "open", "ticket_is_locked": False}
    if cursor is not None:
        cursor = replace_blocked_mongo_operators(cursor)
    if cursor:
        try:
            query["_id"] = {"$lt": ObjectId(cursor)}
        except (InvalidId, TypeError):
            return None
    projection = {
        "_id": 1,
        "ticket_id": 1,
        "ticket_title": 1,
        "ticket_added_at": 1,
        "ticket_last_update_at": 1,
        "ticket_status": 1,
        "ticket_tags": 1,
        "ticket_visibility": 1
    }
    tickets = list(
        collection.find(query, projection).sort("_id", pymongo.DESCENDING).limit(limit + 1)
    )
    has_next = len(tickets) > limit
    tickets = tickets[:limit]
    next_cursor = (str(tickets[-1]["_id"]) if has_next and tickets else None)
    for ticket in tickets:
        ticket.pop("_id", None)
    return {
        "data": tickets,
        "pagination": {
            "limit": limit,
            "next_cursor": next_cursor,
            "has_next": has_next
        }
    }


@sanitize("ticket_id", "file_ids")
def update_ticket_attachments(ticket_id, file_ids):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    filter_ = {
        "ticket_id": ticket_id, "ticket_is_locked": False,
        "$expr": {
            "$lte": [
                {
                    "$add": [{"$size": {"$ifNull": ["$ticket_attachments", []]}}, len(file_ids)]
                },
                settings.TOTAL_MAX_FILES_PER_TICKET
            ]
        }
    }
    update = {
        "$push": {
            "ticket_attachments": {"$each": file_ids},
            "ticket_history": {
                "event": "secure.creator.ticket.files",
                "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
                "actor": "creator",
                "event_id": settings.build_id(is_event=True),
                "changes": {
                    "uploaded_files": len(file_ids)
                }
            }
        }
    }
    try:
        result = collection.update_one(filter_, update)
        return result.modified_count == 1
    except:
        return False


@sanitize("ticket_id")
def wipe_ticket_attachments(ticket_id):
    fs = get_gridsfs_client()
    filter_ = {"metadata.ticket_id": ticket_id}
    try:
        for file_ in fs.find(filter_):
            fs.delete(file_._id)
        return fs.find_one(filter_) is None
    except:
        return False


@sanitize("ticket_id")
def wipe_ticket_messages(ticket_id):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['messages']]
    try:
        collection.delete_many({
            "comment_associated_ticket_id": ticket_id
        })
        return collection.find_one({"comment_associated_ticket_id": ticket_id}) is None
    except:
        return False


@sanitize("ticket_id", "reason")
def wipe_ticket_data(ticket_id, reason):
    conf = settings.load_conf()
    ticket_db_client = get_client()
    ticket_db = ticket_db_client[conf['database']['name']]
    ticket_collection = ticket_db[conf['database']['collections']['tickets']]

    wipe_id = settings.build_id(is_wipe=True)
    ticket_wipe_replacement = {
        "ticket_associated_user": None,
        "ticket_added_at": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
        "ticket_last_update_at": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
        "ticket_title": f"Ticket wiped ({wipe_id[0:10]})",
        "ticket_description": f"Ticket wiped ({wipe_id})",
        "ticket_password_hash": settings.hash_password(settings.build_id() + settings.build_id() + settings.build_id()),
        "ticket_id": ticket_id,
        "ticket_history": [{
            "event": "secure.admin.ticket.wipe",
            "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
            "actor": "admin",
            "event_id": settings.build_id(is_event=True),
            "changes": {
                "ticket_wiped": True,
                "wipe_id": wipe_id,
                "wipe_reason": reason
            }
        }],
        "ticket_visibility": "private",
        "ticket_status": "wiped",
        "ticket_tags": ["wiped"],
        "ticket_attachments": [],
        "ticket_device_type": "wiped",
        "ticket_is_locked": True,
        "ticket_wipe": {
            "wipe_id": wipe_id,
            "wipe_reason": reason,
            "wipe_timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat()
        }
    }
    filter_ = {"ticket_id": ticket_id, "ticket_status": {"$ne": "wiped"}}
    try:
        results = ticket_collection.replace_one(filter_, ticket_wipe_replacement, upsert=False)
        return results.acknowledged and results.modified_count == 1
    except:
        return False


@sanitize("title", "description", "password_hash", "ticket_id", "user_id", "visibility", "attachment_ids", "device_type")
def create_ticket(title, description, password_hash, ticket_id, user_id, visibility, attachment_ids, device_type):
    conf = settings.load_conf()
    client = get_client()
    db = client[conf['database']['name']]
    collection = db[conf['database']['collections']['tickets']]
    try:
        collection.insert_one({
            "ticket_associated_user": user_id,
            "ticket_added_at": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
            "ticket_last_update_at": None,
            "ticket_title": title,
            "ticket_description": description,
            "ticket_password_hash": password_hash,
            "ticket_id": ticket_id,
            "ticket_history": [],
            "ticket_visibility": visibility,
            "ticket_status": "open",
            "ticket_tags": ["new"],
            "ticket_attachments": attachment_ids,
            "ticket_device_type": device_type,
            "ticket_is_locked": False
        })
        return True
    except:
        return False


def get_ticket_attachment(attachment_id, ticket_id):
    fs = get_gridsfs_client()
    try:
        file_ = fs.find_one({
            "metadata.file_id": attachment_id,
            "metadata.ticket_id": ticket_id
        })
        if file_ is None:
            return None
        encryption = file_.metadata["encryption"]
        decrypted_data = settings.decrypt_file(
            file_.read(),
            encryption['wrapped_dek'],
            encryption['key_nonce'],
            encryption['file_nonce'],
            ticket_id,
            attachment_id
        )
        return {
            "filename": file_.filename,
            "content_type": file_.content_type,
            "integrity_hash": file_.metadata["integrity_hash"],
            "content_size": len(decrypted_data),
            "data": decrypted_data
        }
    except:
        return None


@sanitize("ticket_id", "files")
def create_ticket_attachments(ticket_id, files):
    fs = get_gridsfs_client()
    uploaded_file_ids = []
    gridfs_ids = []
    try:
        for file_ in files:
            file_id = settings.build_id(is_file=True)
            integrity_hash = settings.hash_file_object(file_)
            file_data, content_type, extension = privacy.sanitize_attachment(file_)
            if file_data is None:
                return None
            encrypted_data, wrapped_dek, key_nonce, file_nonce = settings.encrypt_file(file_data, ticket_id, file_id)
            uploaded = fs.put(
                BytesIO(encrypted_data),
                filename=f"{file_id}.{extension}",
                content_type=content_type,
                metadata={
                    "ticket_id": ticket_id,
                    "uploaded_at": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
                    "file_id": file_id,
                    "integrity_hash": integrity_hash,
                    "encryption": {
                        "algorithm": "AES-256-GCM",
                        "key_id": "master-v1",
                        "wrapped_dek": wrapped_dek,
                        "key_nonce": key_nonce,
                        "file_nonce": file_nonce,
                    }
                }
            )
            gridfs_ids.append(uploaded)
            uploaded_file_ids.append(file_id)
        return uploaded_file_ids
    except:
        for file_id in gridfs_ids:
            fs.delete(file_id)
        return None
