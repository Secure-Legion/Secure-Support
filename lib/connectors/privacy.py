import re
import datetime

from io import BytesIO

from PIL import Image, ImageOps

import lib.settings as settings


MAX_IMAGE_PIXELS = 16000000
ABSOLUTE_TIMESTAMP = re.compile(
    r"(?<!\d)\d{4}-\d{2}-\d{2}[T ]"
    r"\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"(?:Z| ?[+-]\d{2}:?\d{2})(?!\d)"
)
CLOCK_TIMESTAMP = re.compile(
    r"^\[(\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\]",
    re.MULTILINE
)


def sanitize_timestamp(text):
    """
    Replaces a timestamp with an elapsed timeframe in milliseconds
    """
    timestamps = {m.group(): settings.parse_timestamp_value(m.group()) for m in ABSOLUTE_TIMESTAMP.finditer(text)}
    baseline = min((t for t in timestamps.values() if t is not None), default=None)

    def replace_absolute(match):
        current = timestamps[match.group()]
        if current is None:
            return "secure.redacted.timestamp"
        elapsed = ((current - baseline)// datetime.timedelta(milliseconds=1))
        return f"secure.redacted.elapsed.ms={elapsed}"

    text = ABSOLUTE_TIMESTAMP.sub(replace_absolute, text)
    baseline = None
    previous = None
    segment = 1

    def replace_clock(match):
        """
        Replaces the clock representation of a timestamp ([M-D-Y H:M:S])
        """
        nonlocal baseline, previous, segment

        value = match.group(1)
        fmt = "%H:%M:%S.%f" if "." in value else "%H:%M:%S"
        try:
            current = datetime.datetime.strptime(value, fmt)
        except ValueError:
            return "[secure.redacted.timestamp]"
        if previous is not None and current < previous:
            segment += 1
            baseline = current
        if baseline is None:
            baseline = current
        previous = current
        elapsed = ((current - baseline)// datetime.timedelta(milliseconds=1))
        return f"[secure.redacted.segment={segment}.elapsed.ms={elapsed}]"

    return CLOCK_TIMESTAMP.sub(replace_clock, text)


def sanitize_debug_logs(data):
    """
    Sanitizes the debug logs you upload before storage
    """
    text = data.decode("utf-8")
    text = sanitize_timestamp(text)
    return text.encode("utf-8")


def sanitize_attachment(fh):
    """
    Removes metadata from images and tries to sanitize text files that are uploaded as well
    """
    fh.stream.seek(0)
    data = fh.stream.read(settings.MAX_FILE_SIZE_PER_FILE + 1)
    if not data or len(data) > settings.MAX_FILE_SIZE_PER_FILE:
        return None, None, None
    is_jpeg = data.startswith(b"\xff\xd8\xff")
    is_png = data.startswith(b"\x89PNG\r\n\x1a\n")
    if not is_jpeg and not is_png:
        if b"\x00" in data:
            return None, None, None
        try:
            data = sanitize_debug_logs(data)
        except:
            return None, None, None
        if len(data) > settings.MAX_FILE_SIZE_PER_FILE:
            return None, None, None
        return data, "text/plain", "txt"
    with Image.open(BytesIO(data), formats=["JPEG", "PNG"]) as img:
        if img.width * img.height > MAX_IMAGE_PIXELS:
            return None, None, None
        if getattr(img, "n_frames", 1) != 1:
            return None, None, None
        img.load()
        img_format = img.format
        img = ImageOps.exif_transpose(img)
        if img_format == "JPEG":
            mode = "RGB"
            content_type = "image/jpeg"
            extension = "jpg"
        elif img_format == "PNG":
            mode = "RGBA"
            content_type = "image/png"
            extension = "png"
        else:
            mode = None
            content_type = None
            extension = None
        if mode is None:
            return None, None, None
        pixels = img.convert(mode)
        clean = Image.frombytes(mode, pixels.size, pixels.tobytes())
        with BytesIO() as output:
            if img_format == "JPEG":
                clean.save(
                    output,
                    format="JPEG",
                    quality=95,
                    subsampling=0
                )
            else:
                clean.save(output, format="PNG")
            sanitized = output.getvalue()
            if len(sanitized) > settings.MAX_FILE_SIZE_PER_FILE:
                return None, None, None
            return sanitized, content_type, extension
