import re
import unicodedata


class ContentFilter(object):

    """
    Creates a content filter object that allows us to block and replace words characters with "*"
    """

    seperator = r"[\s._\-*~|/\\]{0,3}"

    def __init__(self, blocked_words):
        words = {
            self.normalize_text(word.strip())
            for word in blocked_words
            if isinstance(word, str) and word.strip()
        }
        words.discard("")
        words = sorted(words, key=len, reverse=True)
        patterns = [self.build_pattern(word)for word in words]
        self.pattern = re.compile(
            r"(?<!\w)(?:" +
            "|".join(patterns) +
            r")(?!\w)",
            re.IGNORECASE
        ) if patterns else None

    @classmethod
    def build_pattern(cls, word):
        if len(word) < 4:
            return re.escape(word)
        return cls.seperator.join(re.escape(char) for char in word)

    @staticmethod
    def normalize_text(text):
        text = unicodedata.normalize("NFKC", text)
        return "".join(
            char for char in text
            if unicodedata.category(char) != "Cf"
        )

    def censor(self, text):
        if not isinstance(text, str) or not self.pattern:
            return text
        normalized = self.normalize_text(text)
        if not self.pattern.search(normalized):
            return text
        return self.pattern.sub(lambda match: "*" * len(match.group()), normalized)

    def contains_blocked_content(self, text):
        if not self.pattern or not isinstance(text, str):
            return False
        return bool(self.pattern.search(self.normalize_text(text)))
