"""Remove personal data, credentials and download links before anything is stored."""
import re

RULES = [
    # links first: they can contain any of the patterns below
    (re.compile(r"(?i)\b(?:https?|ftp|hxxps?|magnet|tg):[^\s<>\"']+"), "[link removed]"),
    (re.compile(r"(?i)\b(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion\S*"), "[link removed]"),
    (re.compile(r"(?i)\b(?:t\.me|mega\.nz|gofile\.io|anonfiles?\.\w+|pixeldrain\.com|mediafire\.com)/\S+"), "[link removed]"),
    # email:password and email|password pairs
    (re.compile(r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)+\s*[:;|]\s*\S+"), "[credential removed]"),
    (re.compile(r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)+"), "[email removed]"),
    (re.compile(r"(?i)\b(?:password|passwd|pwd|pass|decryption key)\s*[:=]\s*\S+"), "[credential removed]"),
    (re.compile(r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}"), "[hash removed]"),
    (re.compile(r"\b[a-fA-F0-9]{32,}\b"), "[hash removed]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[id removed]"),
    (re.compile(r"(?<![\d,.])(?:\d[ -]?){12,18}\d(?![\d,])"), "[number removed]"),
    (re.compile(r"(?<!\w)\+\d[\d ()-]{7,}\d"), "[phone removed]"),
]


def redact(text, limit=None):
    text = text or ""
    for pattern, replacement in RULES:
        text = pattern.sub(replacement, text)
    text = re.sub(r"\s+", " ", text).strip()
    if limit and len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text
