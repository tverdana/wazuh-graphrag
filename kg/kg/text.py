"""ATT&CK prose without citation markers, markdown links and HTML tags.

Shared by the corpus generator (kg.corpus) and the read path (kg.retrieval), which
must not import the ETL package.
"""

import re

CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")


def clean_attack_text(text: str | None) -> str:
    """ATT&CK prose without citation markers, markdown links and HTML tags."""
    text = CITATION.sub("", text or "")
    text = MD_LINK.sub(r"\1", text)
    text = HTML_TAG.sub("", text)
    lines = [line.rstrip() for line in text.strip().splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines))
