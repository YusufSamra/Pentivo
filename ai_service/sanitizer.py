"""Data sanitizer — hides sensitive identifiers before any text leaves this machine
for a cloud API, and restores the real values in the model's response.

Why it exists: when AI_MODE = "cloud", the decision prompt (and later the report /
attack-path prompts) can contain real target IPs, hostnames, or leaked secrets. This
layer swaps them for placeholders (HOST_1, DOMAIN_1, ...) on the way out and swaps them
back on the way in. The mapping lives ONLY in RAM on this machine and is never sent.

Honest scope: regex matching reduces exposure, it does not guarantee zero leak — unusual
identifiers or banner strings can still slip through. Treat it as a safety net, not a
promise. Secrets are redacted outright and never restored.
"""

import re

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# hostnames / domains: at least one dot and an alphabetic TLD (so "2.3.4" is NOT matched)
_HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|key)\b\s*[:=]\s*\S+"
)


class DataSanitizer:
    def __init__(self):
        self.map = {}          # real value -> placeholder
        self.reverse = {}      # placeholder -> real value
        self._n = 0

    def _placeholder(self, real, tag):
        if real in self.map:
            return self.map[real]
        self._n += 1
        ph = f"{tag}_{self._n}"
        self.map[real] = ph
        self.reverse[ph] = real
        return ph

    def mask(self, text: str) -> str:
        if not isinstance(text, str):
            return text
        # 1) redact credentials outright — never sent, never restored
        text = _SECRET_RE.sub(r"\1: [REDACTED]", text)
        # 2) IPs -> HOST_n  (longest first so overlapping matches replace cleanly)
        for ip in sorted(set(_IP_RE.findall(text)), key=len, reverse=True):
            text = text.replace(ip, self._placeholder(ip, "HOST"))
        # 3) hostnames / domains -> DOMAIN_n
        for host in sorted(set(_HOST_RE.findall(text)), key=len, reverse=True):
            text = text.replace(host, self._placeholder(host, "DOMAIN"))
        return text

    def unmask(self, text: str) -> str:
        if not isinstance(text, str):
            return text
        for ph, real in self.reverse.items():
            text = text.replace(ph, real)
        return text