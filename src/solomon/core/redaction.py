"""Secret redaction for anything that leaves the process (reports, Zabbix, logs)."""

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class Redactor:
    @staticmethod
    def sensitive(key: str) -> bool:
        normalized = key.lower().replace("-", "_")
        return any(
            word in normalized
            for word in (
                "token",
                "secret",
                "password",
                "passwd",
                "api_key",
                "apikey",
                "authorization",
                "sessionid",
                "session_id",
                "cookie",
                "community",
            )
        ) or normalized in {"key", "auth", "credential", "credentials"}

    @classmethod
    def redact_url(cls, url: str) -> str:
        try:
            parts = urlsplit(url)
            if not parts.scheme:
                return cls.redact_string(url)
            query = urlencode(
                [
                    (key, "[REDACTED]" if cls.sensitive(key) else value)
                    for key, value in parse_qsl(parts.query, keep_blank_values=True)
                ]
            )
            host = parts.hostname or ""
            if ":" in host:
                host = f"[{host}]"
            authority = f"{host}:{parts.port}" if parts.port else host
            return urlunsplit((parts.scheme, authority, parts.path, query, ""))
        except ValueError:
            return "[INVALID URL]"

    @classmethod
    def redact_string(cls, value: str) -> str:
        value = re.sub(r"(?i)bearer\s+[^\s,;\"']+", "Bearer [REDACTED]", value)
        return re.sub(
            r"(?i)((?:password|passwd|api[_-]?key|(?:access[_-]?)?token|secret)\s*[=:]\s*)"
            r"[^\s&;\"']+",
            r"\1[REDACTED]",
            value,
        )

    @classmethod
    def redact_data(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: "[REDACTED]" if cls.sensitive(str(key)) else cls.redact_data(item)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [cls.redact_data(item) for item in value]
        if isinstance(value, str):
            return (
                cls.redact_url(value)
                if value.startswith(("http://", "https://"))
                else cls.redact_string(value)
            )
        return value
