import re


_CREDENTIAL_PATTERN = re.compile(
    r"\b(?P<label>password|passwd|passcode|secret|api[\s_-]?key|"
    r"access[\s_-]?token|bearer)\b\s*"
    r"(?:(?:is)\s+|[:=]\s*)"
    r"(?!(?:not|incorrect|wrong|expired|forgotten|unknown|blank|empty|"
    r"reset|secure|strong|weak)\b)(?P<value>[^\s,;]+?)"
    r"(?P<punctuation>[.!?]?)(?=\s|$)",
    re.IGNORECASE,
)
_PHONE_CANDIDATE_PATTERN = re.compile(
    r"(?<!\w)\+?(?:\d[\s().-]*){5,13}\d(?!\w)"
)
_ISO_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")


class SensitiveCredentialError(ValueError):
    """Raised when a message appears to contain a credential value."""


def contains_credential(text: str) -> bool:
    return _CREDENTIAL_PATTERN.search(text) is not None


def redact_phone_numbers(text: str) -> str:
    def replace_candidate(match: re.Match[str]) -> str:
        candidate = match.group(0)
        digit_count = sum(character.isdigit() for character in candidate)
        if digit_count < 7 or digit_count > 15 or _ISO_DATE_PATTERN.fullmatch(candidate):
            return candidate
        return "[PHONE]"

    return _PHONE_CANDIDATE_PATTERN.sub(replace_candidate, text)


def protect_user_input(text: str) -> str:
    if contains_credential(text):
        raise SensitiveCredentialError
    return redact_phone_numbers(text)


def redact_sensitive_text(text: str) -> str:
    text = _CREDENTIAL_PATTERN.sub(
        lambda match: (
            f"{match.group('label')}=[REDACTED]{match.group('punctuation')}"
        ),
        text,
    )
    return redact_phone_numbers(text)
