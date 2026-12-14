
"""Advanced password analysis using zxcvbn."""

import re
from dataclasses import dataclass, field
from typing import Any

from zxcvbn import zxcvbn


STRENGTH_LABELS = {
    0: "Very weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very strong",
}


COMMON_PASSWORDS = {
    "123456",
    "123456789",
    "12345678",
    "password",
    "password1",
    "qwerty",
    "111111",
    "123123",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "iloveyou",
    "abc123",
    "football",
}


SEQUENCE_PATTERNS = (
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


@dataclass
class PasswordReport:
    """Stores the results of password analysis."""

    score: int
    label: str
    guesses: int
    crack_time: str

    feedback: list[str] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def passed_basic_checks(self) -> bool:
        return all(self.checks.values())


def contains_sequence(password: str) -> bool:
    """Detect predictable keyboard and alphabetical sequences."""

    lowered = password.lower()

    for sequence in SEQUENCE_PATTERNS:

        for start in range(len(sequence) - 2):

            chunk = sequence[start:start + 3]
            reverse = chunk[::-1]

            if chunk in lowered or reverse in lowered:
                return True

    return False


def supplementary_checks(password: str):
    """Perform additional password validation."""

    checks = {
        "At least 12 characters":
            len(password) >= 12,

        "Contains lowercase letters":
            bool(re.search(r"[a-z]", password)),

        "Contains uppercase letters":
            bool(re.search(r"[A-Z]", password)),

        "Contains numbers":
            bool(re.search(r"\d", password)),

        "Contains symbols":
            bool(re.search(r"[^A-Za-z0-9]", password)),

        "No long repeated character runs":
            not bool(re.search(r"(.)\1{2,}", password)),

        "No obvious sequences":
            not contains_sequence(password),

        "Not in common password list":
            password.casefold() not in COMMON_PASSWORDS,
    }

    feedback = []

    if len(password) < 12:
        feedback.append(
            "Use at least 12 characters."
        )

    if not checks["Contains lowercase letters"]:
        feedback.append(
            "Consider including lowercase letters."
        )

    if not checks["Contains uppercase letters"]:
        feedback.append(
            "Consider including uppercase letters."
        )

    if not checks["Contains numbers"]:
        feedback.append(
            "Consider including numbers."
        )

    if not checks["Contains symbols"]:
        feedback.append(
            "Consider including special characters."
        )

    if not checks["No long repeated character runs"]:
        feedback.append(
            "Avoid repeating the same character several times."
        )

    if not checks["No obvious sequences"]:
        feedback.append(
            "Avoid predictable sequences such as abc or qwe."
        )

    if not checks["Not in common password list"]:
        feedback.append(
            "This password is commonly used. Choose something unique."
        )

    return checks, feedback


def analyse_password(
    password: str,
    user_inputs: list[str] | None = None
) -> PasswordReport:

    """Analyse a password and return a detailed security report."""

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not password:
        raise ValueError("Password cannot be empty.")

    if "\x00" in password:
        raise ValueError("Password cannot contain null characters.")

    # Analyse password using zxcvbn
    result: dict[str, Any] = zxcvbn(
        password,
        user_inputs=user_inputs or []
    )

    score = int(result["score"])

    # Perform additional security checks
    checks, feedback = supplementary_checks(password)

    # Retrieve zxcvbn feedback
    zxcvbn_feedback = result.get("feedback", {})

    warning = zxcvbn_feedback.get("warning")

    if warning:
        feedback.insert(0, warning)

    for suggestion in zxcvbn_feedback.get("suggestions", []):

        if suggestion not in feedback:
            feedback.append(suggestion)

    # Force common passwords to the lowest rating
    if password.casefold() in COMMON_PASSWORDS:
        score = 0

    # Reduce rating for obvious patterns
    if (
        not checks["No long repeated character runs"]
        or not checks["No obvious sequences"]
    ):
        score = min(score, 2)

    # Retrieve estimated cracking time
    crack_times = result.get("crack_times_display", {})

    crack_time = crack_times.get(
        "offline_fast_hashing_1e10_per_second",
        "Not available"
    )

    return PasswordReport(
        score=score,
        label=STRENGTH_LABELS[score],
        guesses=int(result.get("guesses", 0)),
        crack_time=str(crack_time),
        feedback=feedback,
        checks=checks,
        warnings=[
            "Strength estimates are approximate.",
            "A long, unique passphrase is often easier to remember and harder to guess."
        ]
    )
