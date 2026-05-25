#!/usr/bin/env python3
"""
Password Strength Analyzer
Evaluates password length, complexity, uniqueness, and suggests stronger alternatives.
Optional SQLite integration prevents reuse of previously stored password hashes.
"""

import argparse
import hashlib
import re
import secrets
import sqlite3
import string
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

DB_PATH = Path(__file__).parent / "password_history.db"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "letmein", "trustno1", "dragon", "baseball", "iloveyou", "master",
    "sunshine", "ashley", "bailey", "shadow", "superman", "qazwsx",
    "michael", "football", "welcome", "jesus", "ninja", "mustang",
    "password1", "admin", "login", "princess", "solo", "starwars",
}


@dataclass
class StrengthResult:
    score: int
    max_score: int
    strength_label: str
    feedback: list[str]
    checks: dict[str, bool]


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_hashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


def is_password_reused(username: str, password: str) -> bool:
    init_db()
    pwd_hash = hash_password(password)
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT 1 FROM password_hashes WHERE username = ? AND password_hash = ?",
            (username, pwd_hash),
        ).fetchone()
    return row is not None


def store_password_hash(username: str, password: str) -> None:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO password_hashes (username, password_hash) VALUES (?, ?)",
            (username, hash_password(password)),
        )


def analyze_password(password: str) -> StrengthResult:
    feedback: list[str] = []
    checks: dict[str, bool] = {}
    score = 0
    max_score = 100

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))
    has_no_spaces = " " not in password
    not_common = password.lower() not in COMMON_PASSWORDS
    no_sequential = not bool(
        re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", password.lower())
    )
    no_repeated = not bool(re.search(r"(.)\1{2,}", password))

    checks["length_8+"] = length >= 8
    checks["length_12+"] = length >= 12
    checks["lowercase"] = has_lower
    checks["uppercase"] = has_upper
    checks["digits"] = has_digit
    checks["special_chars"] = has_special
    checks["no_spaces"] = has_no_spaces
    checks["not_common"] = not_common
    checks["no_sequential"] = no_sequential
    checks["no_repeated_chars"] = no_repeated

    if length >= 12:
        score += 25
    elif length >= 8:
        score += 15
        feedback.append("Use at least 12 characters for stronger security.")
    else:
        feedback.append("Password is too short (minimum 8 characters).")

    if length >= 16:
        score += 10

    complexity_types = sum([has_lower, has_upper, has_digit, has_special])
    score += complexity_types * 10
    if complexity_types < 4:
        missing = []
        if not has_lower:
            missing.append("lowercase letters")
        if not has_upper:
            missing.append("uppercase letters")
        if not has_digit:
            missing.append("numbers")
        if not has_special:
            missing.append("special characters")
        feedback.append(f"Add: {', '.join(missing)}.")

    if not_common:
        score += 15
    else:
        feedback.append("Avoid commonly used passwords.")

    if no_sequential:
        score += 10
    else:
        feedback.append("Avoid sequential patterns (e.g. 1234, abcd).")

    if no_repeated:
        score += 10
    else:
        feedback.append("Avoid repeating the same character three or more times.")

    if has_no_spaces:
        score += 5
    else:
        feedback.append("Remove spaces from your password.")

    unique_chars = len(set(password))
    if unique_chars >= len(password) * 0.7:
        score += 15
    else:
        feedback.append("Increase character variety for better uniqueness.")

    score = min(score, max_score)

    if score >= 85:
        label = "Very Strong"
    elif score >= 70:
        label = "Strong"
    elif score >= 50:
        label = "Moderate"
    elif score >= 30:
        label = "Weak"
    else:
        label = "Very Weak"

    if not feedback:
        feedback.append("Excellent password! Keep it private and unique per account.")

    return StrengthResult(score, max_score, label, feedback, checks)


def generate_strong_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        result = analyze_password(candidate)
        if result.score >= 85:
            return candidate


def suggest_alternatives(password: str, count: int = 3) -> list[str]:
    suggestions = [generate_strong_password(14 + i) for i in range(count)]
    base = analyze_password(password)
    if base.score < 50 and password:
        improved = list(password)
        if not re.search(r"[A-Z]", password):
            improved.append(secrets.choice(string.ascii_uppercase))
        if not re.search(r"[a-z]", password):
            improved.append(secrets.choice(string.ascii_lowercase))
        if not re.search(r"\d", password):
            improved.append(secrets.choice(string.digits))
        if not re.search(r"[^A-Za-z0-9]", password):
            improved.append(secrets.choice("!@#$%^&*"))
        while len(improved) < 14:
            improved.append(secrets.choice(string.ascii_letters + string.digits))
        hybrid = "".join(improved[:16])
        if analyze_password(hybrid).score >= 70:
            suggestions.insert(0, hybrid)
    return suggestions


def print_report(password: str, username: Optional[str] = None) -> None:
    result = analyze_password(password)
    print("\n" + "=" * 50)
    print("  PASSWORD STRENGTH ANALYZER")
    print("=" * 50)
    print(f"\nStrength: {result.strength_label} ({result.score}/{result.max_score})")
    print("\nSecurity Checks:")
    for check, passed in result.checks.items():
        status = "PASS" if passed else "FAIL"
        print(f"  [{status}] {check.replace('_', ' ')}")

    print("\nRecommendations:")
    for item in result.feedback:
        print(f"  - {item}")

    if username:
        if is_password_reused(username, password):
            print(f"\n[!] WARNING: This password was used before for user '{username}'.")
        else:
            print(f"\n[OK] Password is not in history for user '{username}'.")

    print("\nSuggested Stronger Passwords:")
    for i, suggestion in enumerate(suggest_alternatives(password), 1):
        print(f"  {i}. {suggestion}")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Password Strength Analyzer")
    parser.add_argument("-p", "--password", help="Password to analyze")
    parser.add_argument("-u", "--username", help="Username for reuse check")
    parser.add_argument("--store", action="store_true", help="Store password hash after check")
    parser.add_argument("--interactive", action="store_true", help="Interactive mode")
    args = parser.parse_args()

    if args.interactive or not args.password:
        print("Password Strength Analyzer (interactive)")
        password = input("Enter password to analyze: ")
        username = input("Username (optional, for reuse check): ").strip() or None
    else:
        password = args.password
        username = args.username

    print_report(password, username)

    if args.store and username:
        store_password_hash(username, password)
        print(f"Password hash stored for user '{username}' (hash only, never plaintext).")


if __name__ == "__main__":
    main()
