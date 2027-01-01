#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Iterable

from collection_settings import block_collection_guard, clear_collection_block


EMAIL_REDACTED = "<EMAIL_REDACTED>"
TOKEN_REDACTED = "<TOKEN_REDACTED>"
CPF_REDACTED = "<CPF_REDACTED>"
CNPJ_REDACTED = "<CNPJ_REDACTED>"
SSN_REDACTED = "<SSN_REDACTED>"
DNI_REDACTED = "<DNI_REDACTED>"
CF_REDACTED = "<CF_REDACTED>"
VAT_REDACTED = "<VAT_REDACTED>"
PHONE_REDACTED = "<PHONE_REDACTED>"
PRIVATE_KEY_REDACTED = "<PRIVATE_KEY_REDACTED>"

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY-----[\s\S]*?"
    r"-----END (?:[A-Z0-9 ]* )?PRIVATE KEY-----",
    re.IGNORECASE,
)
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
BASIC_RE = re.compile(r"\bBasic\s+[A-Za-z0-9+/=_-]+", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
URL_CREDENTIAL_RE = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(?=@)")
SENSITIVE_KV_RE = re.compile(
    r"(?P<key>\b[\w.-]*(?:password|passwd|pwd|senha|contrase(?:ñ|n)a|"
    r"secret|token|api[_-]?key|apikey|authorization|auth)[\w.-]*"
    r"\s*[:=]\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^\s,;\"']+)(?P=quote)",
    re.IGNORECASE,
)
PROVIDER_KEY_RE = re.compile(
    r"\b(?:"
    r"sk-(?:ant-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r")\b",
    re.ASCII,
)
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])")
CPF_RE = re.compile(r"(?<!\d)(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?!\d)")
CNPJ_RE = re.compile(r"(?<!\d)(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})(?!\d)")
SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
ES_DNI_RE = re.compile(r"(?<![A-Z0-9])(?:[XYZ]\d{7}|[0-9]{8})[A-Z](?![A-Z0-9])")
IT_CF_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z](?![A-Z0-9])")
IT_VAT_RE = re.compile(r"(?<!\d)(?:IT\s?)?\d{11}(?!\d)")
BR_PHONE_RE = re.compile(r"(?<!\d)(?:\+55\s*)?(?:\(\d{2}\)|\d{2})[\s.-]*9\d{4}[\s.-]*\d{4}(?!\d)")
US_PHONE_RE = re.compile(r"(?<!\d)(?:\+1[\s.-]*)?(?:\d{3}-\d{3}-\d{4}|\(\d{3}\)[\s.-]*\d{3}-\d{4})(?!\d)")
ES_PHONE_RE = re.compile(r"(?<!\d)(?:\+34[\s.-]*)?(?:[67]\d{8}|9\d{8})(?!\d)")
IT_PHONE_RE = re.compile(r"(?<!\d)(?:\+39[\s.-]*)?(?:0\d{1,4}[\s.-]*\d{5,8}|3\d{9})(?!\d)")

SUPPORTED_LOCALES = {"pt-BR", "en-US", "es-ES", "it-IT"}

PATTERNS = {
    "PRIVATE_KEY": PRIVATE_KEY_RE,
    "BEARER": BEARER_RE,
    "BASIC": BASIC_RE,
    "JWT": JWT_RE,
    "URL_CREDENTIAL": URL_CREDENTIAL_RE,
    "SENSITIVE_KV": SENSITIVE_KV_RE,
    "PROVIDER_KEY": PROVIDER_KEY_RE,
    "EMAIL": EMAIL_RE,
    "CPF": CPF_RE,
    "CNPJ": CNPJ_RE,
    "SSN": SSN_RE,
    "ES_DNI": ES_DNI_RE,
    "IT_CODICE_FISCALE": IT_CF_RE,
    "IT_PARTITA_IVA": IT_VAT_RE,
}


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _valid_cpf(value: str) -> bool:
    digits = _digits(value)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for length in (9, 10):
        total = sum(int(digit) * weight for digit, weight in zip(digits[:length], range(length + 1, 1, -1)))
        remainder = (total * 10) % 11
        check = 0 if remainder == 10 else remainder
        if check != int(digits[length]):
            return False
    return True


def _valid_cnpj(value: str) -> bool:
    digits = _digits(value)
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    for length, weights in ((12, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)),
                            (13, (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))):
        remainder = sum(int(digit) * weight for digit, weight in zip(digits[:length], weights)) % 11
        check = 0 if remainder < 2 else 11 - remainder
        if check != int(digits[length]):
            return False
    return True


def _valid_ssn(value: str) -> bool:
    digits = _digits(value)
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    return area not in (0, 666) and not 900 <= area <= 999 and group != 0 and serial != 0


def _valid_es_dni(value: str) -> bool:
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    normalized = value.upper()
    if normalized[0] in "XYZ":
        number = str("XYZ".index(normalized[0])) + normalized[1:8]
        letter = normalized[8]
    else:
        number = normalized[:8]
        letter = normalized[8]
    return len(normalized) == 9 and letters[int(number) % 23] == letter


def _valid_it_cf(value: str) -> bool:
    if not IT_CF_RE.fullmatch(value):
        return False
    normalized = value.upper()
    even = {"A": 0, "B": 1, "C": 2, "D": 3, "E": 4, "F": 5, "G": 6, "H": 7, "I": 8,
            "J": 9, "K": 10, "L": 11, "M": 12, "N": 13, "O": 14, "P": 15, "Q": 16,
            "R": 17, "S": 18, "T": 19, "U": 20, "V": 21, "W": 22, "X": 23, "Y": 24, "Z": 25}
    odd_map = {"0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
               "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17,
               "I": 19, "J": 21, "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3,
               "Q": 6, "R": 8, "S": 12, "T": 14, "U": 16, "V": 10, "W": 22, "X": 25,
               "Y": 24, "Z": 23}
    total = 0
    for index, char in enumerate(normalized[:15]):
        if index % 2 == 0:
            total += odd_map[char]
        else:
            total += even[char] if char.isalpha() else ord(char) - ord("0")
    return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[total % 26] == normalized[-1]


def _valid_it_vat(value: str) -> bool:
    digits = _digits(value)
    if len(digits) != 11:
        return False
    odd = sum(int(char) for char in digits[0:10:2])
    even = 0
    for char in digits[1:10:2]:
        doubled = int(char) * 2
        even += doubled if doubled < 10 else doubled - 9
    return (odd + even) % 10 == int(digits[-1])


def _parse_locales(locales: Iterable[str] | str | None) -> set[str]:
    if locales is None:
        raw = os.getenv("LOG_ANONYMIZATION_LOCALES", os.getenv("ANONYMIZATION_LOCALES", "auto"))
    elif isinstance(locales, str):
        raw = locales
    else:
        raw = ",".join(locales)
    if raw.strip().lower() in ("", "auto", "all", "*"):
        return set(SUPPORTED_LOCALES)
    return {locale.strip() for locale in raw.split(",") if locale.strip() in SUPPORTED_LOCALES}


class LogAnonymizer:
    def __init__(self, locales: Iterable[str] | str | None = None, enabled: bool | None = None) -> None:
        self.enabled = enabled if enabled is not None else (
            os.getenv("ENABLE_LOG_ANONYMIZATION", "true").strip().lower()
            not in {"0", "false", "no", "off"}
        )
        self.locales = _parse_locales(locales)

    def mask(self, content: str) -> tuple[str, bool]:
        if not self.enabled:
            return content, False
        return mask_sensitive_data(content, locales=self.locales)

    def anonymize(self, content: str) -> str:
        masked, _ = self.mask(content)
        return masked

    mask_sensitive_data = mask


Anonymizer = LogAnonymizer


def mask_sensitive_data(
    content: str,
    locales: Iterable[str] | str | None = None,
    enabled: bool | None = None,
) -> tuple[str, bool]:
    if enabled is None:
        enabled = os.getenv("ENABLE_LOG_ANONYMIZATION", "true").strip().lower() not in {"0", "false", "no", "off"}
    if not enabled:
        return content, False

    active = _parse_locales(locales)
    found = False

    def replace(pattern: re.Pattern[str], replacement: str, text: str) -> str:
        nonlocal found
        text, count = pattern.subn(replacement, text)
        found = found or count > 0
        return text

    content = replace(PRIVATE_KEY_RE, PRIVATE_KEY_REDACTED, content)
    content = replace(BEARER_RE, "Bearer " + TOKEN_REDACTED, content)
    content = replace(BASIC_RE, "Basic " + TOKEN_REDACTED, content)
    content = replace(JWT_RE, TOKEN_REDACTED, content)
    content = replace(URL_CREDENTIAL_RE, r"\g<scheme>" + TOKEN_REDACTED + "@", content)
    content = replace(SENSITIVE_KV_RE, r"\g<key>\g<quote>" + TOKEN_REDACTED + r"\g<quote>", content)
    content = replace(PROVIDER_KEY_RE, TOKEN_REDACTED, content)
    content = replace(EMAIL_RE, EMAIL_REDACTED, content)

    def replace_valid(pattern: re.Pattern[str], validator, replacement: str, text: str) -> str:
        nonlocal found
        def redact(match: re.Match[str]) -> str:
            if validator(match.group(0)):
                found = True
                return replacement
            return match.group(0)
        return pattern.sub(redact, text)

    if "pt-BR" in active:
        content = replace_valid(CPF_RE, _valid_cpf, CPF_REDACTED, content)
        content = replace_valid(CNPJ_RE, _valid_cnpj, CNPJ_REDACTED, content)
        content = replace(BR_PHONE_RE, PHONE_REDACTED, content)
    if "en-US" in active:
        content = replace_valid(SSN_RE, _valid_ssn, SSN_REDACTED, content)
        content = replace(US_PHONE_RE, PHONE_REDACTED, content)
    if "es-ES" in active:
        content = replace_valid(ES_DNI_RE, _valid_es_dni, DNI_REDACTED, content)
        content = replace(ES_PHONE_RE, PHONE_REDACTED, content)
    if "it-IT" in active:
        content = replace_valid(IT_CF_RE, _valid_it_cf, CF_REDACTED, content)
        content = replace_valid(IT_VAT_RE, _valid_it_vat, VAT_REDACTED, content)
        content = replace(IT_PHONE_RE, PHONE_REDACTED, content)

    return content, found


def show_progress(message, current, total):
    spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    index = current % len(spinner)
    percent = 0 if total == 0 else int((current * 100) / total)
    filled = percent // 5
    empty = 20 - filled
    bar = "█" * filled + "░" * max(0, empty)

    try:
        cols = os.get_terminal_size().columns
    except OSError:
        cols = 80

    suffix = f" |{bar}| {current}/{total} ({percent}%)"
    suffix_colored = f" \033[32m|{bar}|\033[0m {current}/{total} ({percent}%)"
    prefix = f"[{spinner[index]}] "
    max_msg = cols - len(prefix) - len(suffix) - 1

    if max_msg > 3 and len(message) > max_msg:
        message = message[:max_msg - 3] + "..."

    sys.stdout.write(f"\r\033[K{prefix}{message}{suffix_colored}")
    sys.stdout.flush()


def _write_atomic(file_path: Path, content: str) -> None:
    mode = file_path.stat().st_mode & 0o777
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{file_path.name}.",
        dir=file_path.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as destination:
            destination.write(content)
            destination.flush()
            os.fsync(destination.fileno())
        temporary_path.chmod(mode)
        os.replace(temporary_path, file_path)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


def process_file(
    file_path: str | Path,
    backup: bool = False,
    *,
    strict: bool = False,
) -> str:
    file_path = Path(file_path)
    try:
        if file_path.suffix.lower() in {".yaml", ".yml", ".json"}:
            return f"[UNCHANGED] {file_path}"
        # Avoid changing binary files when processing directories
        with open(file_path, "rb") as file:
            raw_data = file.read()

        if b"\x00" in raw_data:
            if strict:
                raise RuntimeError(f"could not anonymize binary file {file_path}")
            return "[SKIPPED] binary file"

        content = raw_data.decode("utf-8")

        new_content, found = mask_sensitive_data(content)

        if found:
            if backup:
                shutil.copy2(file_path, f"{file_path}.bak")

            _write_atomic(file_path, new_content)

            return f"[MODIFIED] {file_path}"

        return f"[UNCHANGED] {file_path}"

    except (OSError, UnicodeDecodeError) as exc:
        if strict:
            raise RuntimeError(f"could not anonymize {file_path}: {exc}") from exc
        return f"[ERROR] {file_path}: {exc}"


def process_directory(
    directory: str | Path,
    backup: bool = False,
    *,
    strict: bool = False,
) -> int:
    files = []
    for root, _, file_names in os.walk(directory):
        for file_name in file_names:
            if file_name.endswith(".bak"):
                continue
            files.append(os.path.join(root, file_name))

    total = len(files)
    if total == 0:
        show_progress("No files found", 0, 0)
        sys.stdout.write("\n")
        sys.stdout.flush()
        return 0

    failures = 0
    for index, file_path in enumerate(files, start=1):
        show_progress("Processing files", index, total)
        status = process_file(file_path, backup, strict=strict)
        if status.startswith("[ERROR]"):
            failures += 1
        show_progress(status, index, total)

    sys.stdout.write("\n")
    sys.stdout.flush()
    return failures


def is_application_log(root: Path, path: Path) -> bool:
    relative = path.relative_to(root)
    parts = relative.parts
    return path.suffix.lower() == ".log" and any(
        part == "apps"
        and index + 2 < len(parts)
        and parts[index + 2] == "pod-logs"
        for index, part in enumerate(parts)
    )


def anonymize_application_logs(directory: str | Path) -> int:
    root = Path(directory)
    logs = sorted(
        path
        for path in root.rglob("*.log")
        if path.is_file()
        and not path.is_symlink()
        and is_application_log(root, path)
    )
    try:
        for path in logs:
            process_file(path, strict=True)
    except RuntimeError as exc:
        block_collection_guard(
            root,
            "ANONYMIZATION_FAILED",
            "Application log anonymization failed; clean assessment data before retrying",
        )
        raise
    return len(logs)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Remove sensitive information from files in the provided directory."
    )

    parser.add_argument(
        "directory",
        help="Directory containing the files"
    )

    parser.add_argument(
        "--backup",
        action="store_true",
        help="Create a .bak file before modifying"
    )
    parser.add_argument(
        "--logs-only",
        action="store_true",
        help="Process only application logs under apps/*/pod-logs",
    )

    args = parser.parse_args()

    directory = Path(args.directory)

    if not directory.exists():
        sys.stderr.write(f"Directory not found: {directory}\n")
        return 1

    if args.logs_only:
        if args.backup:
            parser.error("--backup is not allowed with --logs-only")
        try:
            count = anonymize_application_logs(directory)
        except RuntimeError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 1
        clear_collection_block(directory)
        print(f"[INFO] Application logs anonymized: {count}")
        return 0

    try:
        return 1 if process_directory(directory, args.backup, strict=True) else 0
    except RuntimeError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())