"""Classify one added line. Return kinds only — never the matched text."""

import re

AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_REGION = (
    r"(?:us|eu|ap|sa|ca|me|af|il)-(?:gov-)?"
    r"(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-[0-9]"
)
USER_POOL = re.compile(rf"\b{_REGION}_([0-9A-Za-z]{{9}})\b")
IDENTITY_POOL = re.compile(
    rf"\b{_REGION}:([0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-"
    rf"[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{12}})\b"
)
# Realm/region segments may be empty (ocid1.tenancy.oc1..uniqueid).
OCID = re.compile(
    r"(?i)\bocid1\.[a-z0-9]+(?:\.[a-z0-9_-]*){1,}\.[a-z0-9]{40,}(?:\.example)?\b"
)
EMAIL = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\b"
)
PIN_VALUE = re.compile(r"(?<!\d)8930(?!\d)")
REJECT_TEXT = re.compile(
    r"(?i)insecure|reject|must\s+not|mustn'?t|refus|invalid|forbidden|denied|"
    r"disallow|do\s+not\s+use|don'?t\s+use|not\s+be\b|not\s+allowed|blocked"
)
NOT_EQUAL_PIN = re.compile(r"""(?i)!={1,2}\s*['"]8930['"]""")
REJECT_NAME = re.compile(r"(?i)insecure|reject|invalid|forbidden|denied|blocked|disallow")
CREDENTIAL_ASSIGN = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['\"]?8930(?:\b|['\"])"
)
WORKING_PROSE = re.compile(
    r"(?i)(?:pin|password|passcode|credential)\s*(?:is|=|:)\s*['\"]?8930\b|"
    r"use\s+(?:the\s+)?(?:pin\s+|password\s+)?8930\b|"
    r"login\s+with\s+(?:pin\s+)?8930\b"
)
ASSIGNMENT = re.compile(
    r"(?i)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$"
)
SENSITIVE_KEY = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|passcode|secret|token|api_key|apikey|"
    r"access_key|private_key|client_secret|pin)(?:$|_)"
)
PLACEHOLDER_VALUE = re.compile(
    r"(?i)^(changeme|change_me|change-me|password|secret|token|example|"
    r"placeholder|todo|fixme|xxx+|your[-_].*|<.*>|\$\{[^}]+\}|"
    r"replace[-_]?me|sample|dummy|fake|test|none|null|undefined|redacted|"
    r"\*+|insert[-_].*|true|false|0|1)$"
)
EXCLUDED_PATH = re.compile(r"(^|/)(node_modules|vendor|\.git)(/|$)")
BINARY_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".woff",
    ".woff2",
    ".wasm",
    ".mp3",
    ".mp4",
    ".jar",
)

PLACEHOLDER_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "test.com",
    "localhost",
    "email.com",
    "domain.com",
}
CONSUMER_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "ymail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "aol.com",
    "msn.com",
    "fastmail.com",
    "hey.com",
}
VENDOR_DOMAINS = {
    "github.com",
    "gitlab.com",
    "amazonaws.com",
    "amazon.com",
    "google.com",
    "microsoft.com",
    "cloudflare.com",
    "slack.com",
    "npmjs.com",
    "pypi.org",
    "docker.com",
    "docker.io",
    "apache.org",
    "mozilla.org",
    "w3.org",
    "schema.org",
    "ietf.org",
    "iana.org",
    "opensource.org",
    "gnu.org",
    "python.org",
    "nodejs.org",
}
ROLE_OR_GENERIC_LOCAL = {
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "support",
    "admin",
    "info",
    "security",
    "team",
    "dev",
    "contact",
    "hello",
    "sales",
    "legal",
    "abuse",
    "postmaster",
    "webmaster",
    "root",
    "git",
    "nobody",
    "notifications",
    "notify",
    "mailer-daemon",
    "user",
    "username",
    "name",
    "email",
    "yourname",
    "you",
    "foo",
    "bar",
    "test",
    "someone",
    "somebody",
    "example",
    "firstname",
    "lastname",
    "your.email",
    "youremail",
    "first.last",
    "name.surname",
}


def excluded_path(path: str) -> bool:
    if EXCLUDED_PATH.search(path):
        return True
    lowered = path.lower()
    return lowered.endswith(BINARY_EXTENSIONS)


def is_env_example(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return "env" in name and name.endswith((".example", ".sample", ".template", ".dist"))


def is_committed_env(path: str) -> bool:
    if is_env_example(path):
        return False
    name = path.rsplit("/", 1)[-1].lower()
    return name == ".env" or name.startswith(".env.")


def _posix_path(path: str) -> str:
    return path.replace("\\", "/").lower()


def filename_kinds(path: str) -> list[str]:
    """Flag risky filenames from the diff header. The file body is not read."""
    if EXCLUDED_PATH.search(path):
        return []
    full = _posix_path(path)
    name = full.rsplit("/", 1)[-1]
    kinds = []
    if full in {".aws/credentials", ".aws/config"} or full.endswith(
        ("/.aws/credentials", "/.aws/config")
    ):
        kinds.append("aws_shared_credentials")
    if full == ".oci/config" or full.endswith("/.oci/config"):
        kinds.append("oci_config_file")
    if not name.endswith(".example") and (
        name.endswith(".tfstate") or name.endswith(".tfstate.backup")
    ):
        kinds.append("terraform_state")
    if name in {"wallet.zip", "cwallet.sso", "ewallet.p12", "tnsnames.ora"}:
        kinds.append("database_wallet")
    if name in {"id_rsa", "id_ed25519", "id_ecdsa"} or name.endswith(
        (".pem", ".ppk", ".p8")
    ):
        kinds.append("private_key_file")
    return kinds


def _placeholder_id(value: str) -> bool:
    lowered = value.lower()
    if "example" in lowered or "placeholder" in lowered:
        return True
    return bool(re.fullmatch(r"x+", lowered))


def _cognito_user_pool(line: str) -> bool:
    for match in USER_POOL.finditer(line):
        if not _placeholder_id(match.group(1)):
            return True
    return False


def _cognito_identity_pool(line: str) -> bool:
    for match in IDENTITY_POOL.finditer(line):
        suffix = match.group(1).lower()
        if suffix == "00000000-0000-0000-0000-000000000000":
            continue
        if re.fullmatch(r"x{8}-x{4}-x{4}-x{4}-x{12}", suffix):
            continue
        if "example" in suffix:
            continue
        return True
    return False


def _ocid_is_placeholder(token: str) -> bool:
    if token.lower().endswith(".example"):
        return True
    tail = token.split(".")[-1].lower()
    if tail in {"example", "placeholder"}:
        return True
    if re.fullmatch(r"(example)+", tail):
        return True
    return bool(re.fullmatch(r"x{40,}", tail))


def _ocid(line: str) -> bool:
    for match in OCID.finditer(line):
        if not _ocid_is_placeholder(match.group(0)):
            return True
    return False


def _personal_email(line: str) -> bool:
    for match in EMAIL.finditer(line):
        local, domain = match.group(1).rsplit("@", 1)
        domain = domain.lower().rstrip(".")
        local = local.lower()
        if domain.endswith((".example", ".invalid", ".test", ".localhost")):
            continue
        if domain in PLACEHOLDER_DOMAINS or domain in VENDOR_DOMAINS:
            continue
        if local in ROLE_OR_GENERIC_LOCAL or local.startswith("example"):
            continue
        if domain in CONSUMER_DOMAINS:
            return True
        if re.fullmatch(r"[a-z0-9._%+-]{3,}", local):
            return True
    return False


def working_pin(line: str) -> bool:
    """8930 counts only when the line shows it as a credential that works.

    Lines that call 8930 rejected, insecure, or refused are allowed. That
    includes lib/login-pins.js, where the pin is the insecure constant the
    server refuses to accept.
    """
    if not PIN_VALUE.search(line):
        return False
    # A comparison that excludes 8930 is the rejection, not a usable PIN.
    if NOT_EQUAL_PIN.search(line):
        return False
    assignment = CREDENTIAL_ASSIGN.search(line)
    if assignment and not REJECT_NAME.search(assignment.group(1)):
        return True
    if REJECT_TEXT.search(line):
        return False
    if re.search(r"(?i)pin|password|passcode|credential", line) and re.search(
        r"['\"]8930['\"]", line
    ):
        return True
    return bool(WORKING_PROSE.search(line))


def _looks_like_real_secret(value: str) -> bool:
    value = value.strip().strip("'").strip('"').strip()
    if not value or value.startswith("#") or len(value) < 8:
        return False
    if value.lower().endswith(".example"):
        return False
    if PLACEHOLDER_VALUE.fullmatch(value):
        return False
    lowered = value.lower()
    if "example" in lowered or "placeholder" in lowered or "changeme" in lowered:
        return False
    return not bool(re.fullmatch(r"(?i)[x*\-._]+", value))


def example_env_has_real_secret(line: str) -> bool:
    match = ASSIGNMENT.match(line)
    if not match:
        return False
    name, value = match.group(1), match.group(2)
    if not SENSITIVE_KEY.search(name):
        return False
    if re.search(r"(?i)(URL|URI|HOST|HOSTNAME|USER|EMAIL|PATH|PORT|NAME|PREFIX|LABEL)$", name):
        if not re.search(r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN|PIN)$", name):
            return False
    return _looks_like_real_secret(value)


def classify_added_line(path: str, line: str) -> list[str]:
    kinds = []
    if AWS_ACCESS_KEY.search(line):
        kinds.append("aws_access_key_id")
    if PRIVATE_KEY.search(line):
        kinds.append("private_key")
    if _cognito_user_pool(line):
        kinds.append("cognito_user_pool_id")
    if _cognito_identity_pool(line):
        kinds.append("cognito_identity_pool_id")
    if _ocid(line):
        kinds.append("ocid")
    if _personal_email(line):
        kinds.append("personal_email")
    if working_pin(line):
        kinds.append("pin_credential")
    if is_env_example(path) and example_env_has_real_secret(line):
        kinds.append("env_example_secret")
    return kinds
