"""Classify one added line. Return kinds only — never the matched text."""

import math
import re

AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_ASSIGN = re.compile(
    r"(?i)(?:export\s+)?aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"
)
_B64_40 = re.compile(r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")
_AWS_SESSION = re.compile(
    r"(?i)(?:export\s+)?aws_session_token\s*[=:]\s*['\"]?([^'\"\s]+)"
)
_ACCOUNT_LABEL = re.compile(
    r"(?i)\b(?:aws[_\s-]*)?account[_\s-]*(?:id|number)\b\D{0,12}(\d{12})\b"
)
_ARN = re.compile(r"\barn:(aws|aws-us-gov|aws-cn):([^:\s]+):([^:\s]*):([^:\s]*):(\S+)")
_PRESIGN_CREDENTIAL = re.compile(r"(?i)X-Amz-Credential=")
_PRESIGN_SIGNATURE = re.compile(r"(?i)X-Amz-Signature=")
_FINGERPRINT = re.compile(r"\b(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}\b")
_PAR_URL = re.compile(r"https?://\S*?/p/([A-Za-z0-9_-]{40,})")
_GITHUB_TOKEN = re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{16,}\b")
_DATABASE_URI = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|oracle)://([^:@/\s]+):([^@\s]+)@"
)
_STRIPE_LIVE = re.compile(r"\b(?:sk_live_|rk_live_)[A-Za-z0-9]{8,}\b")
_PLACEHOLDER_ACCOUNTS = {"000000000000", "123456789012"}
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
_ASSIGNMENT_PAIR = re.compile(
    r"""(?i)(?:^|[^A-Za-z0-9_])["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*(?:"([^"\\]*)"|'([^'\\]*)'|([^\s,;#]+))"""
)
_AMPLIFY_FILES = {"amplifyconfiguration.json", "aws-exports.js"}
_AMPLIFY_SENSITIVE_NAME = re.compile(r"(?i)(?:api_?key|client_?secret)")
_CLIENT_SECRET_NAME = re.compile(r"(?i)client_?secret")
_ENTROPY_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|secret|token|api_?key|bearer|passphrase)(?:_|$)"
)
_UUID = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "packages.lock.json",
}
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
    from config import EXCLUDED_EMAILS

    excluded = {address.strip().lower() for address, _type in EXCLUDED_EMAILS}
    for match in EMAIL.finditer(line):
        local, domain = match.group(1).rsplit("@", 1)
        domain = domain.lower().rstrip(".")
        local = local.lower()
        if f"{local}@{domain}" in excluded:
            continue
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


def _placeholder_token(value: str) -> bool:
    lowered = value.lower()
    if lowered.endswith(".example"):
        return True
    if "example" in lowered or "placeholder" in lowered or "changeme" in lowered:
        return True
    return bool(re.fullmatch(r"(example)+", lowered))


def _aws_secret_access_key(line: str) -> bool:
    assigned = _AWS_SECRET_ASSIGN.search(line)
    if assigned and not _placeholder_token(assigned.group(1)):
        return True
    if not AWS_ACCESS_KEY.search(line):
        return False
    return any(not _placeholder_token(match.group(1)) for match in _B64_40.finditer(line))


def _aws_session_token(line: str) -> bool:
    match = _AWS_SESSION.search(line)
    if not match:
        return False
    value = match.group(1)
    return len(value) >= 20 and _looks_like_real_secret(value)


def _aws_account_id(line: str) -> bool:
    for match in _ACCOUNT_LABEL.finditer(line):
        if match.group(1) not in _PLACEHOLDER_ACCOUNTS:
            return True
    for match in _ARN.finditer(line):
        account = match.group(4)
        if "example" in match.group(0).lower():
            continue
        if re.fullmatch(r"\d{12}", account) and account not in _PLACEHOLDER_ACCOUNTS:
            return True
    return False


def _quoted_regions(line: str):
    for match in re.finditer(r'"([^"\\]*)"|\'([^\'\\]*)\'', line):
        inner = match.group(1) if match.group(1) is not None else match.group(2)
        yield inner


def _aws_arn(line: str) -> bool:
    """A quoted ARN whose account field is 12 digits. Templates are allowed."""
    for inner in _quoted_regions(line):
        if "example" in inner.lower():
            continue
        for match in _ARN.finditer(inner):
            account = match.group(4)
            if not re.fullmatch(r"\d{12}", account):
                continue
            if account in _PLACEHOLDER_ACCOUNTS:
                continue
            return True
    return False


def _presigned_s3_url(line: str) -> bool:
    return bool(_PRESIGN_CREDENTIAL.search(line) and _PRESIGN_SIGNATURE.search(line))


def _oci_fingerprint(line: str) -> bool:
    for match in _FINGERPRINT.finditer(line):
        hexes = match.group(0).replace(":", "").lower()
        if hexes in {"0" * 32, "f" * 32}:
            continue
        return True
    return False


def _oci_par_url(line: str) -> bool:
    for match in _PAR_URL.finditer(line):
        if not _placeholder_token(match.group(1)):
            return True
    return False


def _assignments(line: str):
    for match in _ASSIGNMENT_PAIR.finditer(line):
        value = next(group for group in match.group(2, 3, 4) if group is not None)
        yield match.group(1), value.strip().rstrip(",;")


def _quoted_assignments(line: str):
    for match in _ASSIGNMENT_PAIR.finditer(line):
        if match.group(2) is None and match.group(3) is None:
            continue
        value = match.group(2) if match.group(2) is not None else match.group(3)
        yield match.group(1), value.strip().rstrip(",;")


def _cognito_client_secret(line: str) -> bool:
    for name, value in _assignments(line):
        lowered = name.lower()
        if "cognito" in lowered and _CLIENT_SECRET_NAME.search(lowered):
            if _looks_like_real_secret(value):
                return True
    return False


def _is_amplify_config(path: str) -> bool:
    return _posix_path(path).rsplit("/", 1)[-1] in _AMPLIFY_FILES


def _amplify_secret(path: str, line: str) -> bool:
    if not _is_amplify_config(path):
        return False
    for name, value in _assignments(line):
        if _AMPLIFY_SENSITIVE_NAME.search(name) and _looks_like_real_secret(value):
            return True
    return False


def _oci_auth_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in {"auth_token", "oci_auth_token", "customer_secret_key"}:
        return True
    if "oci_auth_token" in lowered or lowered.endswith("customer_secret_key"):
        return True
    return "ocir" in lowered and bool(re.search(r"password|passwd|secret|token", lowered))


def _oci_auth_token(line: str) -> bool:
    for name, value in _assignments(line):
        if _oci_auth_name(name) and _looks_like_real_secret(value):
            return True
    return False


def _database_uri(line: str) -> bool:
    for match in _DATABASE_URI.finditer(line):
        if _looks_like_real_secret(match.group(2)):
            return True
    return False


def _entropy_name(name: str) -> bool:
    normalized = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()
    return bool(_ENTROPY_NAME.search(normalized))


def _is_lockfile(path: str) -> bool:
    name = _posix_path(path).rsplit("/", 1)[-1]
    return name.endswith(".lock") or name in _LOCKFILES


def _is_git_config(path: str) -> bool:
    full = _posix_path(path)
    name = full.rsplit("/", 1)[-1]
    if name in {".gitconfig", "gitconfig"}:
        return True
    return full == ".config/git/config" or full.endswith("/.config/git/config")


def _shannon_entropy(value: str) -> float:
    length = len(value)
    if length == 0:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _entropy_substitution(value: str) -> bool:
    return "$(" in value or "${" in value or "`" in value


def _high_entropy_secret(path: str, line: str) -> bool:
    """Last check. Only a quoted literal can be a random secret."""
    if _is_lockfile(path):
        return False
    for name, value in _quoted_assignments(line):
        if not _entropy_name(name) or _UUID.fullmatch(value):
            continue
        if _entropy_substitution(value):
            continue
        if len(value) < 20 or not _looks_like_real_secret(value):
            continue
        minimum = 4.5 if " " in value else 4.0
        if _shannon_entropy(value) >= minimum:
            return True
    return False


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
    if _aws_secret_access_key(line):
        kinds.append("aws_secret_access_key")
    if _aws_session_token(line):
        kinds.append("aws_session_token")
    if _aws_account_id(line):
        kinds.append("aws_account_id")
    if _aws_arn(line):
        kinds.append("aws_arn")
    if _presigned_s3_url(line):
        kinds.append("presigned_s3_url")
    if PRIVATE_KEY.search(line):
        kinds.append("private_key")
    if _cognito_user_pool(line):
        kinds.append("cognito_user_pool_id")
    if _cognito_identity_pool(line):
        kinds.append("cognito_identity_pool_id")
    if _cognito_client_secret(line):
        kinds.append("cognito_client_secret")
    if _amplify_secret(path, line):
        kinds.append("amplify_secret")
    if _ocid(line):
        kinds.append("ocid")
    if _oci_fingerprint(line):
        kinds.append("oci_fingerprint")
    if _oci_par_url(line):
        kinds.append("oci_par_url")
    if _oci_auth_token(line):
        kinds.append("oci_auth_token")
    if _GITHUB_TOKEN.search(line):
        kinds.append("github_token")
    if _database_uri(line):
        kinds.append("database_uri")
    if _STRIPE_LIVE.search(line):
        kinds.append("stripe_secret_key")
    if _personal_email(line) and not _is_git_config(path):
        kinds.append("personal_email")
    if working_pin(line):
        kinds.append("pin_credential")
    if is_env_example(path) and example_env_has_real_secret(line):
        kinds.append("env_example_secret")
    if not kinds and _high_entropy_secret(path, line):
        kinds.append("high_entropy_secret")
    return kinds
