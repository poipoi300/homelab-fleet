"""Pure secret-hygiene detectors and redactors (zero I/O)."""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from typing import Any

from pydantic import JsonValue, ValidationError

_BASIC_AUTH_RE = re.compile(r"(?i)(?<![A-Za-z0-9-])Basic\s+([A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=])")
_CLI_ARG = r"""(?:"(?:[^"\\\r\n]|\\[^\r\n]){1,512}"|'(?:[^'\\\r\n]|\\[^\r\n]){1,512}'|\S+)"""
_NON_PLAIN_ASCII_RE = re.compile(r"[\\&%\x00-\x1f]")

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
            r"(?:(?:\r?\n(?:(?!-----BEGIN )[A-Za-z0-9+/=:., \t-]{0,128})){1,128}"
            r"(?:\r?\n-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)?"
            r"|[ \t]+[A-Za-z0-9+/= \t]{1,2048}-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)?"
        ),
    ),
    (
        "putty-private-key",
        re.compile(r"(?im)^(?:PuTTY-User-Key-File-\d+:|Private-Lines:\s*\d+)"),
    ),
    ("fleet-approval-token", re.compile(r"(?<![A-Za-z0-9])apr_[A-Za-z0-9_-]{24,}")),
    ("fleet-enrollment-token", re.compile(r"(?<![A-Za-z0-9])enr_tok_[A-Za-z0-9_-]{24,}")),
    ("wireguard-private-key", re.compile(r"(?im)^[ \t]*PrivateKey[ \t]*=[ \t]*\S+")),
    ("wireguard-preshared-key", re.compile(r"(?im)^[ \t]*PresharedKey[ \t]*=[ \t]*\S+")),
    ("url-embedded-credentials", re.compile(r"(?i)[a-z][a-z0-9+.-]{0,31}://[^/\s@]{0,128}:[^/\s@]{1,256}@")),
    (
        "dsn-embedded-credentials",
        re.compile(
            r"(?<![A-Za-z0-9:/@])[A-Za-z0-9._-]{1,64}:[^\s/@:]{2,128}@[A-Za-z0-9.-]{1,128}:[0-9]{1,5}(?![A-Za-z0-9])"
        ),
    ),
    (
        "webhook-secret-url",
        re.compile(
            r"https://(?:hooks\.slack\.com/services/T[A-Z0-9]{4,32}/B[A-Z0-9]{4,32}/[A-Za-z0-9]{12,64}|"
            r"(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{8,32}/[A-Za-z0-9_-]{20,128})"
        ),
    ),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,128}")),
    ("telegram-bot-token", re.compile(r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_-]{30,64}")),
    ("anthropic-key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,160}")),
    ("openai-key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,160}")),
    ("xai-key", re.compile(r"(?<![A-Za-z0-9])xai-[A-Za-z0-9_-]{16,160}")),
    ("github-pat", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,160}")),
    ("aws-access-key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("op-service-token", re.compile(r"(?<![A-Za-z0-9])op_service_account_[A-Za-z0-9_-]{12,160}")),
    ("tailscale-auth-key", re.compile(r"(?<![A-Za-z0-9])tskey-(?:auth|api|client|ephemeral)-[A-Za-z0-9_-]{12,128}")),
    ("stripe-live-key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,128}")),
    ("gitlab-pat", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,128}")),
    ("huggingface-token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,128}")),
    ("npm-token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{24,128}")),
    ("pypi-token", re.compile(r"(?<![A-Za-z0-9])pypi-AgE[A-Za-z0-9_-]{20,256}")),
    ("sendgrid-key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{20,128}")),
    ("digitalocean-token", re.compile(r"(?<![A-Za-z0-9])do[por]_v1_[a-f0-9]{40,128}")),
    (
        "age-secret-key",
        re.compile(r"(?i)(?<![A-Za-z0-9])AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}(?![A-Za-z0-9])"),
    ),
    (
        "bearer-header",
        re.compile(
            r"(?i)(?:Authorization[ \t]*:[ \t]*Bearer[ \t]+\S+|(?<![A-Za-z0-9-])Bearer[ \t]+[A-Za-z0-9._~+/=-]{4,})"
        ),
    ),
    ("basic-auth-header", _BASIC_AUTH_RE),
    ("truenas-api-key", re.compile(r"(?<![A-Za-z0-9])[1-9][0-9]{0,4}-[A-Za-z0-9]{40,128}(?![A-Za-z0-9])")),
    (
        "jwt-token",
        re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}"),
    ),
    (
        "password-hash",
        re.compile(
            r"(?:\$2[abyx]\$\d{2}\$[./A-Za-z0-9]{53}"
            r"|\$apr1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22}"
            r"|\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}"
            r"|\$[56]\$[^\s:]{8,256}"
            r"|\$y\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{1,64}\$[./A-Za-z0-9]{12,128}"
            r"|\$gy\$[^\s:$]{1,16}\$[^\s:$]{1,64}\$[^\s:$]{12,128}"
            r"|\$7\$[./A-Za-z0-9$]{12,256}"
            r"|\$argon2(?:id|i|d)\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=._-]{4,128}\$[A-Za-z0-9+/=._-]{12,256}"
            r"|\$scrypt\$[^\s:$]{4,64}\$[A-Za-z0-9+/=._-]{4,128}\$[A-Za-z0-9+/=._-]{12,256}"
            r"|\$?pbkdf2(?:[-_][a-z0-9]{1,16})?\$\d+\$[^\s:$]{4,128}\$[^\s:$]{12,256})"
        ),
    ),
    ("raw-base64-key", re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")),
    (
        "cli-inline-password",
        re.compile(
            r"(?i)\b(?:"
            rf"ipmitool\b[^\r\n;|&]{{0,200}}[ \t]+-P[ \t]*{_CLI_ARG}"
            rf"|mysql\b[^\r\n;|&]{{0,200}}[ \t]+-p{_CLI_ARG}"
            rf"|sshpass\b[^\r\n;|&]{{0,120}}[ \t]+-p[ \t]*{_CLI_ARG}"
            r"|curl\b[^\r\n;|&]{0,200}[ \t]+(?:-u[ \t]*|--user(?:[ \t]+|=))"
            r"(?:\"(?:[^\"\\\r\n:]|\\[^\r\n]){1,64}:(?:[^\"\\\r\n]|\\[^\r\n]){1,512}\""
            r"|'(?:[^'\\\r\n:]|\\[^\r\n]){1,64}:(?:[^'\\\r\n]|\\[^\r\n]){1,512}'"
            r"|[^\s:'\"]{1,64}:[^\s]+)"
            rf"|wg[ \t]+set\b[^\r\n;|&]{{0,160}}\b(?:private-key|preshared-key)[ \t]+{_CLI_ARG}"
            r"|smbclient\b[^\r\n;|&]{0,200}[ \t]+(?:-U[ \t]*|--user(?:[ \t]+|=))"
            r"(?:\"(?:[^\"\\\r\n%]|\\[^\r\n]){1,64}%(?:[^\"\\\r\n]|\\[^\r\n]){1,512}\""
            r"|'(?:[^'\\\r\n%]|\\[^\r\n]){1,64}%(?:[^'\\\r\n]|\\[^\r\n]){1,512}'"
            r"|[^\s%'\"]{1,64}%[^\s]+)"
            rf"|pihole\b[^\r\n;|&]{{0,120}}(?:\bsetpassword\b[ \t]+{_CLI_ARG}|[ \t]+-a[ \t]+-p[ \t]*{_CLI_ARG})"
            rf"|redis-cli\b[^\r\n;|&]{{0,200}}[ \t]+(?:-a[ \t]*|--pass(?:[ \t]+|=)){_CLI_ARG}"
            rf"|docker[ \t]+login\b[^\r\n;|&]{{0,200}}[ \t]+(?:-p[ \t]*|--password(?:[ \t]+|=)){_CLI_ARG}"
            rf"|htpasswd\b[^\r\n;|&]{{0,120}}[ \t]+-(?:[a-zA-Z]{{0,8}}n[a-zA-Z]{{0,8}}b[a-zA-Z]{{0,8}}"
            rf"|[a-zA-Z]{{0,8}}b[a-zA-Z]{{0,8}}n[a-zA-Z]{{0,8}})[ \t]+\S+[ \t]+{_CLI_ARG}"
            rf"|htpasswd\b[^\r\n;|&]{{0,120}}[ \t]+-[a-zA-Z]{{0,8}}b[a-zA-Z]{{0,8}}[ \t]+\S+[ \t]+\S+[ \t]+{_CLI_ARG}"
            r"|(?:echo|printf)\b[^\r\n:|]{1,160}:[^\s|'\"]{1,128}[^|\r\n]{0,40}\|[ \t]*(?:sudo[ \t]+)?chpasswd\b"
            r"|(?:sudo[ \t]+)?chpasswd\b[^\r\n;|&]{0,80}<<<[^\r\n:|]{0,120}:[^\s'\"]+"
            r"|(?:sudo[ \t]+)?chpasswd\b[^\r\n;|&]{0,80}<<[^\r\n]{0,40}\r?\n[^\r\n:]{0,120}:[^\s]+"
            rf"|snmp(?:walk|get|set|bulkwalk)\b[^\r\n;|&]{{0,200}}[ \t]+-c[ \t]*{_CLI_ARG}"
            rf"|ldapsearch\b[^\r\n;|&]{{0,200}}[ \t]+-w[ \t]*{_CLI_ARG}"
            rf"|mosquitto_(?:pub|sub)\b[^\r\n;|&]{{0,200}}[ \t]+-P[ \t]*{_CLI_ARG}"
            rf"|openssl\b[^\r\n;|&]{{0,160}}[ \t]+(?:-k[ \t]+|-pass[ \t]+pass:){_CLI_ARG}"
            rf"|wpa_passphrase\b[ \t]+{_CLI_ARG}[ \t]+{_CLI_ARG}"
            rf"|username[ \t]+\S+[ \t]+(?:privilege[ \t]+\d+[ \t]+)?(?:password|secret)[ \t]+(?:\d+[ \t]+)?{_CLI_ARG}"
            rf"|key-string[ \t]+(?:\d+[ \t]+)?{_CLI_ARG}"
            r")"
        ),
    ),
    (
        "cli-secret-flag",
        re.compile(
            r"(?i)(?:(?:^|\s)--(?:[a-z0-9_-]{0,32}[_-])?(?:password|passwd|passphrase|pass|pw|secret|"
            rf"token|api[_-]?key)(?:[ \t]+|=){_CLI_ARG}"
            rf"|\b(?:SSHPASS|BW_SESSION|OP_SESSION_[A-Z0-9_]{{1,48}})={_CLI_ARG})"
        ),
    ),
    ("url-auth-param", re.compile(r"(?i)[?&#](?:auth|key|sig|x-amz-signature)=[^\s&#\"']+")),
    (
        "url-encoded-secret",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:password|passwd|passphrase|passcode|secret|token|api[_-]?key|auth[_-]?key|psk)"
            r"%3d[^\s&#\"']+"
        ),
    ),
    (
        "env-secret-space",
        re.compile(
            r"(?:^|[\s{,])\\?[\"']?(?:(?:[A-Z0-9]{1,24}_)?(?:POSTGRES|MYSQL|MARIADB|REDIS|MONGO|AUTHELIA|SMTP|"
            r"BITWARDEN|TRUENAS|IPMI|PIHOLE|ADMIN|ROOT|DB|API|AUTH|JWT|SESSION|ENCRYPTION|SIGNING)_"
            r"(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY)|PASSWORD|PASSPHRASE)\b[ \t]+"
            rf"({_CLI_ARG})"
        ),
    ),
    (
        "inline-secret-assignment",
        re.compile(
            r"(?im)(?:^|[\s{,&?;#/\"'])(?:\\?[\"']|:)?("
            r"[a-z0-9_.-]{0,48}(?:password|passwort|passwd|passphrase|passcode|pincode|contrasena|senha|parola|"
            r"parola[ _-]?d'?ordine|wachtwoord|haslo|hasło|losenord|lösenord|salasana|private[ _-]?key|"
            r"priv[ _-]?key|pre[ _-]?shared[ _-]?key|psk|api[ _-]?key|auth[ _-]?key|secret[ _-]?key|"
            r"access[ _-]?key|wifi[ _-]?key|totp(?:[ _-]?seed)?|mfa[ _-]?seed|"
            r"recovery[ _-]?(?:codes?|key)|luks[ _-]?key|unlock[ _-]?key|mot[ _-]?de[ _-]?passe|kennwort|"
            r"signing[ _-]?key|encryption[ _-]?key|hmac[ _-]?key|cookie|authelia[ _-]?session|"
            r"session[ _-]?(?:id|token|cookie)|snmp[ _-]?community|proxy[ _-]?authorization|authorization|"
            r"client[ _-]?secret|auth[ _-]?token|sshpass|x[ _-]?amz[ _-]?signature|"
            r"tokens?|secret|credentials?|bearer|master[ _-]?key|webpassword)(?:[_-]?[a-z0-9]{1,16})?"
            r"|(?:[a-z0-9_.-]{0,48}[_.-])?(?:pass|pwd|pw|pin|mdp|community)"
            r"|(?:пароль|пapoль|パスワード|密码)"
            r")\\?[\"']?"
            r"[ \t]*(?:=>|[:=])[ \t]*"
            r"(?:"
            r"([|>][+-]?[ \t]*(?:\r?\n[ \t]+[^\r\n]{0,512}){1,32}"
            r"|(?:\r?\n[ \t]+[^\r\n:]{1,512}){1,32})"
            r'|\\?"((?:[^"\\\r\n]|\\[^\r\n]){1,512})\\?"'
            r"|\\?'((?:[^'\\\r\n]|\\[^\r\n]){1,512})\\?'"
            r"|([^\r\n\"',}&;#\\>]{1,512})"
            r")",
        ),
    ),
    (
        "netrc-inline-secret",
        re.compile(
            r"(?i)\b(?:machine[ \t]+\S+[ \t]+)?login[ \t]+[^\s\"']+[ \t]+password[ \t]+"
            r"(\"(?:[^\"\\\r\n]|\\[^\r\n]){1,256}\"|'(?:[^'\\\r\n]|\\[^\r\n]){1,256}'|[^\s\"'`,;!?]{3,256})"
        ),
    ),
    (
        "inline-prose-secret",
        re.compile(
            r"(?i)\b(?:password|passwort|passwd|passphrase|passcode|secret|api[_ -]?key|auth[_ -]?key|"
            r"senha|parola|wachtwoord|haslo|hasło|losenord|lösenord|salasana)[ \t]+is"
            r"([ \t]*[:=][ \t]*|[ \t]+)"
            r"(\"(?:[^\"\\\r\n]|\\[^\r\n]){1,256}\"|'(?:[^'\\\r\n]|\\[^\r\n]){1,256}'|[^\r\n\"'`.,;!?]{4,256})",
        ),
    ),
)

_SAFE_ASSIGNMENT_KEY_SUFFIXES: frozenset[str] = frozenset(
    {
        "required",
        "policy",
        "mode",
        "enabled",
        "disabled",
        "timeout",
        "ttl",
        "count",
        "length",
        "min",
        "max",
        "port",
        "header",
        "type",
        "kind",
        "format",
        "algo",
        "method",
        "scheme",
        "provider",
        "status",
        "state",
        "prompt",
        "hint",
        "rotation",
        "expiry",
        "expires",
    }
)

_NON_SECRET_ASSIGNMENT_LITERALS: frozenset[str] = frozenset(
    {"!", "*", "!!", "[REDACTED]", "{", "[", "null", "None", "true", "false", "True", "False"}
)
_PROSE_NON_SECRET_WORDS: frozenset[str] = frozenset(
    {
        "required",
        "missing",
        "invalid",
        "expired",
        "revoked",
        "consumed",
        "empty",
        "blank",
        "none",
        "null",
        "unset",
        "redacted",
        "stored",
        "managed",
        "bound",
        "never",
        "always",
        "disabled",
        "enabled",
        "locked",
        "hidden",
        "masked",
        "hashed",
        "encrypted",
        "used",
        "valid",
        "verified",
        "checked",
        "needed",
        "optional",
        "recommended",
        "forbidden",
        "rejected",
        "blocked",
        "prohibited",
        "only",
        "from",
        "with",
        "without",
        "already",
        "still",
        "unknown",
        "different",
        "same",
        "resolved",
        "configured",
        "present",
        "absent",
        "allowed",
        "denied",
        "supported",
        "unsupported",
        "passed",
        "failed",
        "read",
        "written",
        "generated",
        "rotated",
        "removed",
        "cleared",
        "synced",
        "scanned",
        "printed",
        "echoed",
        "leaked",
        "scrubbed",
        "[redacted]",
    }
)

_SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwort",
    "passwd",
    "passphrase",
    "passcode",
    "pincode",
    "contrasena",
    "senha",
    "parola",
    "wachtwoord",
    "haslo",
    "losenord",
    "salasana",
    "secret",
    "privatekey",
    "privkey",
    "presharedkey",
    "psk",
    "apikey",
    "authkey",
    "accesskey",
    "secretkey",
    "apitoken",
    "authtoken",
    "accesstoken",
    "clientsecret",
    "sshpass",
    "xamzsignature",
    "credential",
    "bearer",
    "authorization",
    "proxyauthorization",
    "cookie",
    "signingkey",
    "encryptionkey",
    "hmackey",
    "masterkey",
    "snmpcommunity",
    "totp",
    "mfaseed",
    "recoverycode",
    "recoverykey",
    "lukskey",
    "unlockkey",
    "wifikey",
    "motdepasse",
    "kennwort",
)
_NON_ASCII_SENSITIVE_KEYWORDS: tuple[str, ...] = ("пароль", "パスワード", "密码", "hasło", "lösenord")

_SENSITIVE_KEY_SEGMENTS: frozenset[str] = frozenset({"pass", "pwd", "pw", "pin", "mdp", "community"})
_PUBLIC_OR_META_KEY_SEGMENTS: frozenset[str] = frozenset(
    {
        "pub",
        "public",
        "pubkey",
        "authorized",
        "ssh",
        "sshpubkey",
        "fingerprint",
        "sha256",
        "hash",
        "name",
        "type",
        "id",
        "ref",
        "label",
        "lookup",
        "mode",
        "path",
        "file",
    }
)
_RAW_B64_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_SSH_PUBKEY_PREFIX_RE = re.compile(
    r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com)\s+$"
)
_PUBLIC_KEY_FIELD_NORMS: frozenset[str] = frozenset({"wireguardpublickey"})
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

# Strictly opaque structural token-identifier fields (never secret_ref, api_token_id, password_token_id, etc.).
_SAFE_TOKEN_META_KEYS: frozenset[str] = frozenset({"tokenid", "enrollmenttokenid", "approvaltokenid"})
_SAFE_TOKEN_ID_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,63}$")

_SECRET_REF_PROVIDERS: frozenset[str] = frozenset({"bitwarden", "onepassword", "keyring", "env"})
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0410": "A",
        "\u0435": "e",  # Cyrillic e
        "\u0415": "E",
        "\u043e": "o",  # Cyrillic o
        "\u041e": "O",
        "\u0440": "p",  # Cyrillic p
        "\u0420": "P",
        "\u0441": "c",  # Cyrillic c
        "\u0421": "C",
        "\u0445": "x",  # Cyrillic x
        "\u0425": "X",
        "\u0443": "y",  # Cyrillic y
        "\u0423": "Y",
        "\u0456": "i",  # Cyrillic i
        "\u0406": "I",
        "\u0455": "s",  # Cyrillic s
        "\u0405": "S",
        "\u0458": "j",  # Cyrillic je
        "\u0408": "J",
        "\u0475": "v",  # Cyrillic izhitsa
        "\u0474": "V",
        "\u04bb": "h",  # Cyrillic h
        "\u04cf": "l",  # Cyrillic palochka
        "\u04c0": "I",
        "\u0501": "d",  # Cyrillic komi de
        "\u0500": "D",
        "\u051d": "w",  # Cyrillic we
        "\u051c": "W",
        "\u0261": "g",  # Latin script g
        "\u041d": "H",
        "\u041c": "M",
        "\u0422": "T",
        "\u041a": "K",
        "\u0412": "B",
        "\u03bf": "o",  # Greek omicron
        "\u039f": "O",
        "\u03b1": "a",  # Greek alpha
        "\u0391": "A",
        "\u0392": "B",
        "\u03b5": "e",  # Greek epsilon
        "\u0395": "E",
        "\u0397": "H",
        "\u03b9": "i",  # Greek iota
        "\u0399": "I",
        "\u03ba": "k",  # Greek kappa
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u03bd": "v",  # Greek nu
        "\u03c1": "p",  # Greek rho
        "\u03a1": "P",
        "\u03c4": "t",  # Greek tau
        "\u03a4": "T",
        "\u03c7": "x",  # Greek chi
        "\u03a7": "X",
        "\u0142": "l",  # Polish slashed l
        "\u0141": "L",
    }
)


def _fold_unicode(text: str) -> str:
    """Apply NFKC compatibility folding, strip invisible/combining marks, and fold common confusables."""
    if text.isascii():
        return text
    nfkc = unicodedata.normalize("NFKC", text)
    decomposed = unicodedata.normalize("NFKD", nfkc)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in {"Cf", "Mn"})
    return stripped.translate(_CONFUSABLE_MAP)


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", _fold_unicode(key).lower())


def _key_segments(key: str) -> tuple[str, ...]:
    folded = _fold_unicode(key)
    split_camel = _CAMEL_BOUNDARY_RE.sub("_", folded)
    return tuple(part.lower() for part in re.split(r"[^A-Za-z0-9]+", split_camel) if part)


def is_sensitive_key(key: str) -> bool:
    """Return True when a field/dict key name denotes a credential or secret (case/camelCase/hyphen-insensitive)."""
    raw_lower = key.lower()
    if any(marker in raw_lower for marker in _NON_ASCII_SENSITIVE_KEYWORDS):
        return True
    norm = _normalize_key(key)
    if not norm or norm in _SAFE_TOKEN_META_KEYS:
        return False
    if norm in {"token", "tokens", "auth"} or norm.endswith(("token", "tokens")):
        return True
    if any(marker in norm for marker in _SENSITIVE_KEY_SUBSTRINGS):
        return True
    return any(seg in _SENSITIVE_KEY_SEGMENTS for seg in _key_segments(key))


def _is_raw_key_in_key_field(key: str, value: object) -> bool:
    """Return True when a non-public `*key` field holds a raw 32-byte base64 cryptographic key (e.g. WireGuard)."""
    if not isinstance(value, str) or _RAW_B64_KEY_RE.fullmatch(value.strip()) is None:
        return False
    segs = _key_segments(key)
    if "key" not in segs and "keys" not in segs:
        return False
    return not any(seg in _PUBLIC_OR_META_KEY_SEGMENTS for seg in segs)


def _is_safe_token_meta_value(key_norm: str, value: object) -> bool:
    if key_norm not in _SAFE_TOKEN_META_KEYS:
        return False
    if value is None:
        return True
    if not isinstance(value, str) or not _SAFE_TOKEN_ID_VALUE_RE.fullmatch(value):
        return False
    return find_secret_violation(value) is None


def is_secret_ref_dict(value: object) -> bool:
    """Return True when `value` matches the serialized shape of a `SecretRef`."""
    return (
        isinstance(value, dict)
        and set(value) == {"provider", "ref"}
        and value.get("provider") in _SECRET_REF_PROVIDERS
        and isinstance(value.get("ref"), str)
    )


def _looks_like_basic_auth_payload(payload: str) -> bool:
    """Return True when a `Basic <token>` payload decodes to `user:pass` or is a long base64 token."""
    raw = payload.rstrip("=")
    if len(raw) % 4 == 1:
        return False
    padded = raw + "=" * (-len(raw) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    return ":" in decoded or len(raw) >= 16


def _is_safe_assignment_key(key_name: str) -> bool:
    segs = _key_segments(key_name)
    return len(segs) >= 2 and segs[-1] in _SAFE_ASSIGNMENT_KEY_SUFFIXES


def _assignment_value_span(match: re.Match[str]) -> tuple[str, int, int]:
    """Return `(value_text, start, end)` for whichever value group matched in `inline-secret-assignment`."""
    for grp in (2, 3, 4, 5):
        val = match.group(grp)
        if val is not None:
            start, end = match.span(grp)
            if grp == 5:
                trimmed = val.rstrip(" \t")
                return trimmed, start, start + len(trimmed)
            return val, start, end
    return "", match.start(), match.start()


def _is_non_secret_prose(sep: str, val: str) -> bool:
    stripped = val.strip().strip("\"'`")
    if not stripped or stripped in _NON_SECRET_ASSIGNMENT_LITERALS:
        return True
    lower = stripped.lower()
    if lower in _PROSE_NON_SECRET_WORDS:
        return True
    has_punct_sep = ":" in sep or "=" in sep
    if not has_punct_sep:
        first_word = lower.split(None, 1)[0]
        if first_word in _PROSE_NON_SECRET_WORDS or first_word in {
            "not",
            "no",
            "a",
            "an",
            "the",
            "set",
            "in",
            "on",
            "at",
            "by",
            "for",
            "to",
            "of",
            "kept",
            "held",
            "saved",
        }:
            return True
    return False


def _find_secret_in_single_form(
    text: str,
    *,
    allowed_norm: set[str],
    allow_public_key_value: bool,
    allow_enrollment_token_value: bool,
) -> str | None:
    for label, pattern in _SECRET_VALUE_PATTERNS:
        if label == "fleet-enrollment-token" and allow_enrollment_token_value:
            continue
        for match in pattern.finditer(text):
            if label == "basic-auth-header" and not _looks_like_basic_auth_payload(match.group(1)):
                continue
            if label == "raw-base64-key":
                if allow_public_key_value:
                    continue
                prefix = text[max(0, match.start() - 64) : match.start()]
                if _SSH_PUBKEY_PREFIX_RE.search(prefix) is not None:
                    continue
            if label == "inline-secret-assignment":
                key_name = match.group(1)
                val, _s, _e = _assignment_value_span(match)
                norm_key = _normalize_key(key_name)
                if (
                    not val
                    or _is_safe_token_meta_value(norm_key, val)
                    or _is_safe_assignment_key(key_name)
                    or norm_key in allowed_norm
                    or val in _NON_SECRET_ASSIGNMENT_LITERALS
                    or (key_name == "NOPASSWD" and val == "ALL")
                ):
                    continue
            if label == "inline-prose-secret" and _is_non_secret_prose(match.group(1), match.group(2)):
                continue
            if label == "netrc-inline-secret":
                val = match.group(1).strip().strip("\"'")
                if not val or val in _NON_SECRET_ASSIGNMENT_LITERALS or val.lower() in _PROSE_NON_SECRET_WORDS:
                    continue
            return label
    return None


def find_secret_violation(
    text: str,
    *,
    allow_keys: frozenset[str] = frozenset(),
    allow_public_key_value: bool = False,
    allow_enrollment_token_value: bool = False,
) -> str | None:
    """Return the first matching secret rule name if `text` looks like raw secret material."""
    allowed_norm = {_normalize_key(key) for key in allow_keys}
    hit = _find_secret_in_single_form(
        text,
        allowed_norm=allowed_norm,
        allow_public_key_value=allow_public_key_value,
        allow_enrollment_token_value=allow_enrollment_token_value,
    )
    if hit is not None:
        return hit
    if text.isascii() and _NON_PLAIN_ASCII_RE.search(text) is None:
        return None
    folded = _fold_unicode(text)
    if folded != text:
        hit = _find_secret_in_single_form(
            folded,
            allowed_norm=allowed_norm,
            allow_public_key_value=allow_public_key_value,
            allow_enrollment_token_value=allow_enrollment_token_value,
        )
        if hit is not None:
            return hit
    shadow, _spans = _build_shadow_view(text)
    if shadow != text and shadow != folded:
        return _find_secret_in_single_form(
            shadow,
            allowed_norm=allowed_norm,
            allow_public_key_value=allow_public_key_value,
            allow_enrollment_token_value=allow_enrollment_token_value,
        )
    return None


def _scrub_single_form(text: str) -> str:
    cleaned = text
    for label, pattern in _SECRET_VALUE_PATTERNS:
        if label == "inline-secret-assignment":

            def _sub_assign(match: re.Match[str]) -> str:
                key_name = match.group(1)
                val, s_start, s_end = _assignment_value_span(match)
                if (
                    not val
                    or _is_safe_assignment_key(key_name)
                    or val in _NON_SECRET_ASSIGNMENT_LITERALS
                    or (key_name == "NOPASSWD" and val == "ALL")
                ):
                    return match.group(0)
                rel_start = s_start - match.start()
                rel_end = s_end - match.start()
                whole = match.group(0)
                return whole[:rel_start] + "[REDACTED]" + whole[rel_end:]

            cleaned = pattern.sub(_sub_assign, cleaned)
        elif label == "inline-prose-secret":

            def _sub_prose(match: re.Match[str]) -> str:
                if _is_non_secret_prose(match.group(1), match.group(2)):
                    return match.group(0)
                rel_start = match.start(2) - match.start()
                rel_end = match.end(2) - match.start()
                whole = match.group(0)
                return whole[:rel_start] + "[REDACTED]" + whole[rel_end:]

            cleaned = pattern.sub(_sub_prose, cleaned)
        elif label == "netrc-inline-secret":

            def _sub_netrc(match: re.Match[str]) -> str:
                val = match.group(1).strip().strip("\"'")
                if not val or val in _NON_SECRET_ASSIGNMENT_LITERALS or val.lower() in _PROSE_NON_SECRET_WORDS:
                    return match.group(0)
                rel_start = match.start(1) - match.start()
                rel_end = match.end(1) - match.start()
                whole = match.group(0)
                return whole[:rel_start] + "[REDACTED]" + whole[rel_end:]

            cleaned = pattern.sub(_sub_netrc, cleaned)
        elif label == "basic-auth-header":
            cleaned = pattern.sub(
                lambda m: "[REDACTED]" if _looks_like_basic_auth_payload(m.group(1)) else m.group(0),
                cleaned,
            )
        elif label == "raw-base64-key":

            def _sub_b64(match: re.Match[str], source: str = cleaned) -> str:
                prefix = source[max(0, match.start() - 64) : match.start()]
                if _SSH_PUBKEY_PREFIX_RE.search(prefix) is not None:
                    return match.group(0)
                return "[REDACTED]"

            cleaned = pattern.sub(_sub_b64, cleaned)
        else:
            cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_OCT_DIGITS = frozenset("01234567")
_HTML_ENTITY_RE = re.compile(r"&(?:#[0-9]{1,7}|#x[0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")


def _build_shadow_view(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode repr/octal/percent escapes, HTML entities, and Unicode chars while preserving original spans."""
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        orig_end = i + 1
        decoded: str | None = None
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in ("t", "n", "r"):
                decoded = " "
                orig_end = i + 2
            elif nxt == "x" and i + 4 <= n and all(c in _HEX_DIGITS for c in text[i + 2 : i + 4]):
                cp = int(text[i + 2 : i + 4], 16)
                decoded = chr(cp) if cp < 0x110000 else None
                orig_end = i + 4
            elif nxt == "u" and i + 6 <= n and all(c in _HEX_DIGITS for c in text[i + 2 : i + 6]):
                cp = int(text[i + 2 : i + 6], 16)
                decoded = chr(cp) if cp < 0x110000 else None
                orig_end = i + 6
            elif nxt == "U" and i + 10 <= n and all(c in _HEX_DIGITS for c in text[i + 2 : i + 10]):
                cp = int(text[i + 2 : i + 10], 16)
                decoded = chr(cp) if cp < 0x110000 else None
                orig_end = i + 10
            elif i + 4 <= n and all(c in _OCT_DIGITS for c in text[i + 1 : i + 4]):
                cp = int(text[i + 1 : i + 4], 8)
                if 0x20 <= cp <= 0x7E:
                    decoded = chr(cp)
                    orig_end = i + 4
        elif ch == "%" and i + 3 <= n and all(c in _HEX_DIGITS for c in text[i + 1 : i + 3]):
            cp = int(text[i + 1 : i + 3], 16)
            if 0x20 <= cp <= 0x7E:
                decoded = chr(cp)
                orig_end = i + 3
                if (
                    decoded == "%"
                    and orig_end + 2 <= n
                    and all(c in _HEX_DIGITS for c in text[orig_end : orig_end + 2])
                ):
                    nested_cp = int(text[orig_end : orig_end + 2], 16)
                    if 0x20 <= nested_cp <= 0x7E:
                        decoded = chr(nested_cp)
                        orig_end = orig_end + 2
        elif ch == "&":
            entity_match = _HTML_ENTITY_RE.match(text, i)
            if entity_match is not None:
                raw_entity = entity_match.group(0)
                unescaped = html.unescape(raw_entity)
                if unescaped != raw_entity:
                    decoded = unescaped
                    orig_end = entity_match.end()
                    if decoded == "&":
                        nested = _HTML_ENTITY_RE.match("&" + text[orig_end : orig_end + 36])
                        if nested is not None:
                            nested_val = html.unescape(nested.group(0))
                            if nested_val != nested.group(0):
                                decoded = nested_val
                                orig_end = orig_end + nested.end() - 1
        if decoded is None:
            decoded = ch
        folded = (
            " " if len(decoded) == 1 and ord(decoded) < 0x20 and decoded not in ("\n", "\r") else _fold_unicode(decoded)
        )
        for out_ch in folded:
            chars.append(out_ch)
            spans.append((i, orig_end))
        i = orig_end
    return "".join(chars), spans


def _scrub_shadow_spans(text: str) -> str:
    """Scrub secret spans detected on the escape-decoded + Unicode-folded shadow view back into `text`."""
    if text.isascii() and _NON_PLAIN_ASCII_RE.search(text) is None:
        return text
    shadow, spans = _build_shadow_view(text)
    if not shadow or shadow == text:
        return text
    intervals: list[tuple[int, int]] = []
    for label, pattern in _SECRET_VALUE_PATTERNS:
        for match in pattern.finditer(shadow):
            if label == "basic-auth-header" and not _looks_like_basic_auth_payload(match.group(1)):
                continue
            if label == "raw-base64-key":
                prefix = shadow[max(0, match.start() - 64) : match.start()]
                if _SSH_PUBKEY_PREFIX_RE.search(prefix) is not None:
                    continue
            if label == "inline-secret-assignment":
                key_name = match.group(1)
                val, s_start, s_end = _assignment_value_span(match)
                if (
                    not val
                    or _is_safe_assignment_key(key_name)
                    or val in _NON_SECRET_ASSIGNMENT_LITERALS
                    or (key_name == "NOPASSWD" and val == "ALL")
                ):
                    continue
            elif label == "inline-prose-secret":
                if _is_non_secret_prose(match.group(1), match.group(2)):
                    continue
                s_start, s_end = match.span(2)
            elif label == "netrc-inline-secret":
                val = match.group(1).strip().strip("\"'")
                if not val or val in _NON_SECRET_ASSIGNMENT_LITERALS or val.lower() in _PROSE_NON_SECRET_WORDS:
                    continue
                s_start, s_end = match.span(1)
            else:
                s_start, s_end = match.span()
            if s_start < s_end and s_end <= len(spans):
                intervals.append((spans[s_start][0], spans[s_end - 1][1]))
    if not intervals:
        return text
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    out: list[str] = []
    cursor = 0
    for start, end in merged:
        out.append(text[cursor:start])
        out.append("[REDACTED]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def scrub_secrets_in_text(text: str) -> str:
    """Replace any secret-shaped spans with `[REDACTED]`, guaranteeing no residual secret match remains."""
    cleaned = _scrub_single_form(text)
    cleaned = _scrub_shadow_spans(cleaned)
    if find_secret_violation(cleaned) is not None:
        lines = cleaned.splitlines(keepends=True)
        scrubbed_lines = [
            ("[REDACTED]\n" if line.endswith("\n") else "[REDACTED]")
            if find_secret_violation(line) is not None
            else line
            for line in lines
        ]
        cleaned = "".join(scrubbed_lines)
        if find_secret_violation(cleaned) is not None:
            return "[REDACTED]"
    return cleaned


def scrub_untrusted_name(raw: object, *, max_len: int = 128) -> str:
    """Sanitize an untrusted tool/method/action identifier by redacting the entire string if secret-bearing."""
    text = str(raw)
    if len(text) > max_len:
        return "[OVERSIZED_IDENTIFIER]"
    if find_secret_violation(text) is not None:
        return "[REDACTED]"
    return text


def scrub_identifier(raw: object, *, max_len: int = 128) -> str:
    """Safely format an untrusted identifier before quoting, redacting raw secret or oversized inputs upfront."""
    if isinstance(raw, str):
        if len(raw) > max_len:
            return "'[OVERSIZED_IDENTIFIER]'"
        if find_secret_violation(raw) is not None:
            return "'[REDACTED]'"
    rendered = repr(raw)
    if len(rendered) > max_len + 2:
        return "'[OVERSIZED_IDENTIFIER]'"
    return scrub_secrets_in_text(rendered)


def scrub_loc_segment(part: object, *, max_len: int = 128) -> str | int:
    """Sanitize a validation error `loc` segment without echoing or regex-scanning oversized attacker keys."""
    if isinstance(part, int) and not isinstance(part, bool):
        return part
    text = str(part)
    if len(text) > max_len:
        return "[OVERSIZED_KEY]"
    return scrub_secrets_in_text(text)


def format_validation_error(error: ValidationError) -> str:
    """Format a Pydantic ValidationError safely without raw `input_value` echoes and with secret scrubbing."""
    parts = [
        f"{'.'.join(str(scrub_loc_segment(seg)) for seg in item.get('loc', ()))}: "
        f"{scrub_secrets_in_text(str(item.get('msg', 'invalid value')))}"
        for item in error.errors(include_url=False, include_input=False)
    ]
    return "; ".join(parts) or "invalid input"


def assert_no_inline_secrets(
    value: Any,
    path: str = "value",
    *,
    allow_keys: frozenset[str] = frozenset(),
    allow_public_key_value: bool = False,
) -> None:
    """Recursively reject raw secret values, secret-bearing dict keys, and sensitive plaintext keys."""
    if is_secret_ref_dict(value):
        hit = find_secret_violation(value["ref"], allow_keys=allow_keys)
        if hit is not None:
            raise ValueError(f"{path}.ref must hold a SecretRef lookup key, not raw secret material ({hit})")
        return
    if isinstance(value, str):
        hit = find_secret_violation(
            value,
            allow_keys=allow_keys,
            allow_public_key_value=allow_public_key_value,
        )
        if hit is not None:
            raise ValueError(f"{path} contains raw secret material ({hit}); use a SecretRef instead")
        return
    if isinstance(value, dict):
        allowed_norm = {_normalize_key(key) for key in allow_keys}
        for key, item in value.items():
            key_str = str(key)
            key_hit = find_secret_violation(key_str, allow_keys=allow_keys)
            if key_hit is not None:
                raise ValueError(f"{path} contains a key with raw secret material ({key_hit}); use a SecretRef instead")
            norm_key = _normalize_key(key_str)
            child_path = f"{path}.{key_str}" if path else key_str
            if key_str in allow_keys or norm_key in allowed_norm:
                continue
            if norm_key in _SAFE_TOKEN_META_KEYS:
                if not _is_safe_token_meta_value(norm_key, item):
                    raise ValueError(
                        f"{child_path} must be an opaque lowercase token identifier, not arbitrary secret material"
                    )
                continue
            if is_sensitive_key(key_str) and not is_secret_ref_dict(item):
                if item is not None:
                    raise ValueError(
                        f"{child_path} cannot store an inline secret; model credentials with SecretRef instead"
                    )
                continue
            if _is_raw_key_in_key_field(key_str, item):
                raise ValueError(
                    f"{child_path} contains raw cryptographic key material; model credentials with SecretRef instead"
                )
            assert_no_inline_secrets(
                item,
                child_path,
                allow_keys=allow_keys,
                allow_public_key_value=norm_key in _PUBLIC_KEY_FIELD_NORMS,
            )
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            assert_no_inline_secrets(
                item,
                f"{path}[{idx}]",
                allow_keys=allow_keys,
                allow_public_key_value=False,
            )


def redact_sensitive(value: JsonValue, *, allow_public_key_value: bool = False) -> JsonValue:
    """Replace sensitive key values, secret-bearing keys, and secret-shaped strings with `[REDACTED]`."""
    if is_secret_ref_dict(value):
        assert isinstance(value, dict)
        ref = str(value["ref"])
        safe_ref = "[REDACTED]" if find_secret_violation(ref) is not None else ref
        return {"provider": value["provider"], "ref": safe_ref}
    if isinstance(value, str):
        return (
            "[REDACTED]"
            if find_secret_violation(value, allow_public_key_value=allow_public_key_value) is not None
            else value
        )
    if isinstance(value, dict):
        redacted: dict[str, JsonValue] = {}
        for key, item in value.items():
            if find_secret_violation(key) is not None:
                redacted["[REDACTED]"] = "[REDACTED]"
                continue
            norm_key = _normalize_key(key)
            if norm_key in _SAFE_TOKEN_META_KEYS and not _is_safe_token_meta_value(norm_key, item):
                redacted[key] = "[REDACTED]"
            elif (is_sensitive_key(key) and not is_secret_ref_dict(item)) or _is_raw_key_in_key_field(key, item):
                redacted[key] = "[REDACTED]" if item is not None else None
            else:
                redacted[key] = redact_sensitive(item, allow_public_key_value=norm_key in _PUBLIC_KEY_FIELD_NORMS)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive(item, allow_public_key_value=allow_public_key_value) for item in value]
    return value
