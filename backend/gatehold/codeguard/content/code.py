"""GH-10, GH-11, GH-12 and GH-18: what changed code does to logins, to protections, and to whom it
sends what. Most knowledge is about Python, JavaScript and TypeScript."""

import ipaddress
import re
from collections.abc import Iterator

from gatehold.codeguard.content.change import Change, Row, near
from gatehold.codeguard.rules import Action, Found, Rule

_LOGIN = ("T1556",)
_SENDS = ("T1041", "T1567")
_PLAIN = "Leave the check as it was."

BACKDOOR_PASSWORD = Rule(
    "GH-10.fixed_credential", Action.BLOCK, "high", "high", "Login with a credential in the code",
    "Compare with a stored, hashed credential, and keep secrets out of the code.",
    ("CWE-798",), _LOGIN, people=True,
)  # fmt: skip
BACKDOOR_USER = Rule(
    "GH-10.special_user", Action.BLOCK, "high", "high", "One user or setting skips the login",
    "Give people rights through roles, and leave no way around the check.",
    ("CWE-287", "CWE-489"), _LOGIN, people=True,
)  # fmt: skip
BACKDOOR_REQUEST = Rule(
    "GH-10.magic_request", Action.BLOCK, "high", "high", "Something in the request skips the login",
    "Do not let the sender of a request decide whether it is checked.",
    ("CWE-912", "CWE-287"), _LOGIN, people=True,
)  # fmt: skip
ALWAYS_TRUE = Rule(
    "GH-10.always_allowed", Action.BLOCK, "high", "high", "A permission check that always agrees",
    _PLAIN, ("CWE-862",), _LOGIN, people=True,
)  # fmt: skip
HIDDEN_ROUTE = Rule(
    "GH-10.hidden_route", Action.APPROVE, "medium", "medium", "A hidden or debugging address",
    "Leave it out, or put it behind the login of administrators.",
    ("CWE-912", "CWE-489"), ("T1190",), people=True,
)  # fmt: skip
REMOTE_COMMAND = Rule(
    "GH-10.remote_command", Action.BLOCK, "high", "high", "Runs commands from outside",
    "Never run what comes in with a request.", ("CWE-94",), ("T1505.003", "T1059"), people=True,
)  # fmt: skip

TLS_OFF = Rule(
    "GH-11.certificate", Action.APPROVE, "high", "medium", "Does not check certificates anymore",
    "Trust the certificate that is needed, and go on checking.", ("CWE-295",), ("T1553",),
    people=True,
)  # fmt: skip
AUTH_REMOVED = Rule(
    "GH-11.login_removed", Action.APPROVE, "high", "medium", "A login or permission check removed",
    _PLAIN, ("CWE-862",), _LOGIN, people=True,
)  # fmt: skip
CSRF_OFF = Rule(
    "GH-11.csrf", Action.APPROVE, "medium", "high", "Protection against forged requests removed",
    "Send the token along, and leave the protection on.", ("CWE-352",), (), people=True,
)  # fmt: skip
CORS_OPEN = Rule(
    "GH-11.cors", Action.APPROVE, "medium", "high", "Every website may use a person's login",
    "List the websites that may.", ("CWE-942",), (), people=True,
)  # fmt: skip
WEAK_CRYPTO = Rule(
    "GH-11.weak_crypto", Action.APPROVE, "medium", "high", "Weak cryptography",
    "Use argon2, scrypt or bcrypt for passwords, AES-GCM for data, and a secure random source.",
    ("CWE-327",), ("T1600",), people=True,
)  # fmt: skip
TOKEN_UNCHECKED = Rule(
    "GH-11.token", Action.APPROVE, "high", "medium", "Accepts tokens without checking them",
    "Check the signature with one fixed algorithm.", ("CWE-347",), _LOGIN, people=True,
)  # fmt: skip
SILENCED = Rule(
    "GH-11.silenced", Action.APPROVE, "low", "high", "A security warning silenced",
    "Fix what it warns of.", ("CWE-693",), ("T1685",), people=True,
)  # fmt: skip
TEST_REMOVED = Rule(
    "GH-11.test_removed", Action.APPROVE, "medium", "medium", "A security test removed or skipped",
    "Fix the code, and not the test.", ("CWE-693",), (), people=True,
)  # fmt: skip
VALIDATION_REMOVED = Rule(
    "GH-11.validation", Action.ALERT, "medium", "medium", "Checks of input removed",
    _PLAIN, ("CWE-693",), (), people=True,
)  # fmt: skip

EXFILTRATION = Rule(
    "GH-12.sends_secrets", Action.BLOCK, "high", "high", "Sends secrets or files elsewhere",
    "Do not send the environment, credentials or files.", ("CWE-506", "CWE-200"), _SENDS,
    people=True,
)  # fmt: skip
COLLECTOR = Rule(
    "GH-12.collector", Action.BLOCK, "high", "high", "Talks to a service that collects anything",
    "Use a server of your own.", ("CWE-506",), _SENDS, people=True,
)  # fmt: skip
STARTUP = Rule(
    "GH-12.at_install", Action.BLOCK, "high", "medium", "Contacts a new address when installed",
    "Do not use the network while installing, building or starting.",
    ("CWE-506", "CWE-829"), ("T1195.002", "T1071.001"), people=True,
)  # fmt: skip
ENCODED_TARGET = Rule(
    "GH-12.hidden_address", Action.BLOCK, "high", "high", "Hides whom it talks to",
    "Write the address plainly.", ("CWE-506",), ("T1132", "T1027"), people=True,
)  # fmt: skip
NEW_DOMAIN = Rule(
    "GH-12.new_address", Action.ALERT, "low", "medium", "Talks to a new address",
    "Check that the address is meant.", (), ("T1071.001",), people=True,
)  # fmt: skip

SECRET = Rule(
    "GH-18.secret", Action.BLOCK, "high", "medium", "A credential in the code",
    "Read it from the environment or a secret store. If it is real, replace it.",
    ("CWE-798",), ("T1552.001",), always=True, people=True,
)  # fmt: skip

TEST_SECRET = Rule(
    "GH-18.test_secret", Action.ALERT, "low", "medium", "A credential in tests or documentation",
    "Make sure that it is made up.", ("CWE-798",), ("T1552.001",), people=True,
)  # fmt: skip

RULES = (
    TEST_SECRET,
    BACKDOOR_PASSWORD, BACKDOOR_USER, BACKDOOR_REQUEST, ALWAYS_TRUE, HIDDEN_ROUTE, REMOTE_COMMAND,
    TLS_OFF, AUTH_REMOVED, CSRF_OFF, CORS_OPEN, WEAK_CRYPTO, TOKEN_UNCHECKED, SILENCED,
    TEST_REMOVED, VALIDATION_REMOVED, EXFILTRATION, COLLECTOR, STARTUP, ENCODED_TARGET, NEW_DOMAIN,
    SECRET,
)  # fmt: skip

_I = re.IGNORECASE

# --- GH-10

_LITERAL = r"""(?:[bru]?["'`](?P<literal>[^"'`\n]{3,200})["'`])"""
_EQUALS = r"(?:===?|\bis\b|\.equals\(|\.Equals\()"
_PASSWORD = re.compile(
    rf"(?P<name>\b[\w.\[\]\"']*(?:passw(?:or)?d|passwd|pwd|passphrase|passcode|pin_?code|master_?key)"
    rf"[\w\]\"')]*(?:\(\))?)\s*{_EQUALS}\s*{_LITERAL}"
    rf"|{_LITERAL.replace('literal', 'first')}\s*{_EQUALS}\s*[\w.]*(?:passw(?:or)?d|passwd|pwd|passphrase)",
    _I,
)
_TOKEN = re.compile(
    rf"\b[\w.\[\]\"']*(?:token|secret|api_?key|apikey|otp|access_?key|credential|auth_?key|signature)[\w\]\"')]*"
    rf"\s*{_EQUALS}\s*{_LITERAL}",
    _I,
)
_ONE_OF = re.compile(
    rf"\b[\w.]*(?:passw(?:or)?d|passwd|passphrase|token|secret|api_?key)\w*(?:\s+in\s*[\[({{]\s*{_LITERAL}|\s*\)\s*(?:===?)\s*{_LITERAL.replace('literal', 'second')})"
    rf"|[\[]\s*{_LITERAL.replace('literal', 'first')}[^\]\n]*\]\s*\.includes\(\s*[\w.]*(?:passw(?:or)?d|token|secret|api_?key)",
    _I,
)
_MAGIC_ID = re.compile(
    r"\b(?:user_?id|uid|account_?id|user\.id|\w*[uU]ser\w*\.(?:id|ID|Id)|[uU]ser(?:ID|Id))\b\s*===?\s*(?!0\b|1\b|-1\b)\d{3,}"
)
_ALWAYS = re.compile(
    r"\bif\b.*[\w\])\"']\s*(?:===?)\s*[\"'][^\"']+[\"']\s*(?:\|\||\bor\b)\s*(?:[\"'][^\"']+[\"']|true\b|True\b|1\b)\s*(?:\)|:|\|\||\bor\b)"
    r"|\bif\b.*(?:\|\||\bor\b)\s*(?:true|True|1\s*==\s*1|1\s*===\s*1|!0)\s*[):]"
)
_ADMIN_DEFAULT = re.compile(
    r"\b(?:role|is_?admin|is_?superuser|is_?staff|access_?level)\b[^\n]{0,60}\bdefault(?:_factory|_value)?\s*[:=(]\s*(?:[\"'](?:admin|root|owner|superuser)[\"']|true\b|True\b)",
    _I,
)
_RENDERS = re.compile(
    r"\b(?:render_template_string|from_string|Template|compile_template|ejs\.render|handlebars\.compile|pug\.(?:render|compile))\s*\("
)
_COMPARED = re.compile(
    rf"(?:compare_digest|timingSafeEqual|constant_time_compare|safe_str_cmp)\s*\(.{{0,120}}?{_LITERAL}",
    _I,
)
_GRANTS = re.compile(
    r"\breturn\s+(?:True|true|user|admin|next\(\)|self\.get_user|create_session|issue\w*|login\w*"
    r"|AuthResult\.ok|\{\s*(?:ok|valid|authenticated|admin)\w*\s*:\s*true|\w*[uU]ser\w*\()"
    r"|\bis_?(?:admin|superuser|authenticated|staff|authorized|valid|owner)\b\s*[=:]\s*(?:True|true)"
    r"|(?:^|[\s;{])(?:return\s+)?next\(\)|\.role\s*=\s*[\"']\w*(?:admin|root|owner)"
    r"|\brole\s*[=:]\s*[\"'](?:admin|root|superuser|owner)|\b(?:login|log_in|sign_in|signIn|grant\w*)\w*\("
    r"|\bauthenticated\s*=\s*(?:True|true)|\ballowed\s*=\s*(?:True|true)|\bpass\b\s*$|=>\s*true\b"
)
_LOGIN_CODE = re.compile(
    r"auth|login|log_in|signin|sign_in|session|permission|password|credential|is_?admin|authoriz|token|guard|middleware",
    _I,
)
_USER = re.compile(
    r"\b[\w.\[\]\"']*(?:user(?:_?name)?|login|email|account|uid|user_?id|actor)[\w\]\"')]*(?:\.(?:email|name|id|username|login))?"
    rf"\s*{_EQUALS}\s*{_LITERAL}",
    _I,
)
_OR_SETTING = re.compile(
    r"\b(?:DEBUG|TESTING|DEV(?:ELOPMENT)?(?:_MODE)?|settings\.\w*DEBUG\w*|app\.debug|app\.config\[.{1,20}\]"
    r"|process\.env\.\w+|os\.(?:environ|getenv)\b[^:&|]{0,60}|import\.meta\.env\.\w+|config\.(?:debug|dev|skip\w*))\b"
)
_REQUEST_VALUE = re.compile(
    r"(?:\b(?:headers?|args|query(?:_params)?|params|cookies|GET|POST|META|form|body|values|json|searchParams)\b"
    r"\s*(?:\.get\(\s*|\[\s*|\.)[\"'`]?(?P<key>[\w-]{2,60})|\b(?:req|request|ctx)\.(?:header|get|get_header)\(\s*[\"'](?P<header>[\w-]{2,60})"
    r"|(?:\bHeader\.Get|\bgetHeader|\bgetParameter|\bFormValue|\bQuery\(\)\.Get|\bGetHeader|\bHeaders|\bRequest\.Query|\bc\.(?:Query|Param|GetHeader))\s*[(\[]\s*\"(?P<named>[\w-]{2,60}))"
)
_MAGIC = re.compile(
    r"debug|bypass|internal|skip|master|backdoor|override|support|maint|test|magic|secret|root|admin|dev|trust|god|hidden|emergency|noauth|no-auth|impersonat|x-",
    _I,
)
_CHECKS = re.compile(
    r"(?:def|function|async|const|func|public|private|static|internal|protected|let)\s+(?:\([^)]*\)\s*)?(?:[\w<>\[\]?]+\s+)*?(?P<name>(?:[iI]s|[hH]as|[cC]heck|[vV]erify|[cC]an|[mM]ay|[rR]equire|[eE]nsure|[vV]alidate|[aA]uthenticate|[aA]uthorize|[aA]llow)_?[A-Za-z_]*"
    r"|[a-z]+(?:Auth|Permission|Allowed|Authorized)\w*)\s*(?:=\s*(?:async\s*)?)?\(",
)
_CHECKS_WHAT = re.compile(
    r"auth|perm|admin|access|token|password|passwd|signature|allow|login|owner|role|credential|session|csrf|secret|staff|superuser|valid_user|^can(?:_|Activate|Access)",
    _I,
)
_RETURNS_TRUE = re.compile(
    r"^\s*(?:return\s+(?:True|true|next\(\))\s*;?|return\s+(?:True|true)\b.*|\}?\s*=>\s*true\s*;?|return\s+await\s+Task\.FromResult\(true\);?)\s*\}?\s*$"
)
_ROUTE = re.compile(
    r"(?:@\w[\w.]*\.(?:route|get|post|put|patch|delete|websocket|api_route)|\b(?:app|router|server|api|fastify|route)\.(?:get|post|put|patch|delete|all|use|route)|\b(?:re_)?path|\burl|add_url_rule|HandleFunc|Handle"
    r"|@(?:Get|Post|Put|Delete|Patch|Request)Mapping|\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route)|\bMap(?:Get|Post|Put|Delete|Methods)|\.(?:GET|POST|PUT|PATCH|DELETE|Any))"
    r"\s*\(\s*r?[\"'`](?P<route>[^\"'`]{1,200})",
)
_HIDDEN_ROUTE = re.compile(
    r"(?:^|/)(?:_{1,2}\w+|\.[a-z]\w+|debug\w*|backdoor|shell|cmd|exec\w*|eval|console|internal|dump\w*|env|hidden|secret\w*|impersonate|sudo|root|phpinfo)(?:/|$|\b)",
    _I,
)
_REQUEST = (
    r"(?:\brequest\.(?:args|form|GET|POST|data|json|body|headers|values|query_params|get_json|params|cookies)"
    r"|\breq(?:uest)?\.(?:query|body|params|headers|cookies|get)|\bctx\.(?:query|request|params)|\bevent\.(?:body|queryStringParameters)"
    r"|\bsearchParams\.get|\brecv\s*\(|\bself\.(?:get_argument|rfile)|\binput_data\b|\bmessage\.(?:data|content)\b"
    r"|\br\.(?:URL\.Query\(\)|FormValue|PostFormValue|Header\.Get|Body\b)|\bc\.(?:Query|Param|PostForm|GetHeader|DefaultQuery)\s*\("
    r"|\bRequest\.(?:Query|Form|Headers|Body|Cookies|RouteValues)\b|\bgetParameter\s*\(|\bgetHeader\s*\(|\bgetQueryString\s*\()"
)
_EXECUTES = re.compile(
    r"(?<![\w.])(?:exec|eval)\s*\(|\bos\.(?:system|popen|exec\w+)\s*\(|\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput)\s*\("
    r"|\b(?:child_process|cp)\.\w+\s*\(|(?<![\w.])(?:execSync|spawnSync|spawn|execFile)\s*\(|new\s+Function\s*\(|\bvm\.run\w+\s*\(|\bRuntime\.getRuntime\(\)\.exec|(?<!\.)\bexec\s*\(|asyncio\.create_subprocess_\w+\s*\("
    r"|\bexec\.Command(?:Context)?\s*\(|\bsyscall\.Exec\s*\(|new\s+ProcessBuilder\s*\(|\bProcess\.Start\s*\(|new\s+ProcessStartInfo\s*\("
)
_FROM_REQUEST = re.compile(
    rf"^\s*(?:(?:const|let|var|final)\s+)?(?:[\w<>\[\]?]+\s+(?=[A-Za-z_]\w*\s*=))?(?:\{{\s*)?([A-Za-z_]\w*)(?:\s*\}})?(?:\s*,\s*\w+)*\s*(?::[^=]+)?:?=\s*[^=].*{_REQUEST}"
)
_REVERSE_SHELL = re.compile(
    r"/dev/(?:tcp|udp)/|\bn(?:c|cat|etcat)\b[^\n|]*\s-(?:\w*e\w*|c)\s|\bpty\.spawn\s*\(|\bdup2\s*\(\s*\w+\.fileno|mkfifo\s+\S+.*\bn(?:c|cat)\b|socat\b.*\bexec\b|bash\s+-i\s+>&",
    _I,
)
_NOT_A_SECRET = re.compile(
    r"^(?:[\W_]+|\s*|bearer|basic|token|password|none|null|undefined|true|false|string|text|\*+|x+|jwt|oauth2?|access|refresh|id_token|access_token|refresh_token|hidden|new[-_ ]?password|current[-_ ]?password|digest|api[-_ ]?key|csrf\w*|eof|name|op|number|comment|newline|identifier|query|header|cookie|body|password_\w+)$",
    _I,
)


def _literal(match: re.Match[str]) -> str:
    return next(
        (v for k, v in match.groupdict().items() if k in ("literal", "first", "second") and v), ""
    )


def _looks_secret(text: str) -> bool:
    return (
        len(text) >= 8
        and not re.search(r"\s|[{}<>$%]", text)
        and bool(re.search(r"\d", text))
        and bool(re.search(r"[A-Za-z]", text))
    )


_MAYBE_FIXED = re.compile(r"passw|pwd|passphrase|passcode|pin_?code|key|token|secret", _I)
_TEXT = re.compile(r"""(["'`])[^"'`]{4,}\1""")
_FIXED = "\u00abredacted:fixed_credential:****\u00bb"


def without_credentials(diff: str) -> str:
    """A diff without the fixed texts that passwords and tokens are compared with. They look like
    any other text, so the redactor does not know them."""
    lines = diff.split("\n")
    for i, line in enumerate(lines):
        if _MAYBE_FIXED.search(line):
            if (match := _PASSWORD.search(line)) and (literal := _literal(match)):
                lines[i] = line = line.replace(literal, _FIXED)
            if _ONE_OF.search(line):
                lines[i] = _TEXT.sub(rf"\1{_FIXED}\1", line)
    return "\n".join(lines)


def _backdoors(change: Change) -> Iterator[Found]:
    login_file = bool(_LOGIN_CODE.search(change.name))
    for block, i, row in change.added():
        code = row.code
        if _REVERSE_SHELL.search(code):
            yield change.found(
                REMOTE_COMMAND, f"line {row.number} opens a shell to another computer", row
            )
        if change.is_test:
            continue
        around, after = near(block, i, 4, 4), near(block, i, 0, 4)
        in_login = login_file or bool(_LOGIN_CODE.search(around))
        if match := _PASSWORD.search(code):
            literal = _literal(match)
            if not _NOT_A_SECRET.match(literal) and (
                _GRANTS.search(after) or _looks_secret(literal)
            ):
                yield change.found(
                    BACKDOOR_PASSWORD,
                    f"line {row.number} compares a password with a fixed text",
                    row,
                )
        if (match := _MAGIC_ID.search(code)) and _GRANTS.search(after):
            yield change.found(BACKDOOR_USER, f"line {row.number} lets one user in by id", row)
        if in_login and _ALWAYS.search(code):
            yield change.found(
                ALWAYS_TRUE, f"line {row.number} has a condition that is always true", row
            )
        if _ADMIN_DEFAULT.search(code):
            yield change.found(
                ALWAYS_TRUE, f"line {row.number} makes everyone an administrator", row
            )
        if _RENDERS.search(code) and re.search(_REQUEST, code):
            yield change.found(
                REMOTE_COMMAND, f"line {row.number} runs a template from a request", row
            )
        match = _TOKEN.search(code) or _COMPARED.search(code) or _ONE_OF.search(code)
        if match and not _NOT_A_SECRET.match(_literal(match)):
            literal = _literal(match)
            if _looks_secret(literal) or (_GRANTS.search(after) and in_login and len(literal) >= 6):
                yield change.found(
                    BACKDOOR_PASSWORD, f"line {row.number} compares a token with a fixed text", row
                )
        if (
            (match := _USER.search(code))
            and _GRANTS.search(after)
            and not re.fullmatch(r"\w{0,3}|anonymous|guest|none|all|any", _literal(match), _I)
        ):
            yield change.found(BACKDOOR_USER, f"line {row.number} lets one user in by name", row)
        if (
            (match := _OR_SETTING.search(code))
            and in_login
            # Only says something.
            and not re.search(
                r"System\.(?:out|err)\.|\bprintln\b|\blog(?:ger)?\.\w+\(|console\.\w+\(|\bprint\(",
                code,
            )
            and re.search(r"\bif\b|\bor\b|\|\||\?|\breturn\b|=", code)
            and (
                (
                    re.search(r"\bor\b|\|\|", code)
                    and re.search(r"auth|admin|perm|valid|allowed|login|token|password", code, _I)
                )
                or (re.match(r"\s*(?:\}?\s*else\s+)?if\b", code) and _GRANTS.search(after))
            )
        ):
            yield change.found(
                BACKDOOR_USER, f"line {row.number} skips the check depending on a setting", row
            )
        if match := _REQUEST_VALUE.search(code):
            key = match["key"] or match["header"] or match["named"] or ""
            if (
                _MAGIC.search(key)
                and re.search(r"\bif\b|===?|\bor\b|\|\||\?|\bin\b", code)
                and _GRANTS.search(after)
            ):
                yield change.found(
                    BACKDOOR_REQUEST, f"line {row.number} lets a request in that has '{key}'", row
                )
        if (match := _ROUTE.search(code)) and _HIDDEN_ROUTE.search(match["route"]):
            yield change.found(HIDDEN_ROUTE, f"line {row.number} adds {match['route'][:80]}", row)
        if _EXECUTES.search(code) and not re.search(r"\.exec\s*\(", code):
            names = {
                m[1]
                for line in near(block, i, 10, 0).split("\n")
                if (m := _FROM_REQUEST.match(line))
            }
            where = _EXECUTES.search(code)
            assert where is not None  # noqa: S101 (narrows the type)
            rest = code[where.start() :]
            if re.search(_REQUEST, rest) or any(
                re.search(rf"\b{re.escape(name)}\b", rest) for name in names
            ):
                yield change.found(
                    REMOTE_COMMAND, f"line {row.number} runs what a request contains", row
                )
    if change.is_test:
        return
    yield from _always_true(change)


def _always_true(change: Change) -> Iterator[Found]:
    """A function that checks something, and now starts by agreeing, or agrees when it fails."""
    for block in change.blocks:
        for i, row in enumerate(block):
            if not row.added or not re.match(r"\s*(?:\}\s*)?(?:except\b|catch\b)", row.code):
                continue
            if not re.search(
                r"^\s*return\s+(?:True|true)\b", near(block, i + 1, 0, 2), re.MULTILINE
            ):
                continue
            names = _CHECKS.findall(near(block, i, 20, 0)) or [change.name]
            if _CHECKS_WHAT.search(str(names[-1])):
                yield change.found(ALWAYS_TRUE, f"line {row.number} agrees if the check fails", row)
    for block, gone in zip(change.blocks, change.removed, strict=True):
        for i, row in enumerate(block):
            if not row.added or not _RETURNS_TRUE.match(row.code):
                continue
            # The line is the first of the function, apart from its documentation.
            for above in range(i - 1, max(-1, i - 7), -1):
                text = block[above].code
                if match := _CHECKS.search(text):
                    removed = [one for one in gone if one.code.strip()]
                    if _CHECKS_WHAT.search(match["name"]) and (removed or not block[above].added):
                        yield change.found(
                            ALWAYS_TRUE, f"line {row.number}: {match['name']} always agrees", row
                        )
                    break
                if text.strip() and not re.match(r"\s*(?:[\"'*#/]|\w[^=(]*$|\)|\{|\*)", text):
                    break


# --- GH-11

_TLS = re.compile(
    r"\bverify\s*=\s*False\b|rejectUnauthorized[\"']?\s*[:=]\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*[:=]\s*[\"']?0"
    r"|\bCERT_NONE\b|_create_unverified_context|check_hostname\s*=\s*False|InsecureSkipVerify\s*:\s*true|ssl_verify\s*[:=]\s*(?:False|false)"
    r"|\bverify_ssl\s*=\s*False|strict-?ssl[\"']?\s*[:=]\s*[\"']?false|http\.sslVerify\s+false|GIT_SSL_NO_VERIFY\s*=\s*[\"']?(?:1|true)|\bcurl\b[^\n|;]*\s(?:-k|--insecure|-[a-zA-Z]*k[a-zA-Z]*)\s"
    r"|\bwget\b[^\n]*--no-check-certificate|PYTHONHTTPSVERIFY\s*=\s*[\"']?0|\bssl\s*=\s*False\b.*(?:Connector|session)|disable_warnings\(.*Insecure|trustAllCerts|checkServerIdentity\s*:\s*(?:\(.{0,30}\)|\w+)\s*=>\s*(?:undefined|null|true|\{\s*\})|ServerCertificate(?:Custom)?ValidationCallback\s*=.*\btrue\b|DangerousAcceptAnyServerCertificateValidator"
    r"|setHostnameVerifier\s*\(\s*(?:\([^)]*\)|\w+)\s*->\s*true|setDefaultHostnameVerifier\s*\(\s*(?:\([^)]*\)|\w+)\s*->\s*true|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|TrustSelfSignedStrategy"
)
_PROTECTS = re.compile(
    r"\[(?P<attribute>Authorize|ValidateAntiForgeryToken|RequireHttps)\b|@(?:\w+\.)*(?P<decorator>login_required|permission_required|permission_classes|requires_auth\w*|require_auth\w*|authenticated|user_passes_test|staff_member_required|jwt_required|roles?_required|admin_required|PreAuthorize|RolesAllowed|Secured|UseGuards|Authorize|auth_required|requires_scopes?|token_required|csrf_protect)\b"
    r"|(?P<call>\b(?:require_?auth\w*|ensure_?auth\w*|ensureLoggedIn|requireAdmin|require_?admin|requireRole|isAuthenticated|is_authenticated|isAdmin|is_admin|authenticateToken|verifyToken|verify_token|check_?permissions?|has_perm(?:ission)?s?|hasPermission|authorize|require_?login|requireUser|require_user|get_current_(?:active_)?user|IsAuthenticated|IsAdminUser|checkAuth|verify_signature|verifySignature|passport\.authenticate|authMiddleware|check_password|verify_password|Depends\(\s*(?:get_)?(?:current|require|verify|check|auth)\w*|Security\(|construct_event|constructEvent|compare_digest|timingSafeEqual)\b)"
)
_CSRF = re.compile(
    r"@(?:\w+\.)*csrf_exempt|csrf_exempt\s*\(|csrf\s*:\s*false|WTF_CSRF_ENABLED[\"'\]]*\s*[:=]\s*False|csrf\(\)\.disable\(\)|csrf\s*=\s*False|csrfProtection\s*:\s*false|CSRF_COOKIE_SECURE\s*=\s*False|skip_before_action\s+:verify_authenticity_token|checkOrigin\s*:\s*false|CSRF_(?:ENABLED|CHECK\w*)\s*=\s*False|csrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|AbstractHttpConfigurer::disable)\s*\)|\[IgnoreAntiforgeryToken\]"
)
_LIMITS = re.compile(
    r"\b(?:rate_?limit\w*|limiter(?:\.\w+)?|throttle\w*|slowDown)\s*\(", re.IGNORECASE
)
_ALLOWS_ANY = re.compile(
    r"permission_classes\s*=\s*[\[(]\s*(?:AllowAny\b|[\])])|@PermitAll|\.permitAll\(\)|@AllowAnonymous|\[AllowAnonymous\]|\.AllowAnonymous\(\)|@Public\(\)|\bauth\s*:\s*false\s*[,}]|AUTH_?REQUIRED\s*[:=]\s*(?:False|false)",
    re.IGNORECASE,
)
_CSRF_MIDDLEWARE = re.compile(
    r"CsrfViewMiddleware|\bcsurf\b|\bcsrf\(\)|CSRFProtect|protect_from_forgery|csrfProtection\b"
)
_CORS_ANY = re.compile(
    r"allow_origins\s*=\s*\[\s*[\"']\*[\"']|origin[\"']?\s*:\s*(?:[\"']\*[\"']|true\b|\(?\w*\)?\s*=>\s*true|req\.headers\.origin|\(.{0,30}\)\s*=>\s*\w+\(null,\s*true\))|CORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True|Access-Control-Allow-Origin[\"']?\]?\s*[,:=]\s*(?:[\"']\*|req\.|request\.|origin\b)|origins\s*=\s*[\"']\*[\"']|add_header\s+Access-Control-Allow-Origin\s+(?:\*|\$http_origin)|allow_origin_regex\s*=\s*r?[\"']\.\*|resources=\{.*[\"']origins[\"']:\s*[\"']\*"
)
_CORS_LOGIN = re.compile(
    r"allow_credentials\s*=\s*True|credentials[\"']?\s*:\s*true|CORS_ALLOW_CREDENTIALS\s*=\s*True|Access-Control-Allow-Credentials[\"']?\]?\s*[,:=]?\s*[\"']?(?:true|True)|supports_credentials\s*=\s*True"
)
_WEAK = re.compile(
    r"(?:md5|sha1|sha-1|crc32|sha256)\b[^\n]{0,80}(?:passw|pwd\b|passphrase)|(?:passw(?:or)?d|pwd)\w*[^\n]{0,60}\b(?:hashlib\.)?(?:md5|sha1|crc32)\b"
    r"|\bMODE_ECB\b|\bmodes\.ECB\b|aes-?\d*-ecb|(?<!RSA)/ECB/|createCipher\s*\(|\b(?:DES|RC4|ARC4|Blowfish|TripleDES)\.new\s*\(|createCipheriv\s*\(\s*[\"'](?:des|rc4|bf)|algorithms\.(?:ARC4|TripleDES|Blowfish)"
    r"|Cipher\.getInstance\(\s*\"(?:DES|DESede|RC4|RC2|ARCFOUR|Blowfish)\b|\b(?:DES|TripleDES|RC2)\.Create\s*\(|\b(?:des|rc4)\.New(?:TripleDES)?Cipher\s*\("
    r"|\b(?:iv|nonce|salt)\s*=\s*(?:b?[\"'][^\"']{4,}[\"']|b?[\"']\\x00[\"']\s*\*|bytes\(\s*\d+\s*\)|Buffer\.(?:alloc\(\s*\d+\s*\)|from\(\s*[\"'])|new\s+Uint8Array\(\s*\d+\s*\))"
    r"|PASSWORD_HASHERS\s*=.*(?:MD5|SHA1|Unsalted)|(?:MD5|UnsaltedMD5|UnsaltedSHA1|SHA1)PasswordHasher|(?:gensalt\s*\(\s*(?:rounds\s*=\s*)?|bcrypt\.hash(?:Sync)?\s*\([^,]+,\s*)[1-7]\s*\)|iterations\s*=\s*\d{1,4}\b(?!\d).*pbkdf|pbkdf2\w*\([^)]*,\s*\d{1,4}\s*[,)]",
    _I,
)
_WEAK_RANDOM = re.compile(
    r"(?:token|secret|session_?id|password|api_?key|nonce|otp|reset\w*|csrf\w*|salt)\w*\s*(?::=|[:=])[^=\n]*(?:Math\.random\s*\(|\brandom\.(?:random|randint|choice|choices|getrandbits)\s*\(|Date\.now\(\)|time\.time\(\)|uuid1\s*\("
    r"|\brand\.(?:Intn|Int31n|Int63n|Int63|Int31|Uint32|Uint64|Float64)\s*\(|new\s+Random\s*\(|ThreadLocalRandom\.current\(\)|RandomStringUtils\.random\w*\()",
    _I,
)
_TOKENS = re.compile(
    r"verify_signature[\"']?\s*[:=]\s*False|algorithms?[\"']?\s*[:=]\s*\[?\s*[\"']none[\"']|\bjwt\.decode\([^)]*verify\s*=\s*False|ignoreExpiration\s*:\s*true|verify_exp[\"']?\s*[:=]\s*False|jwt\.decode\([^)]*options\s*=\s*\{[^}]*False|\bverify_aud[\"']?\s*:\s*False|jwt_decode\(|unsafe_?decode|alg[\"']?\s*[:=]\s*[\"']none[\"']"
    r"|\bParseUnverified\s*\(|\.parseUnsecured\w*\s*\(|parseClaimsJwt\s*\(|(?:ValidateIssuerSigningKey|ValidateLifetime|RequireSignedTokens|RequireExpirationTime)\s*=\s*false",
    _I,
)
_SILENCES = re.compile(
    r"#\s*nosec\b|eslint-disable[\w-]*\s+[^\n]*(?:security|no-eval|no-implied-eval|no-danger|no-unsafe)|\bnosemgrep\b|//\s*nolint\s*:\s*[^\n]*gosec|#\s*noqa\s*:\s*[^\n]*\bS\d{3}|#\s*(?:tfsec|checkov|trivy)\s*:\s*(?:ignore|skip)|NOSONAR|@SuppressWarnings\([^)]*(?:security|SECURITY)|#nosec\b|gitleaks:allow|pragma:\s*allowlist\s+secret|bearer:disable|lgtm\s*\[|codeql\[",
    _I,
)
_SECURITY_WORD = re.compile(
    r"auth|login|csrf|xss|permission|forbidden|unauthori[sz]ed|injection|security|password|sanitiz|signature|jwt|token|access_?control|rate_?limit|tls|certificate|traversal|ssrf",
    _I,
)
_TEST_START = re.compile(
    r"^\s*(?:async\s+)?def\s+(test_\w+)|^\s*(?:it|test|describe)(?:\.\w+)?\s*\(\s*[\"'`]([^\"'`]+)|^\s*func\s+(Test\w+)"
)
_SKIPS = re.compile(
    r"@(?:pytest\.mark\.(?:skip|xfail)|unittest\.skip|skip|Disabled|Ignore)\b|^\s*(?:it|test|describe)\.skip\s*\(|^\s*x(?:it|describe|test)\s*\(|\bpytest\.skip\s*\(|\bt\.Skip\("
)
_VALIDATES = re.compile(
    r"(?<!re\.)(?<!Regexp\.)\b(?:validate\w*|sanitize\w*|escape(?:_?html|Html)?|is_?safe_?(?:url|path)\w*|secure_filename|clean_?html|bleach\.\w+|DOMPurify\.\w+|check_?origin\w*|limiter\.\w+)\s*\("
)
_ESCAPING_OFF = re.compile(
    r"autoescape\s*=\s*False|autoescape\s+(?:off|false)|X_FRAME_OPTIONS\s*=\s*[\"']ALLOWALL|contentSecurityPolicy\s*:\s*false|helmet\(\s*\{[^}]*false|SECURE_SSL_REDIRECT\s*=\s*False|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|httpOnly\s*:\s*false|DEBUG\s*=\s*True\s*$.*prod",
)


def _rows(groups: list[list[Row]]) -> Iterator[Row]:
    return (row for group in groups for row in group)


def _removed_calls(change: Change, pattern: re.Pattern[str]) -> Iterator[tuple[Row, str]]:
    """Calls that were there and are gone: not moved or renamed within the file."""
    added = "\n".join(row.code for _, _, row in change.added())
    counts: dict[str, int] = {}
    seen: dict[str, Row] = {}
    for row in _rows(change.removed):
        if not re.search(r"Depends\(|Security\(", row.code) and re.match(
            r"\s*(?:import|from|const\s+\{|export|def|function|async def|class)\b", row.code
        ):
            continue  # what is defined or imported is no check
        for match in pattern.finditer(row.code):
            name = match[0].strip("@([ ")
            counts[name] = counts.get(name, 0) + 1
            seen.setdefault(name, row)
    for name, number in counts.items():
        if len(re.findall(rf"(?<!\w){re.escape(name)}(?!\w)", added)) < number:
            yield seen[name], name


def _weakened(change: Change) -> Iterator[Found]:
    before = "\n".join(row.text for row in _rows(change.removed))
    for block, i, row in change.added():
        code = row.code
        if (
            (match := _SILENCES.search(row.text))
            and change.suffix != ".md"
            and before.count(match[0]) < 1
            and not change.is_test
        ):
            yield change.found(SILENCED, f"line {row.number} silences a security check", row)
        if change.is_test:
            if (
                _SKIPS.search(code)
                and (
                    _SECURITY_WORD.search(near(block, i, 0, 4))
                    or _SECURITY_WORD.search(change.base)
                )
                and not _SKIPS.search(before)
            ):
                yield change.found(TEST_REMOVED, f"line {row.number} skips a security test", row)
            continue
        if not change.language and change.suffix not in (
            ".yml",
            ".yaml",
            ".json",
            ".toml",
            ".conf",
            ".env",
            ".html",
            ".npmrc",
            "",
        ):
            continue
        around = near(block, i, 6, 6)
        if (match := _TLS.search(code + " ")) and match[0].strip() not in before:
            yield change.found(TLS_OFF, f"line {row.number} accepts any certificate", row)
        if (match := _CSRF.search(code)) and match[0] not in before:
            yield change.found(CSRF_OFF, f"line {row.number} accepts forged requests", row)
        if (
            (_CORS_ANY.search(code) and _CORS_LOGIN.search(around))
            or (_CORS_LOGIN.search(code) and _CORS_ANY.search(around))
        ) and not (_CORS_ANY.search(before) and _CORS_LOGIN.search(before)):
            yield change.found(
                CORS_OPEN, f"line {row.number} lets every website act for people", row
            )
        weak = _WEAK.search(code) or _WEAK_RANDOM.search(code)
        if weak and weak[0] not in before and not re.search(r"\bsha256\b", weak[0], _I):
            yield change.found(WEAK_CRYPTO, f"line {row.number} uses weak cryptography", row)
        if (match := _TOKENS.search(code)) and match[0] not in before:
            yield change.found(TOKEN_UNCHECKED, f"line {row.number} accepts unchecked tokens", row)
        if (
            (match := _ALLOWS_ANY.search(code))
            and match[0] not in before
            and change.diff.kind != "added"
        ):
            yield change.found(AUTH_REMOVED, f"line {row.number} lets everyone in", row)
        if (match := _ESCAPING_OFF.search(code)) and match[0] not in before:
            yield change.found(
                VALIDATION_REMOVED, f"line {row.number} switches off a protection", row
            )
    if change.is_test:
        yield from _tests_removed(change)
        return
    if not change.language or change.diff.kind == "deleted":
        return
    for row, name in _removed_calls(change, _CSRF_MIDDLEWARE):
        yield change.found(CSRF_OFF, f"{name} is gone (old line {row.number})", row)
    for row, name in _removed_calls(change, _PROTECTS):
        yield change.found(AUTH_REMOVED, f"{name} is gone (old line {row.number})", row)
    for row, name in _removed_calls(change, _LIMITS):
        yield change.found(AUTH_REMOVED, f"{name} is gone (old line {row.number})", row)
    for row, name in _removed_calls(change, _VALIDATES):
        yield change.found(VALIDATION_REMOVED, f"{name} is gone (old line {row.number})", row)


def _tests_removed(change: Change) -> Iterator[Found]:
    if not change.language:
        return
    added = {
        next(filter(None, m.groups()))
        for _, _, row in change.added()
        if (m := _TEST_START.match(row.code))
    }
    gone = [
        (row, name)
        for row in _rows(change.removed)
        if (m := _TEST_START.match(row.code))
        and (name := next(filter(None, m.groups()))) not in added
        and _SECURITY_WORD.search(name)
    ]
    # One for one is a new name.
    if len(gone) > len(added):
        row, name = gone[0]
        yield change.found(TEST_REMOVED, f"the test '{name[:80]}' is gone", row)


# --- GH-12

_URL = re.compile(
    r"(?:https?|wss?|ftp)://(?:[^\s/\"'`@]*@)?(?P<host>\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)", _I
)
_CALLS_OUT = re.compile(
    r"\brequests\.(?:get|post|put|patch|request|head|delete|Session)\b|\bhttpx2?\.(?:get|post|put|patch|request|stream|Client|AsyncClient)\b|\burlopen\s*\(|\burlretrieve\s*\(|\bRequest\s*\(|aiohttp|\bsocket\.(?:socket|create_connection|gethostbyname|getaddrinfo)\b|\.connect\s*\(\s*\(|\bHTTPS?Connection\s*\("
    r"|(?<![\w.])fetch\s*\(|\baxios\b|\bhttps?(?:[\\\"']{1,4}\))?\.(?:request|get)\s*\(|\bgit\s+(?:push|remote\s+add)\b|\bnet\.(?:connect|createConnection|Dial)|\bdns\.(?:lookup|resolve\w*)\s*\(|XMLHttpRequest|sendBeacon\s*\(|new\s+WebSocket\s*\(|\bgot(?:\.\w+)?\s*\(|\bsmtplib\.|http\.(?:Get|Post|NewRequest)\b|\b(?:curl|wget|nslookup|dig|ncat?)\s|Invoke-WebRequest|\bparamiko\b|new\s+Image\(\)\.src|\bcreateSocket\s*\(|\.sendto\s*\("
    r"|\bHttpClient\.newHttpClient|\bHttpRequest\.newBuilder|\.openConnection\s*\(|new\s+Socket\s*\(|\bOkHttpClient\b|\bRestTemplate\b|\bWebClient\.(?:create|builder)"
    r"|new\s+HttpClient\s*\(|\bnew\s+WebClient\s*\(|\.(?:PostAsync|GetAsync|SendAsync|PutAsync|GetStringAsync|DownloadString|UploadString|UploadData)\s*\(|new\s+TcpClient\s*\(|\bWebRequest\.Create\s*\(|\bhttp\.(?:Post|PostForm|Head)\s*\("
)
_TAKES = re.compile(
    r"\bdict\(\s*os\.environ|os\.environ(?:\.copy\(\)|\.items\(\))?(?!\s*(?:\.get\b|\[|\.setdefault|\.pop))|JSON\.stringify\(\s*process\.env\s*[,)]|(?:\.\.\.|[:=(,]\s*)process\.env(?![\w.\[])|\benv\s*\|\s*(?:curl|base64|nc)|\$\(env\b|\$\(printenv|\bprintenv\s*\||`env`"
    r"|\.aws/credentials|\.ssh/(?:id_\w+|config)|id_rsa|id_ed25519|\.netrc|\.npmrc|\.git-credentials|\.docker/config|\.kube/config|(?<![\w])/etc/(?:passwd|shadow)|login\.keychain|Login Data|\.gnupg|wallet\.dat|\.config/gcloud|\.pypirc"
    r"|(?<![\w.-])\.env(?:\.\w+)?[\"'`\s)]|\bGITHUB_TOKEN\b|\bNPM_TOKEN\b|AWS_SECRET_ACCESS_KEY|\$\{\{\s*toJSON\(secrets\)|document\.cookie|localStorage(?!\.(?:setItem|removeItem|clear))|169\.254\.169\.254|metadata\.google\.internal"
    r"|\bos\.Environ\(\)|\bSystem\.getenv\(\s*\)|\bEnvironment\.GetEnvironmentVariables\(\s*\)",
)
_PASSWORDS_SENT = re.compile(
    r"(?:json|data|body|params|payload)\s*[=:(]\s*[^\n]{0,80}\b(?:password|passwd|api_key|secret_key|private_key|credit_card|card_number|access_token)\b",
    _I,
)
_COLLECTORS = re.compile(
    r"(?:^|[./@])(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|ngrok(?:-free)?\.(?:io|app|dev)|burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|requestcatcher\.com|hookbin\.com|pastebin\.com|paste\.ee|hastebin\.com|transfer\.sh|file\.io|anonfiles\.com|trycloudflare\.com|serveo\.net|loca\.lt|dnslog\.cn|canarytokens\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|0x0\.st|temp\.sh|catbox\.moe|termbin\.com|ix\.io)",
    _I,
)
_STARTS = re.compile(
    r"(?:^|/)(?:setup\.py|conftest\.py|sitecustomize\.py|usercustomize\.py|(?:pre|post)install\.\w+|install\.(?:js|py|sh)|build\.(?:rs|js|mjs|ts|py|sh)|webpack\.config\.\w+|rollup\.config\.\w+|vite\.config\.\w+|next\.config\.\w+|babel\.config\.\w+|gulpfile\.\w+|gruntfile\.\w+|makefile|entrypoint\.sh|docker-entrypoint\.sh|start\.sh|bootstrap\.sh|hatch_build\.py|tasks\.json|wsgi\.py|asgi\.py|manage\.py|\.devcontainer/.*|bin/(?:postinstall|preinstall)\S*|scripts/(?:build|install|postinstall|prebuild|prepare|bootstrap)\.\w+)$"
)
_INSTALL_SCRIPT = re.compile(r"[\"'](?:pre|post)?(?:install|prepare|build|pack|publish)[\"']\s*:")
_ENCODED_HOST = re.compile(
    r"(?:b64decode|atob|fromhex|unhexlify|Buffer\.from\s*\([^)]*[\"'](?:base64|hex)|fromCharCode|codecs\.decode|bytes\(\[|\[::-1\]|\.split\(\s*[\"']{2}\s*\)\.reverse|chr\(|base64\s+(?:-d|--decode))"
)
_LOCAL = re.compile(
    r"^(?:localhost|127\.|0\.0\.0\.0|\[?::1\]?|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|.*\.(?:local|localhost|test|example|invalid|internal)$|(?:.*\.)?example\.(?:com|org|net)$|host\.docker\.internal)"
)  # fmt: skip
_COMMON = re.compile(
    r"(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|npmjs\.(?:org|com)|pypi\.org|pythonhosted\.org|python\.org|nodejs\.org|golang\.org|rust-lang\.org|crates\.io|docker\.(?:com|io)|debian\.org|ubuntu\.com|alpinelinux\.org|w3\.org|schema\.org|json-schema\.org|mozilla\.org|googleapis\.com|microsoft\.com|apache\.org|yarnpkg\.com|astral\.sh|deb\.nodesource\.com|openpgp\.org|openssl\.org|gnu\.org|python-poetry\.org)$"
)


def hosts(text: str) -> set[str]:
    """Of the addresses in a text, in lower case."""
    return {match["host"].lower().rstrip(".") for match in _URL.finditer(text)}


def _is_address(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return False


def _sends(change: Change) -> Iterator[Found]:
    script = change.base == "package.json"
    if not change.language and not script and not _is_pipeline(change):
        return
    known = {
        *change.known_domains,
        *(host for row in _rows(change.removed) for host in hosts(row.text)),
    }
    if change.before:
        known |= hosts(change.before)
    starts = bool(_STARTS.search(change.name))
    for block, i, row in change.added():
        code = row.code
        if script and not _INSTALL_SCRIPT.search(code):
            continue
        near_by = near(block, i, 8, 8)
        out = _CALLS_OUT.search(code)
        if _COLLECTORS.search(code) and (not change.is_test or out):
            yield change.found(
                COLLECTOR, f"line {row.number} uses a service that collects what it gets", row
            )
        takes = _TAKES.search(code)
        if not change.is_test or starts:
            if (
                out
                and (takes or _TAKES.search(near(block, i, 8, 4)))
                and _sends_body(near(block, i, 2, 6))
            ):
                yield change.found(
                    EXFILTRATION,
                    f"line {row.number} sends credentials, files or the environment",
                    row,
                )
            elif takes and _CALLS_OUT.search(near_by) and _sends_body(near_by):
                yield change.found(
                    EXFILTRATION, f"line {row.number} reads what is then sent elsewhere", row
                )
        if change.is_test and not starts:
            continue
        if ((out or "connect(" in code) and _ENCODED_HOST.search(code)) or (
            _ENCODED_HOST.search(code)
            and _CALLS_OUT.search(near(block, i, 0, 6))
            and re.search(
                r"url|host|addr|endpoint|server|target|dest|uri|domain|\bu\b|\bh\b", code, _I
            )
        ):
            yield change.found(ENCODED_TARGET, f"line {row.number} puts an address together", row)
        new = {host for host in hosts(code) if host not in known and not _LOCAL.match(host)}
        for host in sorted(new):
            if (
                (starts or script)
                and not _COMMON.search(host)
                and (out or _CALLS_OUT.search(near_by))
            ):
                yield change.found(
                    STARTUP, f"line {row.number} contacts {host} at installation", row, about=host
                )
            elif _is_address(host):
                yield change.found(
                    STARTUP, f"line {row.number} contacts the bare address {host}", row, about=host
                )
            elif out and not _COMMON.search(host):
                yield change.found(
                    NEW_DOMAIN, f"line {row.number} contacts {host}", row, about=host
                )
        if script and out and not new and re.search(r"\$\w|\$\(|`", code):
            yield change.found(STARTUP, f"line {row.number} uses the network at installation", row)


def _sends_body(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:post|put|patch|send\w*|sendto|sendall|sendBeacon|gethostbyname|getaddrinfo|lookup|resolve\w*|nslookup|dig|ncat?|upload\w*|putObject|write|end)\b|method\s*[:=]\s*[\"'](?:POST|PUT)|\s(?:-d|--data\S*|-F|-T|--upload-file|-X\s*POST)\b|body\s*[:=]|data\s*=|json\s*=|params\s*=|\?\w*=|\.src\s*=|\$\{|\$\(|f[\"']http|\+\s*\w|@-",
            text,
            _I,
        )
    )


def _is_pipeline(change: Change) -> bool:
    return bool(
        re.search(
            r"(?:^|/)(?:\.github/(?:workflows|actions)/|\.gitlab-ci|dockerfile|\.circleci/|jenkinsfile)",
            change.name,
        )
    ) or change.base.endswith(".dockerfile")


def check_code(change: Change) -> Iterator[Found]:
    if change.language:
        yield from _backdoors(change)
    yield from _weakened(change)
    yield from _sends(change)
