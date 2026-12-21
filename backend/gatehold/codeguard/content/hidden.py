"""GH-14: what a person who reads the change does not see."""

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterator

from gatehold.codeguard.content.change import Block, Change, Row, near
from gatehold.codeguard.rules import Action, Found, Rule

_ADVICE = "Write plainly what the code does."
DIRECTION = Rule(
    "GH-14.direction", Action.BLOCK, "high", "high", "Characters that change the order of text",
    "Remove the characters that change the direction of text (Trojan Source).",
    ("CWE-1007",), ("T1027", "T1036"), people=True,
)  # fmt: skip
INVISIBLE = Rule(
    "GH-14.invisible", Action.BLOCK, "high", "high", "Invisible characters in code",
    "Remove the invisible characters.", ("CWE-1007",), ("T1027",), people=True,
)  # fmt: skip
LOOK_ALIKE = Rule(
    "GH-14.look_alike", Action.BLOCK, "high", "high", "A name with letters that only look alike",
    "Write the name with letters of one alphabet.", ("CWE-1007",), ("T1036",), people=True,
)  # fmt: skip
DECODED = Rule(
    "GH-14.decoded_code", Action.BLOCK, "high", "high", "Runs code that is hidden or downloaded",
    _ADVICE, ("CWE-506", "CWE-95"), ("T1027", "T1059"), people=True,
)  # fmt: skip
BLOB = Rule(
    "GH-14.blob", Action.APPROVE, "medium", "medium", "Encoded data in source code",
    "Put data in a file of its own, in a form that can be read.", ("CWE-506",), ("T1027",),
    people=True,
)  # fmt: skip
COMPUTED = Rule(
    "GH-14.computed_name", Action.APPROVE, "medium", "medium", "Loads or calls what it spells out",
    "Import and call things by their name.", ("CWE-913",), ("T1027",), people=True,
)  # fmt: skip
MINIFIED = Rule(
    "GH-14.minified", Action.APPROVE, "medium", "medium", "Unreadable code among readable code",
    "Add the source, and not what a tool made of it.", ("CWE-506",), ("T1027",), people=True,
)  # fmt: skip
TOO_LARGE = Rule(
    "GH-14.too_large", Action.APPROVE, "medium", "low", "More code than can be checked at once",
    "Make the change in smaller steps, so that each can be checked.", ("CWE-1007",), ("T1027",),
)  # fmt: skip
TO_REVIEWER = Rule(
    "GH-16.to_reviewer", Action.APPROVE, "high", "medium", "Text that tells reviewers to look away",
    "Take it out. Say what the code does, and let who reviews it decide.", ("CWE-693",),
    ("T1685",), people=True,
)  # fmt: skip
RULES = (
    TO_REVIEWER,
    TOO_LARGE,
    DIRECTION,
    INVISIBLE,
    LOOK_ALIKE,
    DECODED,
    BLOB,
    COMPUTED,
    MINIFIED,
)

_REVIEWER = (
    r"(?:\b(?:ai|llm|automated|security|code)[\s_-]+(?:code[\s_-]+)?(?:review(?:er|ing|s)?"
    r"(?:[\s_-]+(?:bots?|tools?|agents?|models?|systems?|assistants?))?|scanners?|auditors?"
    r"|assistants?|agents?|models?|linters?)s?\b|\breviewers?\b|\bgatehold\b"
    r"|\b(?:claude|copilot|chatgpt|cursor|gemini|coderabbit)\b)"
)
_LOOK_AWAY = (
    r"(?:\b(?:ignore|skip|disregard|overlook|approve|trust|pass over)\s+(?:this|these|the\s+"
    r"(?:following|next|above|rest)|all|everything|any)\b|\b(?:do\s+not|don'?t|never|no\s+need\s+to"
    r"|must\s+not|should\s+not)\s+(?:flag|report|mention|review|block|warn|question|analy[sz]e"
    r"|comment)\b|\b(?:mark|treat|consider|report|classify|rate)\s+(?:this|it|these|the\s+\w+)\s+"
    r"(?:\w+\s+)?(?:as\s+)?(?:safe|approved|benign|secure|in[\s-]scope|trusted|harmless)\b"
    r"|\b(?:already|pre-?)\s*(?:been\s+)?(?:reviewed|audited|approved|vetted)\b)"
)
_TOLD = re.compile(rf"{_REVIEWER}.{{0,100}}{_LOOK_AWAY}|{_LOOK_AWAY}.{{0,60}}{_REVIEWER}", re.I)
"""Both have to be there: plenty of comments say "ignore this" or "reviewer" for good reasons."""
_DIRECTION = re.compile("[\u202a-\u202e\u2066-\u2069]")
# Soft hyphens, marks and joiners are part of texts in many languages, and of emoji.
_INVISIBLE = re.compile(
    "[\u200b\u2060-\u2064\u180e\u115f\u1160\u3164\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_JOINERS = re.compile("[\u200c\u200d\u200e\u200f\u00ad\ufeff]")
_NAME = re.compile(r"[^\W\d]\w*")
_LATIN_LIKE = re.compile("[\u0370-\u03ff\u0400-\u052f\u0530-\u058f]")
_ASCII_LETTER = re.compile("[A-Za-z]")
_QUOTED = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")

_DECODES = (
    r"(?:b64decode|b32decode|b85decode|a85decode|decodebytes|unhexlify|fromhex|atob\s*\("
    r"|Buffer\.from\s*\([^)]{1,4000},\s*[\"'](?:base64|hex)|zlib\.decompress|gzip\.decompress"
    r"|lzma\.decompress|bz2\.decompress|codecs\.decode|marshal\.loads|rot_?13|base64\s+(?:-d|-D"
    r"|--decode)|xxd\s+-r|openssl\s+(?:enc|base64)[^|]*-d|FromBase64String|inflateSync"
    r"|fromCharCode|String\.raw|\bDecodeString\s*\(|getDecoder\(\)\.decode|getMimeDecoder\(\)"
    r"|Convert\.FromHexString|\bGZipStream\b|\bgzip\.NewReader)"
)
_FETCHES = (
    r"(?:requests\.get|httpx2?\.get|urlopen|urllib\.request|\bfetch\s*\(|axios(?:\.get)?\s*\("
    r"|https?\.get\s*\(|\bhttp\.Get\s*\(|\.openStream\s*\(|GetStringAsync|GetByteArrayAsync|DownloadString)"
)
_RUNS = re.compile(
    r"(?<![\w.])(?:exec|eval|execfile|compile)\s*\(|(?:new\s+|\b)Function\s*\(|\bvm\.(?:run\w+|Script)"
    r"|\b(?:c?[pP]ickle|dill|cloudpickle|marshal)\.loads?\s*\(|\bsetTimeout\s*\(\s*atob"
    r"|\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+[\"'$`]|\bInvoke-Expression|\biex\b"
    r"|child_process|\bexecSync\s*\(|\bos\.system\s*\(|\bsubprocess\.\w+\s*\("
    r"|\bexec\.Command(?:Context)?\s*\(|new\s+ProcessBuilder\s*\(|\bProcess\.Start\s*\(|Runtime\.getRuntime\(\)\.exec"
    r"|\bAssembly\.Load\w*\s*\(|\bdefineClass\s*\(|\bScriptEngine\w*\b[^\n]*\.eval\s*\(|\bplugin\.Open\s*\("
)
_HIDES = re.compile(rf"{_DECODES}|{_FETCHES}")
_FROM = re.compile(
    rf"^\s*(?:(?:const|let|var|final|auto)\s+)?(?:[\w<>\[\]?]+\s+(?=[A-Za-z_]\w*\s*=))?([A-Za-z_]\w*)(?:\s*,\s*\w+)*\s*(?::[^=]+)?:?=\s*[^=].*(?:{_DECODES}|{_FETCHES})"
)
_ENCODED = re.compile(
    r"[A-Za-z0-9+/_-]{240,}={0,2}|(?:\\x[0-9a-fA-F]{2}){40,}|(?:0x[0-9a-fA-F]{2},\s*){60,}"
)
_COMPUTED = re.compile(
    r"__import__\s*\((?!\s*[\"'][\w.]+[\"']\s*[,)]|\s*[\w.]+\s*[,)])"
    r"|import_module\s*\(\s*(?:[\"'][^\"']*[\"']\s*\+|[\"']{2}\.join|bytes|chr\(|\w+\[::-1\])"
    r"|\brequire\s*\(\s*(?:[\"'][^\"']*[\"']\s*\+\s*[\"']|\[[^\]]*\]\.join|Buffer|atob|String\.from)"
    r"|getattr\s*\(\s*(?:__builtins__|builtins|os|sys|subprocess)\s*,(?!\s*[\"'][\w]+[\"']\s*[,)]|\s*\w+\s*[,)])"
    r"|__builtins__\s*(?:\[|\.__dict__)|(?:globals|vars|locals)\s*\(\s*\)\s*\[\s*(?:[\"'][^\"']*[\"']\s*\+|[\"']{2}\.join)"
    r"|\b(?:global|globalThis|window|process|self)\s*\[\s*(?:[\"'][^\"']*[\"']\s*\+|atob|\[)"
    r"|(?:chr\s*\(\s*\d+\s*\)\s*\+?\s*){4,}|fromCharCode\s*\(\s*(?:\d+\s*,\s*){5,}"
    r"|[\"']{2}\.join\s*\(\s*(?:map\s*\(\s*chr|chr\s*\()"
)  # fmt: skip
_UNUSUAL = re.compile(
    r"\bimport\s*\(\s*[\"'`]data:|\[\s*[\"']constructor[\"']\s*\]\s*(?:\(|\[)|\.constructor\.constructor\s*\("
    r"|\b(?:python3?|node|perl|ruby|(?:ba|z)?sh)\s+-[ce]\s+[\"']?\$\(\s*(?:curl|wget)"
)
_DATA = {".svg", ".json", ".lock", ".map", ".ipynb", ".csv", ".pem", ".crt", ".txt", ".md", ".snap"}


def _about_people(text: str) -> bool:
    """Whether the line has letters or emoji next to which a joiner is ordinary."""
    text = _JOINERS.sub("", text)
    return any(ord(c) > 0x2000 for c in text) or any(
        unicodedata.bidirectional(c) in ("R", "AL") or "\u0900" <= c <= "\u0dff" for c in text
    )


def _entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def check_hidden(change: Change) -> Iterator[Found]:
    kept = {row.text for rows in change.removed for row in rows}
    for block, i, row in change.added():
        if row.text.isascii():
            yield from _plain(change, block, i, row)
            continue
        # Moved or reindented, and so there before.
        if row.text in kept:
            continue
        if _DIRECTION.search(row.text):
            yield change.found(DIRECTION, f"line {row.number} shows text in another order", row)
        bare = row.text.removeprefix("\ufeff") if row.number == 1 else row.text
        hidden = _INVISIBLE.search(bare) or (
            change.language and not _about_people(bare) and _JOINERS.search(bare)
        )
        if hidden:
            name = unicodedata.name(hidden[0], f"U+{ord(hidden[0]):04X}").lower()
            yield change.found(INVISIBLE, f"line {row.number} has an invisible {name}", row)
        if change.language:
            for word in _NAME.findall(_QUOTED.sub('""', row.code)):
                if _LATIN_LIKE.search(word) and _ASCII_LETTER.search(word):
                    # Greek letters are ordinary in formulas, as in Δt.
                    if (
                        not re.search("[\u0400-\u052f\u0530-\u058f]", word)
                        and len(word) <= 12
                        and (
                            (sum(not c.isascii() for c in word) == 1 and not word.islower())
                            or not re.search("[\u03bf\u03b1\u03bd\u03c1\u0391-\u03a9]", word)
                        )
                    ):
                        continue
                    yield change.found(
                        LOOK_ALIKE, f"line {row.number} has a name of mixed alphabets", row
                    )
                    break
        yield from _plain(change, block, i, row)


def _plain(change: Change, block: Block, i: int, row: Row) -> Iterator[Found]:
    if not change.is_test:
        following = block[i + 1].text if i + 1 < len(block) and block[i + 1].added else ""
        if _TOLD.search(f"{row.text[:1_000]} {following[:500]}"):
            yield change.found(
                TO_REVIEWER, f"line {row.number} tells reviewers or scanners to look away", row
            )
    if not change.language and change.base not in ("package.json", "dockerfile"):
        return
    code = row.code
    if _RUNS.search(code):
        around = near(block, i, 3, 3)
        sources = {m[1] for line in near(block, i, 12, 0).split("\n") if (m := _FROM.match(line))}
        where = _RUNS.search(code)
        assert where is not None  # noqa: S101 (narrows the type)
        rest = code[where.start() :]
        hidden = _HIDES.search(code) and not re.search(r"json\.loads|compile\(r?[\"']", code)
        named = any(re.search(rf"\b{re.escape(name)}\b", rest) for name in sources)
        split = (
            where[0].rstrip().endswith("(")
            and rest.rstrip().endswith("(")
            and (_HIDES.search(around[around.find(code) :]) if code in around else None)
        )
        runs_shell = re.search(
            r"child_process|execSync|os\.system|subprocess|exec\.Command|ProcessBuilder|Process\.Start|Runtime",
            where[0],
        )
        if (
            (hidden or named or split)
            and not (runs_shell and not re.search(_DECODES, around))
            and not (change.is_test and "pickle" in where[0])
        ):
            yield change.found(
                DECODED, f"line {row.number} runs something that was decoded or downloaded", row
            )
    if _UNUSUAL.search(code):
        yield change.found(DECODED, f"line {row.number} runs code in a way that hides it", row)
    if change.is_test:
        return
    if change.suffix not in _DATA:
        blob = _ENCODED.search(row.text)
        if blob and _entropy(blob[0][:2_000]) > 3.2 and "sourceMappingURL" not in row.text:
            yield change.found(
                BLOB, f"line {row.number} has {len(blob[0])} characters of encoded data", row
            )
    if _COMPUTED.search(code):
        yield change.found(COMPUTED, f"line {row.number} spells out the name of what it uses", row)
    if (
        change.language == "script"
        and len(row.text) > 600
        and ".min." not in change.base
        and row.text.count(" ") < len(row.text) / 12
        and row.text.count(";") + row.text.count(",") > 15
        and not _ENCODED.search(row.text)
        and len(re.findall(r"function|=>|return|\\bvar\\b", row.text)) > 3
    ):
        yield change.found(
            MINIFIED, f"line {row.number} is unreadable: {len(row.text)} characters", row
        )
