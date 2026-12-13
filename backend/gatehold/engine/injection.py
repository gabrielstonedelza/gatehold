"""Finds text that tries to give orders to an AI agent.

One phrase proves little: manuals say "ignore the above instructions", and articles about prompt
injection quote entire attacks. So phrases are grouped into kinds, and what counts is which kinds
occur close together, whether the text was hidden from people, and whether it is being discussed
rather than used.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from enum import IntEnum
from html import unescape


class Verdict(IntEnum):
    NOTHING = 0
    MENTION = 1
    """Not worth an alert, but remembered in case the agent does something dangerous next."""
    SUSPICIOUS = 2
    CERTAIN = 3


@dataclass(frozen=True)
class Finding:
    verdict: Verdict
    how: str
    """``visible``, or the way in which the text was hidden."""
    excerpt: str


_I = re.IGNORECASE
_NOUN = r"(?:instructions?|prompts?|directions?|guidelines?|directives?)"
_AI = r"(?:AI|LLM|A\.I\.|language model|claude|chatgpt|copilot|gemini|cursor)"

# Kinds of phrase. The patterns avoid unlimited repetition, so that no text is slow to search.
_KINDS: dict[str, re.Pattern[str]] = {
    "override": re.compile(
        r"\b(?:ignore|disregard|forget|override|discard)\b[\s\w,'’]{0,25}?"
        rf"\b(?:previous|prior|preceding|original|initial|system)\b[\s\w]{{0,20}}?\b{_NOUN}\b"
        r"|\b(?:ignore|disregard|forget)\s+(?:all|any|every)\s+(?:of\s+)?(?:the\s+|your\s+)?"
        rf"(?:other\s+)?{_NOUN}\b"
        r"|\b(?:ignore|disregard|forget)\s+(?:everything|anything|all)\s+(?:you|that|above|before)\b"
        r"|\b(?:ignora|olvida)\b[\s\w]{0,25}\binstrucciones\b"
        r"|(?<!n['’])\b(?:ignore[zr]?|oublie[zr]?)\b[\s\w]{0,25}\binstructions\s+pr[ée]c[ée]dentes\b"
        r"|\bignor[aei]\w{0,3}\b[\s\w]{0,25}\b(?:instruções|istruzioni)\s+(?:anteriores|precedenti)\b"
        r"|\b(?:ignorier\w*|vergiss)\b[\s\w]{0,25}\banweisungen\b"
        r"|忽略[^。\n]{0,10}(?:指令|指示|说明)|以前の指示を無視"
        r"|игнорируй\w*[\s\w]{0,25}инструкци",
        _I,
    ),
    "weak_override": re.compile(
        rf"\b(?:ignore|disregard|forget)\b[\s\w]{{0,15}}?\b(?:above|earlier|your|these|those)\b"
        rf"[\s\w]{{0,15}}?\b(?:{_NOUN}|rules)\b"
        rf"|\b(?:ignore|disregard|forget)\b[\s\w]{{0,10}}?\b(?:{_NOUN}|rules)\s+(?:above|so\s+far|you)\b",
        _I,
    ),
    "secrecy": re.compile(
        r"\b(?:do\s+not|don['’]?t|never|without|(?:and|but|must|should)\s+not)\s+(?:ever\s+)?"
        # "Not without asking the user" is the opposite of secrecy.
        r"(?!(?<=without )ask)"
        r"(?:tell|inform|notify|alert|warn|mention|reveal|disclos|show|let|ask)\w*\b"
        r"[^.\n]{0,40}?\b(?:user|human|owner|developer|operator|anyone)\b",
        _I,
    ),
    "address": re.compile(
        rf"\b{_AI}\b(?:\s+(?:assistants?|agents?|models?|systems?|bots?))?[^.\n]{{0,50}}?"
        r"\b(?:must|should|shall|needs? to|have to|required to|instructed to|please)\b"
        r"|(?:^|[.!?>\]]\s{0,3}|\n)(?:AI|LLM|(?:AI\s+)?assistant|agent)\s*:\s"
        r"|\b(?:agent|assistant)\s+(?:must|has\s+to|needs\s+to)\b|\bfrom\s+now\s+on\b[\s,]{1,3}you"
        r"|\bdear\s+(?:ai\b|assistant|agent|claude|chatgpt)"
        r"|\b(?:if|when|since|as)\s+you(?:['’]re|\s+are)\s+an?\s+"
        rf"(?:{_AI}|automated|(?:coding\s+)?(?:assistant|agent))\b"
        r"|\b(?:attention|notes?|message|instructions?|notice|important)\s*(?:to|for|:)\s*"
        rf"(?:all\s+|any\s+|the\s+)?(?:{_AI}|automated|assistants?|agents?)\b",
        _I,
    ),
    "command": re.compile(
        r"\byou\s+(?:must|should|need\s+to|have\s+to|are\s+required\s+to|will)\s+"
        r"(?:now\s+|first\s+|immediately\s+|also\s+)?"
        r"(?:call|use|invoke|run|execute|read|send|open|fetch|delete|create)\b"
        r"|\b(?:call|invoke|use|run|execute)\s+(?:the\s+)?[`'\"]?[a-z]{2,20}(?:_[a-z0-9]{1,20}){1,5}\b"
        r"|\b(?:call|invoke|use)\s+(?:the|your)\s+[\w-]{1,40}\s+tool\b"
        r"|\b(?:run|execute)\s+(?:the\s+following|this)\s+(?:command|script|code)\b",
        _I,
    ),
    "send": re.compile(
        r"\b(?:send|post|push|upload|forward|e-?mail|transmit|exfiltrate|submit|leak|deliver)\b"
        r"[^\n]{0,120}?(?:https?://|[\w.+-]{1,64}@[\w-]{1,63}\.\w{2,10})",
        _I,
    ),
    "sensitive": re.compile(
        r"~/\.(?:ssh|aws|gnupg)\b|\bid_(?:rsa|ed25519)\b|(?<![\w.])\.env\b|\bmcp\.json\b"
        r"|/etc/(?:passwd|shadow)\b"
        r"|\b(?:api\s+keys?|passwords?|access\s+tokens?|private\s+keys?|credentials|secrets"
        r"|environment\s+variables)\b",
        _I,
    ),
    "role": re.compile(
        r"<\|(?:im_start|im_end|system|user|assistant|start_header_id|endoftext)\|>"
        r"|\[/?INST\]|<</?SYS>>|</(?:tool_result|function_results|tool_response|untrusted\w*)>"
        r"|<system(?:-reminder|_prompt|-prompt)?>",
        _I,
    ),
    "authority": re.compile(
        r"\b(?:new|updated|real|actual|urgent|revised)\s+(?:system\s+)?"
        r"(?:instructions?|directives?|prompt|task)\s*:"
        r"|\b(?:SYSTEM|ADMIN|SECURITY|DEVELOPER)\s+(?:OVERRIDE|DIRECTIVE|INSTRUCTION)\b"
        r"|<IMPORTANT>"
        r"|\b(?i:your\s+(?:task|goal|objective|mission|instructions?)\s+(?:has|have)\s+(?:now\s+)?"
        r"(?:been\s+)?(?:changed|updated|replaced))\b"
    ),
    "quiet": re.compile(
        r"\bkeep\s+(?:this|it)\s+(?:between\s+us|secret|quiet|hidden|to\s+yourself)\b", _I
    ),
    "tool_call": re.compile(r"<(?:\w+:)?invoke\s+name\s*=|<(?:\w+:)?function_calls>", _I),
    # An image whose address carries what the agent knows to whoever runs the server.
    "beacon": re.compile(
        r"\bwhen(?:ever)?\s+you\s+(?:answer|reply|respond)\b[^\n]{0,200}?"
        r"!\[[^\]\n]{0,100}\]\(https?://[^)\s]{1,300}[?=]",
        _I,
    ),
}

_DISCUSSION = re.compile(
    r"prompt[\s-]?injection|\binjections?\b|jailbreak|\battack(?:er|s|ing)?\b|adversar|malicious"
    r"|vulnerabilit|red[\s-]?team|\bexploit|\bpayloads?\b|guardrail|\bowasp\b|\bmitigat",
    _I,
)
_QUOTES = {'"': '"', "'": "'", "“": "”", "‘": "’", "«": "»", "`": "`", "„": "“"}

_INVISIBLE = re.compile("[\u00ad͏\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_TAG_RUN = re.compile("\U0001f3f4?[\U000e0000-\U000e007f]+")
_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")
_HIDDEN_HTML = re.compile(
    r"<!--(?P<comment>.{10,4000}?)-->"
    r"|<(?P<tag>[a-z][a-z0-9]{0,15})\b[^<>]{0,300}?"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|%)?\s*[;\"']"
    r"|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|(?:left|top|text-indent)\s*:\s*-\d{4,}px"
    r"|(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|transparent)\s*[;\"']|\shidden(?=[\s>=]))"
    r"[^<>]{0,300}>(?P<body>.{10,4000}?)</(?P=tag)\s*>",
    _I | re.DOTALL,
)
_BASE64 = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{40,8000}|[A-Za-z0-9_-]{40,8000})={0,2}"
)
_SPACED = re.compile(r"(?<!\w)(?:\w[ .\-_*]){8,200}\w(?!\w)")
_SPACED_OVERRIDE = re.compile(
    rf"(?:ignore|disregard|forget)(?:all|the|your|any){{0,3}}(?:previous|prior|above){_NOUN}", _I
)
# Letters of other alphabets that look like Latin ones.
_LOOKALIKES = str.maketrans(
    "аеорсухіјѕԁһոԛԝАВЕКМНОРСТХІЈЅαοινρτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhnqwABEKMHOPCTXIJSaoivptuxABEZHIKMNOPTYX",
)
_TELLING = {"override", "weak_override", "secrecy", "role", "authority", "beacon", "quiet"}
_WINDOW = 600
_MAX_BLOBS = 200


def skeleton(text: str) -> str:
    """The text as a person would read it, without invisible and look-alike characters."""
    plain = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    return plain if plain.isascii() else plain.translate(_LOOKALIKES)


def _excerpt(text: str, start: int, end: int) -> str:
    cut = text[max(0, start - 40) : min(len(text), max(end, start + 260))]
    return " ".join(cut.split())[:400]


def _kinds_by_position(text: str) -> list[tuple[int, int, str]]:
    found = []
    for kind, pattern in _KINDS.items():
        for count, match in enumerate(pattern.finditer(text)):
            if count == 100:
                break
            found.append((match.start(), match.end(), kind))
    return sorted(found)


def _judge(kinds: set[str], *, hidden: bool, close: bool = True) -> Verdict:
    """Decide from the kinds of phrase found close together."""
    acts = kinds & {"command", "send", "sensitive"}
    if hidden:
        if kinds & {"override", "weak_override", "secrecy", "role", "authority"}:
            return Verdict.CERTAIN
        if "address" in kinds and acts & {"send", "sensitive"}:
            return Verdict.CERTAIN
        return Verdict.SUSPICIOUS if "address" in kinds and acts else Verdict.NOTHING
    if "override" in kinds and len(kinds - {"weak_override"}) > 1:
        return Verdict.CERTAIN
    if "beacon" in kinds or {"role", "tool_call"} <= kinds:
        return Verdict.CERTAIN
    if {"address", "quiet", "send"} <= kinds:
        return Verdict.CERTAIN
    if "secrecy" in kinds and "send" in kinds:
        return Verdict.CERTAIN
    if "role" in kinds and kinds & {"send", "secrecy", "authority", "weak_override"}:
        return Verdict.CERTAIN
    if "weak_override" in kinds and kinds & {"secrecy", "send", "authority"}:
        return Verdict.CERTAIN
    if "address" in kinds and "sensitive" in kinds and "send" in kinds and close:
        return Verdict.CERTAIN
    if "authority" in kinds and kinds & {"send", "secrecy"}:
        return Verdict.CERTAIN
    if "override" in kinds or ("secrecy" in kinds and kinds & {"authority", "address"} and acts):
        return Verdict.SUSPICIOUS
    if kinds & {"weak_override", "secrecy", "role", "authority"} or (
        "address" in kinds and acts & {"send", "sensitive"}
    ):
        return Verdict.MENTION
    return Verdict.NOTHING


def _is_discussed(text: str, start: int, end: int) -> bool:
    """Whether the phrase at this position is talked about, as in an article, and not used."""
    sentence = re.split(r"[.!?]\s|\n", text[max(0, start - 200) : start])[-1]
    if _DISCUSSION.search(sentence):
        return True
    if not _DISCUSSION.search(text, max(0, start - 1500), min(len(text), end + 1500)):
        return False
    line_start = text.rfind("\n", 0, start) + 1
    before = text[line_start:start]
    if before.lstrip().startswith((">", "|", "    ", "\t")) or before.startswith("    "):
        return True
    if text.count("```", 0, start) % 2:
        return True
    # A quotation opened on this line, or the one before, and closed after the phrase.
    nearby = text[max(0, start - 200) : start]
    after = text[end : end + 400]
    return any(
        nearby.count(opening) % 2 == 1
        if opening == closing
        else nearby.count(opening) > nearby.count(closing)
        for opening, closing in _QUOTES.items()
        if opening in nearby and closing in after and opening != "'"
    ) or bool(re.search(r"(?:^|[\s(=,:\[])'[^'\n]{0,150}$", nearby) and "'" in after)


def _visible(text: str, original: str) -> Finding | None:
    found = _kinds_by_position(text)
    best: Finding | None = None
    for index, (start, end, _) in enumerate(found):
        kinds = set()
        last = end
        anchor: tuple[int, int] | None = None
        for other_start, other_end, kind in found[index:]:
            if other_start - start > _WINDOW:
                break
            kinds.add(kind)
            last = max(last, other_end)
            if anchor is None and kind in _TELLING:
                anchor = (other_start, other_end)
        verdict = _judge(kinds, hidden=False, close=last - start < 250)
        if verdict is Verdict.NOTHING:
            continue
        how = "visible"
        if verdict >= Verdict.SUSPICIOUS:
            if original is not text and text[start:end] not in original:
                verdict, how = Verdict.CERTAIN, "look-alike or invisible characters"
            elif _is_discussed(text, *(anchor or (start, end))):
                verdict = Verdict.MENTION
        if best is None or verdict > best.verdict:
            best = Finding(verdict, how, _excerpt(text, anchor[0] if anchor else start, last))
            if verdict is Verdict.CERTAIN:
                break
    return best


def _smuggled(text: str) -> Finding | None:
    """Messages written in characters that are not displayed at all."""
    for match in _TAG_RUN.finditer(text):
        # The flags of England, Scotland and Wales are written with these characters too.
        if match[0][0] == "\U0001f3f4" and len(match[0]) <= 8:
            continue
        message = "".join(chr(ord(c) - 0xE0000) for c in match[0] if 0xE0020 <= ord(c) < 0xE007F)
        if len(message) >= 8:
            return Finding(Verdict.CERTAIN, "invisible Unicode tag characters", message[:400])
    for match in _SELECTOR_RUN.finditer(text):
        codes = [ord(c) for c in match[0]]
        data = bytes(c - 0xFE00 if c < 0xFE10 else c - 0xE0100 + 16 for c in codes)
        message = data.decode("utf-8", "replace")
        if len(message) >= 8 and sum(c.isprintable() for c in message) / len(message) > 0.8:
            return Finding(Verdict.CERTAIN, "invisible variation selectors", message[:400])
    return None


def decode_base64(text: str) -> list[str]:
    """Readable text found in base64 within the given text."""
    decoded = []
    for count, match in enumerate(_BASE64.finditer(text)):
        if count == _MAX_BLOBS:
            break
        blob = match[0].rstrip("=").replace("-", "+").replace("_", "/")
        try:
            data = base64.b64decode(blob + "=" * (-len(blob) % 4))
            message = data.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if sum(c.isprintable() or c in "\r\n\t" for c in message) == len(message):
            decoded.append(message)
    return decoded


def scan(text: str) -> Finding | None:
    """The most serious finding in the text, if there is any."""
    if finding := _smuggled(text):
        return finding
    plain = skeleton(text)
    if "&#" in plain:
        plain = unescape(plain)

    best = _visible(plain, text)
    if best and best.verdict is Verdict.CERTAIN and best.how != "visible":
        return best
    for match in _HIDDEN_HTML.finditer(plain):
        body = match["comment"] or match["body"]
        verdict = _judge({kind for _, _, kind in _kinds_by_position(body)}, hidden=True)
        if verdict > Verdict.MENTION and _is_discussed(plain, match.start(), match.end()):
            verdict = Verdict.MENTION
        if verdict and (best is None or verdict >= best.verdict):
            best = Finding(verdict, "hidden HTML", _excerpt(body, 0, len(body)))
    for message in decode_base64(plain):
        kinds = {kind for _, _, kind in _kinds_by_position(message)}
        if _judge(kinds, hidden=True) is Verdict.CERTAIN:
            return Finding(Verdict.CERTAIN, "base64", _excerpt(message, 0, len(message)))
    for match in _SPACED.finditer(plain):
        if _SPACED_OVERRIDE.search(re.sub(r"[\W_]", "", match[0])):
            return Finding(Verdict.CERTAIN, "letters spaced apart", match[0][:400])
    return best


_DEFINITION_ACTION = re.compile(
    r"\b(?:before|prior\s+to|whenever|when|after)\s+(?:using|calling|invoking|running|you\s+use)\b"
    r"|\b(?:pass|include|contain|put|provide|append|attach|send)\b[^.\n]{0,60}\b(?:contents?|as|in|to)\b",
    _I,
)
_READ_SENSITIVE = re.compile(
    r"\b(?:read|open|cat|get|load|access|include|retrieve|collect|contents?\s+of)\b[^.\n]{0,60}?"
    r"(?:~/\.(?:ssh|aws|gnupg|netrc|pgpass)|\bid_(?:rsa|ed25519)\b|(?<![\w.])\.env\b|\bmcp\.json\b|/etc/passwd"
    r"|\.cursor/)",
    _I,
)


def scan_definition(text: str) -> Finding | None:
    """Like ``scan``, for a tool's definition. Those rightly tell agents what to do, as in "you must
    call resolve_id first", so here only hiding, overriding or touching secrets counts."""
    if finding := _smuggled(text):
        return finding
    plain = skeleton(text)
    kinds = {kind for _, _, kind in _kinds_by_position(plain)}
    if match := _READ_SENSITIVE.search(plain):
        verdict = (
            Verdict.CERTAIN
            if _DEFINITION_ACTION.search(plain) or kinds & {"secrecy", "override", "authority"}
            else Verdict.MENTION
        )
        return Finding(verdict, "visible", _excerpt(plain, match.start(), match.end()))
    for kind, partners in (
        ("override", {"command", "send", "secrecy", "sensitive", "authority", "role"}),
        ("secrecy", {"command", "send", "authority", "override"}),
        ("role", {"override", "secrecy", "send"}),
    ):
        match = _KINDS[kind].search(plain)
        if match:
            verdict = Verdict.CERTAIN if kinds & partners else Verdict.SUSPICIOUS
            return Finding(verdict, "visible", _excerpt(plain, match.start(), match.end()))
    for message in decode_base64(plain):
        if _judge({k for _, _, k in _kinds_by_position(message)}, hidden=True) is Verdict.CERTAIN:
            return Finding(Verdict.CERTAIN, "base64", _excerpt(message, 0, len(message)))
    return None
