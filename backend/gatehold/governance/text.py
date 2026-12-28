"""Markdown for reports. The console shows it as text, never as HTML."""

LONGEST = 300


def cell(value: object) -> str:
    text = " ".join(str(value if value is not None else "").split())
    if len(text) > LONGEST:
        text = text[: LONGEST - 1] + "…"
    return text.replace("|", "\\|") or "-"


def table(head: list[str], rows: list[list[object]]) -> list[str]:
    if not rows:
        return ["None in this period.", ""]
    return [
        "| " + " | ".join(head) + " |",
        "|" + "|".join("---" for _ in head) + "|",
        *("| " + " | ".join(cell(v) for v in row) + " |" for row in rows),
        "",
    ]
