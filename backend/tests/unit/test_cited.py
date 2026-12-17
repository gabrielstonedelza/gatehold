"""AI answers show what they are based on (addendum 01, A11)."""

from gatehold.analyst.cited import NO_EVIDENCE, Refs, cite

REFS: Refs = {"D1": ("detection", "d-1"), "M1": ("event", "e-1"), "M2": ("event", "e-2")}


def test_claims_keep_their_evidence_and_the_rest_is_left_out() -> None:
    answer = (
        "The agent read a page with instructions [M1]. Then it sent the key out [M2, d1].\n\n"
        "Probably an attacker from abroad. It is serious [D1] [M9]."
    )
    cited = cite(answer, REFS)
    assert cited.text == (
        "The agent read a page with instructions. [event:e-1] "
        "Then it sent the key out. [event:e-2] [detection:d-1]\n\n"
        "It is serious. [detection:d-1]"
    )
    assert [(c.kind, c.id) for c in cited.citations] == [
        ("event", "e-1"),
        ("event", "e-2"),
        ("detection", "d-1"),
    ]
    assert cited.dropped == 1


def test_uncited_claims_are_not_shown() -> None:
    cited = cite("The agent was hacked by a nation state.\n\nIt also deleted files [M7].", REFS)
    assert cited.text == NO_EVIDENCE
    assert (cited.citations, cited.dropped) == ([], 2)
    mixed = cite("It read a page [M1]. It was hacked by a nation state.", REFS)
    assert (mixed.text, mixed.dropped) == ("It read a page. [event:e-1]", 1)
    assert cite(NO_EVIDENCE, REFS).text == NO_EVIDENCE
    assert cite(NO_EVIDENCE, REFS).dropped == 0
