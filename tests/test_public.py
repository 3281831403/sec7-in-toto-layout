"""Public smoke tests for in-toto layout handling."""

from __future__ import annotations

from intoto import match_pattern, parse_layout, parse_rule, verify_signatures


def _raw(steps=None, expires=100):
    return {
        "keys": {"k1": {"type": "ed25519"}, "k2": {"type": "ed25519"}},
        "steps": steps
        if steps is not None
        else [
            {
                "name": "build",
                "threshold": 2,
                "pubkeys": ["k1", "k2"],
                "expected_products": ["REQUIRE dist/*"],
            }
        ],
        "expires": expires,
    }


def test_public_zero_threshold_is_rejected() -> None:
    raw = _raw(steps=[{"name": "build", "threshold": 0, "pubkeys": ["k1"], "expected_products": []}])
    assert parse_layout(raw) is None


def test_public_duplicate_step_names_are_rejected() -> None:
    step = {"name": "build", "threshold": 1, "pubkeys": ["k1"], "expected_products": []}
    assert parse_layout(_raw(steps=[step, dict(step)])) is None


def test_public_unknown_rule_verb_is_rejected() -> None:
    assert parse_rule("PERMIT src/*") is None


def test_public_pattern_star_stays_inside_a_segment() -> None:
    assert match_pattern("src/*", "src/a") is True
    assert match_pattern("src/*", "src/a/b") is False


def test_public_threshold_is_inclusive() -> None:
    step = {"name": "build", "threshold": 2, "pubkeys": ["k1", "k2"]}
    assert verify_signatures(step, ["k1", "k2"], {"k1": {}, "k2": {}}, 2) == ["k1", "k2"]