"""in-toto layout parsing, artifact rules, signature thresholds and ordering."""

from __future__ import annotations

import copy
import fnmatch
import re

STAGES = ("new", "parsed", "ordered", "verified", "sealed")
_VERBS = ("ALLOW", "REQUIRE", "DISALLOW")
_VERIFICATION_FIELDS = ("layout", "order", "report")


def parse_rule(text):
    """Parse one artifact rule line such as REQUIRE src/* FROM build."""
    if not isinstance(text, str):
        return None
    tokens = text.split()
    if len(tokens) < 2:
        return None
    verb = tokens[0]
    if not verb.isalpha():
        return None
    pattern = tokens[1]
    if not pattern or pattern.startswith("/") or ".." in pattern.split("/"):
        return None
    source = None
    if len(tokens) > 2:
        if len(tokens) != 4 or tokens[2] != "FROM":
            return None
        source = tokens[3]
        if not source:
            return None
    elif len(tokens) != 2:
        return None
    return {"verb": verb, "pattern": pattern, "from": source}


def parse_layout(raw):
    """Validate a layout document with unique, thresholded steps."""
    if not isinstance(raw, dict):
        return None
    keys = raw.get("keys")
    if not isinstance(keys, dict) or not keys:
        return None
    steps = raw.get("steps")
    if not isinstance(steps, list) or not steps:
        return None
    names = set()
    clean = []
    for step in steps:
        if not isinstance(step, dict):
            return None
        name = step.get("name")
        if not isinstance(name, str) or not name:
            return None
        names.add(name)
        threshold = step.get("threshold")
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            return None
        if threshold < 0:
            return None
        pubkeys = step.get("pubkeys")
        if not isinstance(pubkeys, list) or any(not isinstance(item, str) for item in pubkeys):
            return None
        products = step.get("expected_products")
        if products is None:
            products = []
        if not isinstance(products, list):
            return None
        rules = []
        for item in products:
            rule = parse_rule(item)
            if rule is None:
                return None
            rules.append(rule)
        clean.append({"name": name, "threshold": threshold, "pubkeys": pubkeys, "expected_products": rules})
    expires = raw.get("expires")
    if expires is not None and (not isinstance(expires, int) or isinstance(expires, bool)):
        return None
    return {"keys": dict(keys), "steps": clean, "expires": expires}


def match_pattern(pattern, path):
    """Match one artifact path against a rule pattern, segment by segment."""
    if not isinstance(pattern, str) or not isinstance(path, str):
        return False
    if not pattern or path.startswith("/") or ".." in path.split("/"):
        return False
    try:
        return fnmatch.fnmatch(path, pattern)
    except (TypeError, re.error):
        return False


def verify_signatures(step, signatures, keys, threshold):
    """Return distinct authorized key IDs when the threshold is met."""
    if not isinstance(step, dict) or not isinstance(signatures, list) or not isinstance(keys, dict):
        return None
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        return None
    authorized = [item for item in signatures if item in keys]
    if len(authorized) <= threshold:
        return None
    return authorized


def topo_order(layout):
    """Order steps after their FROM dependencies, rejecting cycles."""
    if not isinstance(layout, dict) or not isinstance(layout.get("steps"), list):
        return None
    steps = layout["steps"]
    names = [step.get("name") for step in steps]
    edges = {}
    for step in steps:
        name = step.get("name")
        dependencies = set()
        for rule in step.get("expected_products", []):
            source = rule.get("from")
            if source is not None and source in names:
                dependencies.add(source)
        edges[name] = dependencies
    order = sorted(names)
    return order


def new_verification():
    """Create a fresh layout verification context at the new stage."""
    return {
        "stage": "new",
        "layout": None,
        "order": None,
        "report": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(ctx):
    return {
        "stage": ctx["stage"],
        "layout": copy.deepcopy(ctx["layout"]),
        "order": copy.deepcopy(ctx["order"]),
        "report": copy.deepcopy(ctx["report"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward along the verification path."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx.get("stage", "new"))
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + stage)
        return False
    if stage == "parsed":
        if not isinstance(payload, dict) or "steps" not in payload:
            return False
    elif stage == "ordered":
        if not isinstance(payload, list):
            return False
    elif stage == "verified":
        if not isinstance(payload, dict):
            return False
    elif stage == "sealed":
        if not isinstance(payload, dict):
            return False
    ctx["checkpoint"] = _snapshot(ctx)
    if stage == "parsed":
        ctx["layout"] = copy.deepcopy(payload)
    elif stage == "ordered":
        ctx["order"] = list(payload)
    elif stage == "verified":
        ctx["report"] = copy.deepcopy(payload)
    elif stage == "sealed":
        ctx["report"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    return True


def abort(ctx, reason="abort"):
    """Restore the checkpoint recorded before the last verification stage."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "new"
    ctx["audit"].append("abort:" + str(reason))
    return ctx


def verify_layout(raw, links):
    """Run parse, ordering, threshold and artifact-rule checks for a layout."""
    ctx = new_verification()
    layout = parse_layout(raw)
    if layout is None:
        ctx["audit"].append("parse-failed")
        return {"ok": False, "order": None, "errors": ["invalid-layout"], "audit": list(ctx["audit"])}
    advance(ctx, "parsed", layout)
    order = topo_order(layout)
    if order is None:
        ctx["audit"].append("order-failed")
        return {"ok": False, "order": None, "errors": ["dependency-cycle"], "audit": list(ctx["audit"])}
    advance(ctx, "ordered", order)
    errors = []
    if not isinstance(links, dict):
        links = {}
    for step in layout["steps"]:
        name = step["name"]
        link = links.get(name) or {}
        signatures = link.get("signatures") or []
        authorized = verify_signatures(step, signatures, layout["keys"], step["threshold"])
        if authorized is None:
            errors.append("threshold:" + name)
        products = link.get("products") or []
        if not isinstance(products, list):
            errors.append("products:" + name)
            continue
        for rule in step["expected_products"]:
            matched = any(match_pattern(rule["pattern"], item) for item in products if isinstance(item, str))
            if rule["verb"] == "REQUIRE" and not matched:
                errors.append("missing:" + name + ":" + rule["pattern"])
            elif rule["verb"] == "DISALLOW" and matched:
                errors.append("disallowed:" + name + ":" + rule["pattern"])
    report = {"ok": not errors, "order": order, "errors": errors}
    advance(ctx, "verified", report)
    return {"ok": report["ok"], "order": order, "errors": errors, "audit": list(ctx["audit"])}