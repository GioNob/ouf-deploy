"""Smallest well-formed values from a declared pattern or JSON Schema. Identifiers are random."""
import re
from re import _parser as grammar
from uuid import uuid4

NIL = r"0{8}-0{4}-0{4}-0{4}-0{12}|0{36}"


def pick(items):
    def member(char):
        for op, arg in items:
            name = str(op)
            if (name == "LITERAL" and ord(char) == arg or name == "RANGE" and arg[0] <= ord(char) <= arg[1]
                    or name == "CATEGORY" and re.fullmatch(
                        {"CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D", "CATEGORY_WORD": r"\w",
                         "CATEGORY_NOT_WORD": r"\W", "CATEGORY_SPACE": r"\s", "CATEGORY_NOT_SPACE": r"\S"}[str(arg)],
                        char)):
                return True
        return False
    negated = str(items[0][0]) == "NEGATE"
    return next(c for c in "0aA1_-" + "".join(map(chr, range(32, 127))) if member(c) != negated)


def build(items):
    out = ""
    for op, arg in items:
        name = str(op)
        if name == "LITERAL":
            out += chr(arg)
        elif name in ("ANY", "NOT_LITERAL"):
            out += "b" if arg == ord("a") else "a"
        elif name == "IN":
            out += pick(arg)
        elif name.endswith("REPEAT"):
            out += build(arg[2])*arg[0]
        elif name in ("SUBPATTERN", "ATOMIC_GROUP"):
            out += build(arg[-1] if name == "SUBPATTERN" else arg)
        elif name == "BRANCH":
            out += build(arg[1][0])
        elif name not in ("AT", "ASSERT", "ASSERT_NOT"):
            raise NotImplementedError
    return out


def example(pattern):
    """None when the pattern needs more than a left-to-right construction."""
    try:
        plain = build(grammar.parse(pattern))
    except (NotImplementedError, StopIteration, re.error):
        return None
    # A run of zeros can be an identifier or a digest. The pattern decides.
    values = re.sub(NIL, lambda _: str(uuid4()), plain), plain
    return next((v for v in values if re.search(pattern, v)), None)


def merge(left, right):
    result = {**left, **right}
    if "properties" in left and "properties" in right:
        result["properties"] = {k: merge(left["properties"].get(k, {}), right["properties"].get(k, {}))
                                for k in {**left["properties"], **right["properties"]}}
    if "required" in left and "required" in right:
        result["required"] = [*left["required"], *(k for k in right["required"] if k not in left["required"])]
    return result


def resolve(schema, root):
    while "$ref" in schema:
        target = root
        for part in filter(None, schema["$ref"].removeprefix("#").split("/")):
            target = target[part.replace("~1", "/").replace("~0", "~")]
        schema = merge(target, {k: v for k, v in schema.items() if k != "$ref"})
    return schema


def draft(schema, root):
    if schema is True:
        return "0"
    schema = resolve(schema, root)
    for key in ("allOf", "oneOf", "anyOf"):
        if schema.get(key):
            base = {k: v for k, v in schema.items() if k != key}
            for branch in schema[key] if key == "allOf" else schema[key][:1]:
                base = merge(base, resolve(branch, root))
            return draft(base, root)
    if "const" in schema:
        return schema["const"]
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type", "object" if "properties" in schema or "required" in schema else "string")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "null")
    if kind == "object":
        props = schema.get("properties", {})
        return {k: draft(props.get(k, True), root) for k in schema.get("required", [])}
    if kind == "array":
        items = schema.get("items", True)
        return [draft(items, root) for _ in range(schema.get("minItems", 0))]
    if kind in ("integer", "number"):
        low = schema.get("minimum", schema.get("exclusiveMinimum", -1)+1)
        return min(max(low, 1), schema.get("maximum", max(low, 1)))
    if kind == "string":
        if schema.get("pattern"):
            return example(schema["pattern"])
        value = {"uuid": str(uuid4()), "date-time": "2020-01-01T00:00:00Z", "date": "2020-01-01"}.get(
            schema.get("format"), "0")
        return value.ljust(schema.get("minLength", 0), "0")
    return {"boolean": False}.get(kind)


def instance(schema):
    """A document accepted by its own schema, or None."""
    import jsonschema
    try:
        value = draft(schema, schema)
        jsonschema.validators.validator_for(schema)(schema).validate(value)
    except (jsonschema.ValidationError, jsonschema.SchemaError, NotImplementedError, KeyError, TypeError, ValueError,
            RecursionError):
        return None
    return value
