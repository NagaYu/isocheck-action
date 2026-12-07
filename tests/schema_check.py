"""A minimal JSON Schema draft-04 validator, standard library only, for the tests (test tool, not shipped logic).

It implements exactly the keywords the OASIS SARIF 2.1.0 schema uses (counted from the fixture; see
BUSINESS-PHASE2-2.md §3.1): type, $ref (local "#/definitions/..." only), properties, additionalProperties,
required, items, minItems, uniqueItems, minimum, maximum, pattern, enum, anyOf, oneOf. `format`, `default`,
`description`, `title`, `id` and `$schema` are annotations and are not checked. Any other keyword makes the validator
refuse (so a future schema with new keywords cannot be silently half-checked).

When the `jsonschema` package is importable by some interpreter, the tests also validate with it
(Draft4Validator); this file is what runs everywhere.
"""
import json
import re

KNOWN = {"type", "$ref", "properties", "additionalProperties", "required", "items", "minItems", "uniqueItems",
         "minimum", "maximum", "pattern", "enum", "anyOf", "oneOf", "format", "default", "description", "title",
         "id", "$schema", "definitions"}


class Invalid(Exception):
    pass


def _type_ok(v, t):
    if isinstance(t, list):
        return any(_type_ok(v, x) for x in t)
    return {"object": isinstance(v, dict), "array": isinstance(v, list), "string": isinstance(v, str),
            "boolean": isinstance(v, bool), "null": v is None,
            "integer": isinstance(v, int) and not isinstance(v, bool),
            "number": isinstance(v, (int, float)) and not isinstance(v, bool)}[t]


def _canon(v):
    return json.dumps(v, sort_keys=True)


class Validator:
    def __init__(self, schema):
        self.root = schema
        self._check_keywords(schema)

    def _check_keywords(self, node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("properties", "definitions"):
                    for sub in v.values():
                        self._check_keywords(sub)
                    continue
                if k not in KNOWN:
                    raise ValueError("schema keyword not supported by this validator: %r" % k)
                if k in ("items", "additionalProperties") and isinstance(v, dict):
                    self._check_keywords(v)
                if k in ("anyOf", "oneOf"):
                    for sub in v:
                        self._check_keywords(sub)

    def _ref(self, ref):
        if not ref.startswith("#/"):
            raise ValueError("only local $ref is supported: %r" % ref)
        node = self.root
        for part in ref[2:].split("/"):
            node = node[part]
        return node

    def validate(self, inst, schema=None, path="$"):
        s = self.root if schema is None else schema
        if "$ref" in s:
            return self.validate(inst, self._ref(s["$ref"]), path)
        if "type" in s and not _type_ok(inst, s["type"]):
            raise Invalid("%s: type %s expected" % (path, s["type"]))
        if "enum" in s and inst not in s["enum"]:
            raise Invalid("%s: %r not in enum" % (path, inst))
        if isinstance(inst, (int, float)) and not isinstance(inst, bool):
            if "minimum" in s and inst < s["minimum"]:
                raise Invalid("%s: below minimum" % path)
            if "maximum" in s and inst > s["maximum"]:
                raise Invalid("%s: above maximum" % path)
        if isinstance(inst, str) and "pattern" in s and not re.search(s["pattern"], inst):
            raise Invalid("%s: does not match %r" % (path, s["pattern"]))
        if isinstance(inst, list):
            if len(inst) < s.get("minItems", 0):
                raise Invalid("%s: fewer than minItems" % path)
            if s.get("uniqueItems") and len({_canon(x) for x in inst}) != len(inst):
                raise Invalid("%s: items not unique" % path)
            if isinstance(s.get("items"), dict):
                for i, x in enumerate(inst):
                    self.validate(x, s["items"], "%s[%d]" % (path, i))
        if isinstance(inst, dict):
            for r in s.get("required", []):
                if r not in inst:
                    raise Invalid("%s: missing required %r" % (path, r))
            props = s.get("properties", {})
            for k, v in inst.items():
                if k in props:
                    self.validate(v, props[k], "%s.%s" % (path, k))
                elif s.get("additionalProperties") is False:
                    raise Invalid("%s: additional property %r" % (path, k))
                elif isinstance(s.get("additionalProperties"), dict):
                    self.validate(v, s["additionalProperties"], "%s.%s" % (path, k))
        if "anyOf" in s:
            if not any(self._ok(inst, sub, path) for sub in s["anyOf"]):
                raise Invalid("%s: matches none of anyOf" % path)
        if "oneOf" in s:
            if sum(1 for sub in s["oneOf"] if self._ok(inst, sub, path)) != 1:
                raise Invalid("%s: does not match exactly one of oneOf" % path)

    def _ok(self, inst, sub, path):
        try:
            self.validate(inst, sub, path)
            return True
        except Invalid:
            return False
