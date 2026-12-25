"""What a pipeline change breaks. Pure logic, no Splunk call: easy to test."""
import json
import re

WORD = r"[A-Za-z_][\w.\-]*"
STOP = {"_raw", "_time", "host", "source", "sourcetype", "index", "destination", "pipeline", "true", "false", "null", "and", "or", "not"}


def clean(spl2):
    """Drops comments and the @template header. A pasted text may have lost its line breaks."""
    s = re.sub(r"/\*.*?\*/", " ", spl2 or "", flags=re.S)
    i = s.find("$pipeline")
    if i >= 0:
        s = s[i:]
    return re.sub(r"(?m)(^|\s)//(?!\w*/).*?(?=\n|\s\|\s|$)", " ", s)


def commands(spl2):
    """Splits on the pipes that are outside of strings, regular expressions and brackets."""
    out, cur, quote, depth, prev = [], "", "", 0, ""
    text = clean(spl2)
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            cur += c
            if c == "\\":
                cur += text[i + 1:i + 2]
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'" or (c == "/" and prev in ",(=" or c == "/" and re.search(r"field=\S+\s*$", cur)):
            quote = c
            cur += c
        else:
            depth += (c in "([{") - (c in ")]}")
            if c == "|" and depth <= 0:
                out.append(cur.strip())
                cur = ""
            else:
                cur += c
        if not c.isspace():
            prev = c
        i += 1
    return [x for x in out + [cur.strip().rstrip(";")] if x]


def fields_in_regex(rx):
    """Field names that a regular expression removes: key=, "key": and Name='key'."""
    rx = rx.replace("\\/", "/")
    found, any_field = set(), False
    for g in re.findall(r"(?:\(\?:([^()]*)\)|(\[[^\]]+\][+*]|\\w\+)|([A-Za-z_][\w.\\-]*))(?=(?:=|\"\s*(?:\\s\*)?:|'>))", rx):
        if g[1] or "[" in g[0] or "\\w" in g[0]:
            any_field = True
        for name in (g[0] or g[2]).split("|"):
            name = re.split(r"=", name)[0].replace("\\", "").strip('"')
            if re.fullmatch(WORD, name) and name != "Name" and name.lower() not in STOP:
                found.add(name)
    return found, any_field


def literals(text):
    """Values that a filter looks for: used to find the searches that need the dropped events."""
    vals = set(re.findall(r'"([\w./:$ -]{4,})"', text)) | set(re.findall(r"(?<![\w.])\d{4,}(?![\w.])", text))
    for rx in re.findall(r"/((?:[^/\\\n]|\\.)+)/", text):
        vals |= set(re.findall(r"[A-Za-z][A-Za-z0-9_]{4,}", re.sub(r"\\.|\(\?\w+\)|\(\?<?[:=!]", " ", rx)))
    return {v for v in vals if v.lower() not in STOP and v not in ("match", "event_type", "username", "resource", "stage", "requestURI", "EventID", "TargetUserName", "LogonType")}


def effects(spl2="", fields=""):
    """{"removed", "masked", "renamed", "kept", "dropped", "patterns", "unread"} of a pipeline, or of a list of fields."""
    e = {"removed": {f.strip().strip("'\"") for f in re.split(r"[,\s]+", fields or "") if f.strip()}, "masked": set(), "renamed": {}, "kept": None, "dropped": [], "patterns": False, "unread": []}
    for c in commands(spl2):
        verb, _, body = c.partition(" ")
        verb = verb.lower()
        if c.startswith("$pipeline") or verb in ("from", "into", "rex", "import", "export"):
            continue
        if verb == "fields":
            names = {x.strip("'\"") for x in re.findall(r"'[^']+'|\"[^\"]+\"|" + WORD + r"\*?", body.lstrip("+- "))}
            if body.lstrip().startswith("-"):
                e["removed"] |= names
            else:
                e["kept"] = names if e["kept"] is None else e["kept"] & names
        elif verb == "where":
            e["dropped"].append(body)
        elif verb == "rename":
            e["renamed"].update({a.strip("'\""): b.strip("'\"") for a, b in re.findall(r"('[^']+'|" + WORD + r")\s+(?:AS|as)\s+('[^']+'|\"[^\"]+\"|" + WORD + ")", body)})
        elif verb == "eval":
            for keys in re.findall(r"json_delete\(\s*[^,]+,([^)]*)\)", body):
                e["removed"] |= {k.split(".")[-1] for k in re.findall(r'"([^"]+)"', keys)}
            for target, rx, to in re.findall(r"(\w+)\s*=\s*replace\(\s*\w+\s*,\s*(/(?:[^/\\]|\\.)+/|\"(?:[^\"\\]|\\.)*\")\s*,\s*\"((?:[^\"\\]|\\.)*)\"", body):
                names, some = fields_in_regex(rx[1:-1] if rx[0] == "/" else rx[1:-1].replace("\\\\", "\\").replace('\\"', '"'))
                if target != "_raw":
                    e["masked"].add(target)
                elif to == "":
                    e["removed"] |= names
                    e["patterns"] |= some
                else:
                    e["masked"] |= names
            m = re.match(r"(\w+)\s*=\s*null\(\)", body)
            if m:
                e["removed"].add(m[1])
        elif verb not in ("branch", "thru", "route", "spath", "flatten", "expand", "mvexpand", "lookup"):
            e["unread"].append(verb)
    e["removed"] -= {f for f in e["removed"] if f.startswith("ep_")}
    return e


def uses(text, field):
    return re.search(r"(?<![\w.{}-])" + re.escape(field) + r"(?![\w{}-]|\.\w)", text) is not None


def lineage(props, transforms, start):
    """{field: (origin, certain)} for all the search-time fields that depend on the fields in start."""
    hit = {f: (f, True) for f in start}
    rules = []
    for k, v in props.items():
        v = v or ""
        if k.startswith("FIELDALIAS-"):
            for a, _, b in re.findall(r"(\"[^\"]+\"|\S+)\s+(AS|as|ASNEW|asnew)\s+(\"[^\"]+\"|[^\s,]+)", v):
                rules.append((b.strip('"'), {a.strip('"')}, True))
        elif k.startswith("EVAL-"):
            names = set(re.findall(r"'([^']+)'", v)) | set(re.findall(WORD, re.sub(r'"(?:[^"\\]|\\.)*"', " ", v)))
            rules.append((k[5:].strip("'\""), names, not re.search(r"(?i)\b(coalesce|if|case)\(", v)))
        elif k.startswith("LOOKUP-"):
            head, _, tail = re.sub(r"\bOUTPUT(NEW)?\b", "\0", v).partition("\0")
            src = {b or a for a, b in re.findall(r"(\S+)(?:\s+(?:AS|as)\s+(\S+))?", head.partition(" ")[2])}
            for a, b in re.findall(r"([^\s,]+)(?:\s+(?:AS|as)\s+([^\s,]+))?", tail):
                rules.append((b or a, src, True))
        elif k.startswith("EXTRACT-") and re.search(r"\sin\s+\w+\s*$", v):
            origin = v.rsplit(" in ", 1)[1].strip()
            rules += [(n, {origin}, True) for n in re.findall(r"\(\?P?<(\w+)>", v)]
        elif k.startswith("REPORT-"):
            for t in re.split(r"[,\s]+", v):
                x = transforms.get(t, {})
                if x.get("SOURCE_KEY", "_raw") not in ("_raw", ""):
                    rules += [(n, {x["SOURCE_KEY"]}, True) for n in re.findall(r"\(\?P?<(\w+)>", x.get("REGEX", "")) + re.findall(r"(\w+)::", x.get("FORMAT", "") or "")]
    for _ in range(6):  # an alias of an alias, and so on
        n = len(hit)
        for out, src, sure in rules:
            for s in src:
                if s in hit and out not in hit:
                    hit[out] = (hit[s][0], sure and hit[s][1])
        if len(hit) == n:
            break
    return hit


def sourcetypes(text):
    return {x.strip("\"'") for x in re.findall(r"\bsourcetype\s*(?:=|==|::)\s*(\"[^\"]+\"|[^\s,)\]|]+)", text)} | {x.strip(" \"'") for g in re.findall(r"\bsourcetype\s+IN\s*\(([^)]*)\)", text, re.I) for x in g.split(",")}


def covers(pattern, sourcetype):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), sourcetype, re.I) is not None


def expand(text, macros, depth=0):
    if depth > 5:
        return text
    return re.sub(r"`([\w:.-]+)(?:\([^`]*\))?`", lambda m: " " + expand(macros.get(m[1], ""), macros, depth + 1) + " ", text or "")


class Catalog:
    """Searches, dashboards and data models of the platform, ready to be compared."""

    def __init__(self, searches, views, models, macros):
        self.items = []
        for s in searches:
            t = expand(s.get("search"), macros)
            kind = "Detection" if s.get("detection") else "Alert or report" if s.get("scheduled") else "Saved search"
            self.items.append(self._item(kind, s, t))
        for v in views:
            self.items.append(self._item("Dashboard", v, expand(v.get("search"), macros)))
        self.models = {}
        for m in models:
            try:
                d = json.loads(m.get("search") or "{}")
            except ValueError:
                continue
            f = {}
            for o in d.get("objects", []):
                for x in o.get("fields", []):
                    f.setdefault(x.get("fieldName"), None)
                for c in o.get("calculations", []):
                    for x in c.get("outputFields", []):
                        f[x.get("fieldName")] = c.get("expression")
            self.models[m["name"]] = {"fields": f, "app": m.get("app", "")}

    @staticmethod
    def _item(kind, s, text):
        return {"kind": kind, "name": s["name"], "app": s.get("app", ""), "owner": s.get("owner", ""), "on": s.get("on", True), "text": text, "st": sourcetypes(text), "dm": set(re.findall(r"\bdatamodel\s*[=:]?\s*\"?(\w+)", text))}

    def relation(self, item, st):
        """2: names the source type. 1: does not say. 0: names only others."""
        if item["st"]:
            return 2 if any(covers(p, st) for p in item["st"]) else 0
        return 1


FIX = {"removed": "Keep this field in the pipeline, or change the object first", "masked": "Compare on the masked value, or mask later", "renamed": "Rename it back with a field alias", "kept": "Add it to the fields that the pipeline keeps", "dropped": "Keep these events, or send a copy to another destination"}


def check(sourcetype, eff, cat, props=None, transforms=None):
    """Rows for the dashboard. tier 1: fields. tier 2: objects. flag 2: breaks, 1: may break, 0: safe."""
    lost = {f: "removed" for f in eff["removed"]}
    lost.update({f: "masked" for f in eff["masked"] if f not in lost})
    lost.update({f: "renamed" for f in eff["renamed"] if f not in lost})
    if eff["kept"] is not None:
        known = {f for i in cat.items if cat.relation(i, sourcetype) == 2 for f in re.findall(r"(?:\bby\s+|\btable\s+|\bstats\b[^|]*?\()(" + WORD + ")", i["text"])}
        lost.update({f: "kept" for f in known if f not in eff["kept"] and f not in STOP and f not in lost})
    hit = lineage(props or {}, transforms or {}, lost)
    rows, worst = [], {f: 0 for f in lost}

    def add(field, kind, item, flag, why):
        origin = hit[field][0] if field in hit else field
        worst[origin] = max(worst.get(origin, 0), flag)
        rows.append({"tier": 2, "source": origin, "target": item["name"], "flag": flag, "kind": kind, "app": item["app"], "owner": item.get("owner", ""), "enabled": "Yes" if item.get("on", True) else "No", "field": field, "why": why, "fix": FIX[lost.get(origin, "dropped")]})

    model_fields = {}
    for name, m in cat.models.items():
        for f, expr in m["fields"].items():
            src = f if f in hit else next((h for h in hit if expr and uses(expr, h)), None)
            if src:
                model_fields.setdefault(name, {})[f] = src
    for item in cat.items:
        rel = cat.relation(item, sourcetype)
        for dm in item["dm"] & set(model_fields):
            for f, src in model_fields[dm].items():
                if re.search(r"\b\w+\.%s\b" % re.escape(f), item["text"]):
                    add(src, item["kind"], item, 1, "Reads %s of the data model %s" % (f, dm))
        if not rel or item["dm"] and not item["st"]:
            continue
        for f, (origin, sure) in hit.items():
            if uses(item["text"], f):
                via = "" if f == origin else ", which comes from %s" % origin
                add(f, item["kind"], item, 2 if rel == 2 and sure else 1, "Uses %s%s" % (f, via) + ("" if rel == 2 else ". It does not name its source type"))
    for dm, fs in model_fields.items():
        used = sorted(fs)
        add(fs[used[0]], "Data model", {"name": dm, "app": cat.models[dm]["app"]}, 1, "Fields %s would be empty for this source" % ", ".join(used[:6]))
    for cond in eff["dropped"]:
        for lit in sorted(literals(cond)):
            for item in cat.items:
                if cat.relation(item, sourcetype) == 2 and re.search(r"(?<!\w)" + re.escape(lit) + r"(?!\w)", item["text"]):
                    hit.setdefault("(dropped events)", ("(dropped events)", True))
                    add("(dropped events)", item["kind"], item, 1, "Looks for %s, and the pipeline filters on it" % lit)
    best = {}
    for r in rows:  # one row per object: the worst reason first
        k = (r["kind"], r["target"], r["app"])
        if k not in best or r["flag"] > best[k]["flag"]:
            best[k] = r
    first = [{"tier": 1, "source": sourcetype, "target": f, "flag": worst.get(f, 0), "kind": "Field", "field": f, "app": "", "owner": "", "enabled": "", "why": {"removed": "Removed", "masked": "Masked", "renamed": "Renamed", "kept": "Not in the list of kept fields"}.get(lost.get(f), "Events dropped by a filter"), "fix": "Safe to remove" if not worst.get(f) else ""} for f in worst]
    out = sorted(first, key=lambda r: (-r["flag"], r["target"])) + sorted(best.values(), key=lambda r: (-r["flag"], r["kind"], r["target"]))
    if eff["patterns"]:
        out.append({"tier": 3, "source": sourcetype, "target": "(any field with an empty value)", "flag": 0, "kind": "Note", "why": "A pattern removes fields by value. A search with field=\"-\" or isnull() may change.", "fix": "Preview the pipeline", "field": "", "app": "", "owner": "", "enabled": ""})
    if eff["unread"]:
        out.append({"tier": 3, "source": sourcetype, "target": "(commands not analysed)", "flag": 1, "kind": "Note", "why": "Not analysed: " + ", ".join(sorted(set(eff["unread"]))), "fix": "Read this part of the pipeline yourself", "field": "", "app": "", "owner": "", "enabled": ""})
    return out


def usage(field, sourcetype, cat, props=None, transforms=None):
    """Who reads a field: number of objects that name the source type, and number that may read it."""
    rows = [r for r in check(sourcetype, effects(fields="") | {"removed": {field}}, cat, props, transforms) if r["tier"] == 2]
    return sum(r["flag"] == 2 for r in rows), sum(r["flag"] == 1 for r in rows), [r["target"] for r in rows[:5]]
