"""| edgeimpact: tells what breaks when a pipeline removes, masks, renames or drops data. Read only."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import impact_core as core  # noqa: E402
from splunklib.searchcommands import Configuration, EventingCommand, Option, dispatch, validators  # noqa: E402

COLUMNS = ("tier", "source", "target", "flag", "kind", "app", "owner", "enabled", "field", "why", "fix")


@Configuration()
class EdgeImpact(EventingCommand):
    """
    ##Syntax
    edgeimpact [mode=check|summary|usage]
    ##Description
    check: one row for each field and object. summary: adds the counts to each input row.
    usage: adds the number of objects that read the field of each input row.
    Input fields: sourcetype, fields, spl2 (check and summary), or sourcetype, field (usage).
    """

    mode = Option(require=False, default="check", validate=validators.Set("check", "summary", "usage"))

    def _list(self, path, names):
        """All the entries of a REST list, page by page, with only the attributes needed."""
        start, size = 0, 500
        while True:
            r = self.service.get(path, owner="-", app="-", output_mode="json", count=size, offset=start, f=names)
            entries = json.loads(r.body.read())["entry"]
            for e in entries:
                yield e
            start += size
            if len(entries) < size:
                return

    def _catalog(self):
        yes = lambda v: str(v).lower() in ("1", "true")
        s = []
        for e in self._list("saved/searches", ["search", "disabled", "is_scheduled", "action.correlationsearch.enabled"]):
            c = e["content"]
            s.append({"name": e["name"], "app": e["acl"]["app"], "owner": e["acl"]["owner"], "search": c.get("search"), "on": not yes(c.get("disabled")), "scheduled": yes(c.get("is_scheduled")), "detection": yes(c.get("action.correlationsearch.enabled"))})
        page = lambda path, key: [{"name": e["name"], "app": e["acl"]["app"], "owner": e["acl"]["owner"], "search": e["content"].get(key)} for e in self._list(path, [key])]
        macros = {e["name"].split("(")[0]: e["content"].get("definition") or "" for e in self._list("configs/conf-macros", ["definition"])}
        return core.Catalog(s, page("data/ui/views", "eai:data"), page("datamodel/model", "eai:data"), macros)

    def _props(self, sourcetype):
        """Search-time rules of the source type. Rules set by source:: or host:: are not read."""
        from splunklib.binding import HTTPError
        try:
            e = json.loads(self.service.get("configs/conf-props/" + self._quote(sourcetype), owner="-", app="-", output_mode="json").body.read())["entry"]
        except HTTPError as err:
            if err.status == 404:
                return {}
            raise
        out = {}
        for x in e:
            out.update({k: v for k, v in x["content"].items() if k.split("-")[0] in ("FIELDALIAS", "EVAL", "EXTRACT", "REPORT", "LOOKUP")})
        return out

    @staticmethod
    def _quote(s):
        from urllib.parse import quote
        return quote(s, safe="")

    def _setup(self):
        if not hasattr(self, "cat"):
            self.cat, self.props = self._catalog(), {}
            self.tr = {e["name"]: e["content"] for e in self._list("configs/conf-transforms", ["SOURCE_KEY", "REGEX", "FORMAT"])}

    def _rules(self, st):
        if st not in self.props:
            self.props[st] = self._props(st)
        return self.props[st]

    def transform(self, records):
        for rec in records:
            st = (rec.get("sourcetype") or "").strip()
            if not st:
                continue
            self._setup()
            if self.mode == "usage":
                a, b, who = core.usage(rec.get("field") or "", st, self.cat, self._rules(st), self.tr)
                rec.update({"used_by": a, "maybe_used_by": b, "examples": ", ".join(who)})
                yield rec
                continue
            eff = core.effects(rec.get("spl2") or "", rec.get("fields") or "")
            rows = core.check(st, eff, self.cat, self._rules(st), self.tr)
            if self.mode == "check":
                for r in rows:
                    yield {c: r.get(c, "") for c in COLUMNS}
            else:
                obj = [r for r in rows if r["tier"] == 2]
                rec.update({"breaks": sum(r["flag"] == 2 for r in obj), "may_break": sum(r["flag"] == 1 for r in obj), "detections": sum(r["kind"] == "Detection" and r["flag"] > 0 for r in obj), "field_count": sum(r["tier"] == 1 for r in rows), "safe_fields": sum(r["tier"] == 1 and not r["flag"] for r in rows)})
                yield rec


if __name__ == "__main__":
    dispatch(EdgeImpact, sys.argv, sys.stdin, sys.stdout, __name__)
