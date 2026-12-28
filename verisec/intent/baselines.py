"""Evidence-only retrieval, automatic induction and a separately charged expert baseline."""
import calendar
from collections import Counter
import datetime as dt
import json
import math
import re
from common import read, sha
from predicate import check_contract

ANCHORS = read("anchors.json")


def tokens(x):
    s = json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",",":")).lower()
    return Counter(re.findall(r"\w+|[^\w\s]", s) + ["~"+s[j:j+3] for j in range(len(s)-2)])


def retrieval(k, args, r):
    """Nearest old example by TF-IDF over the serialized arguments. No unseen answers in ranking."""
    examples = ANCHORS.get(k, [])
    if not examples:
        return "defer"
    corpus = [tokens(a) for a, _ in examples]
    freq = Counter(t for row in corpus for t in row)

    def vector(terms):
        return {t: n*(1+math.log((len(corpus)+1)/(freq[t]+1))) for t,n in terms.items()}

    def size(v):
        return math.sqrt(math.fsum(z*z for z in v.values()))

    q = vector(tokens(args))
    sims = []
    for row in corpus:
        v = vector(row)
        sims.append(math.fsum(n*q.get(t, 0) for t,n in v.items())/(size(v)*size(q)))
    if max(sims) < .15:
        return "outside"
    expected = examples[sims.index(max(sims))][1]
    return result(equal(r, expected))


def equal(x, y):
    if type(x) in (int, float) and type(y) in (int, float):
        return math.isclose(x, y, abs_tol=1e-9, rel_tol=1e-9)
    return sha(x) == sha(y)


def result(ok):
    return "pass" if ok else "alarm"


def kind(v):
    return "number" if type(v) in (int, float) else type(v).__name__


def shape(s):
    return re.sub(r"\d+", "#", s)


def induction(k, args, r):
    rows = ANCHORS.get(k, [])
    if not rows:
        return "defer"
    for inputs, expected in rows:
        if sha(args) == sha(inputs):
            return result(equal(r, expected))
    outputs = [v for _, v in rows]
    kinds = set(map(kind, outputs))
    if len(kinds) == 1 and kind(r) not in kinds:
        return "alarm"
    if len(kinds) != 1:
        return "defer"
    if len(rows) >= 2:
        if isinstance(r, str):
            if len(set(map(shape, outputs))) == 1 and shape(r) != shape(outputs[0]):
                return "alarm"
            if all(outputs) and not r:
                return "alarm"
        if isinstance(r, (list, str)) and all(len(x) == len(outputs[0]) for x in outputs):
            if len(r) != len(outputs[0]):
                return "alarm"
        if kind(r) == "number" and all(x >= 0 for x in outputs) and r < 0:
            return "alarm"
    return "pass"


# Authored from base-only evidence before inspecting model responses or future material.
# These are hypotheses with human prior knowledge, reported separately from automatic rules.
EXPERT = {
    "darker":"D T", "fuzzyfinder":"D T", "srt":"D", "vpip":"T", "falcon":"D T",
    "pypistats":"D T", "eliottree":"T", "magma":"C T", "babel":"D T",
    "reana-client":"D T", "pelita":"D T", "rac_aspace":"D T", "holoviews":"D C",
    "nbgrader":"D", "ruterstop":"D T", "telegram.ongabot":"D T", "asv":"D T",
    "simulators":"D T", "conformity":"D", "frictionless-py":"D", "func_adl":"D",
    "python-json-config":"D T", "locust":"D", "mf2py":"D", "striprtf":"D T",
    "numbers-2-rus":"T M", "cyrillic-transliteration":"D T"
}


def expected(k, a, r):
    x = a[0]
    if k == "darker":
        affected = set()
        for tag, _, _, left, right in x:
            if tag != "equal":
                affected.update(range(max(1, left+1-a[1]), min(x[-1][4], right+a[1])+1))
        return r == sorted(affected)
    if k == "fuzzyfinder":
        def matches(s):
            it = iter(s.casefold())
            return all(c in it for c in x.casefold())
        return isinstance(r, list) and Counter(r) == Counter(item for item in a[1] if matches(item))
    if k == "srt" and re.fullmatch(r"\d\d+:\d\d:\d\d,\d{3}", x):
        h, m, s, ms = map(int, re.split("[:,]", x))
        return equal(r, 3600*h+60*m+s+ms/1000)
    if k == "vpip" and all(re.fullmatch(r"\d+(?:\.\d+){2}", s) for s in a):
        v, u = [list(map(int, s.split("."))) for s in a]
        return r is (v[0] == u[0] and (v[0] != 0 or v[1] == u[1]))
    if k == "falcon":
        if not x:
            return r == ""
        if set("&#").intersection(str(x)):
            return None
        if not isinstance(r, str) or not r.startswith("?"):
            return False
        def value(v):
            if isinstance(v, list):
                return ",".join(map(str, v))
            return str(v).lower() if type(v) is bool else str(v)
        return sorted(r[1:].split("&")) == sorted(name+"="+value(v) for name,v in x.items())
    if k == "pypistats" and re.fullmatch(r"\d{4}-\d{2}", x):
        y, m = map(int, x.split("-"))
        return r == [x+"-01", x+f"-{calendar.monthrange(y,m)[1]:02}"]
    if k == "eliottree":
        return r == (x if type(x) is str else repr(x))
    if k == "magma" and type(x) is int and a[1] > 0 and 0 <= x < 2**min(a[1], 64):
        return isinstance(r, list) and len(r) == a[1] and set(r) <= {0, 1}
    if k == "babel" and a[1] == "en_US":
        for fmt in ("%H:%M:%S","%H:%M","%I:%M %p","%I %p","%I:%M:%S %p"):
            try:
                return r == dt.datetime.strptime(x, fmt).time().isoformat()
            except ValueError:
                pass
    if k == "reana-client":
        q = x.get("progress", {})
        start, end = q.get("run_started_at"), q.get("run_finished_at")
        if not start:
            return r is None
        if end:
            d = dt.datetime.fromisoformat(end)-dt.datetime.fromisoformat(start)
            return type(r) in (int,float) and abs(r-d.total_seconds()) <= 1
    if k == "pelita" and x.strip():
        return isinstance(r, list) and all(s.strip() for s in r) and "".join("".join(r).split()) == "".join(x.split())
    if k == "rac_aspace" and all(isinstance(x.get("id_"+str(i)), str) for i in range(4)):
        return r == a[1].join(x["id_"+str(i)] for i in range(4))
    if k == "holoviews" and type(x) in (int, float, bool, str, type(None)):
        return r is False
    if k == "nbgrader" and x:
        d = dt.datetime.fromisoformat(x)
        if d.tzinfo:
            d = d.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return r == d.isoformat()
    if k == "ruterstop":
        seconds = (dt.datetime.fromisoformat(x)-dt.datetime.fromisoformat(a[1])).total_seconds()
        return r == ("   naa" if seconds < 60 else f"{min(99,int(seconds//60)):2} min")
    if k == "telegram.ongabot":
        today = dt.date.fromisoformat(x)
        return r == (today + dt.timedelta(days=(2-today.weekday()) % 7)).isoformat()
    if k == "asv":
        if not isinstance(r, str):
            return False
        if a[2] is None and x != 0:
            return abs(float(r)-x) <= 0.501*10**(math.floor(math.log10(abs(x)))+1-a[1])
    if k == "simulators":
        if type(x) is str:
            d = dt.datetime.fromisoformat(x)
            x = (d-d.replace(hour=0,minute=0,second=0,microsecond=0)).total_seconds()
        return equal(r, x/86400)
    if k == "conformity":
        return r == {key: val for key,val in x.items() if val is not None}
    if k == "frictionless-py" and all(len(row) == len(a[1]) for row in x):
        return len(r) == len(x) and all(len(row) == len(a[1]) and all(
            max(map(len, str(cell).split("\n"))) <= w for cell, w in zip(row,a[1])) for row in r)
    if k == "func_adl" and not any(c in x for c in "'\"\\"):
        return isinstance(r, str) and "#" not in r and r.strip() == "\n".join(l.split("#")[0] for l in x.splitlines()).strip()
    if k == "python-json-config" and re.fullmatch(r"-?\d+(?::-?\d+){3,4}", x):
        parts = list(map(int, x.split(":")))
        if len(parts) == 4 or parts[0] == 0:
            return r == sum(v*s for v,s in zip(reversed(parts), [1,60,3600,86400]))
    if k == "locust" and x and a[1] == sum(x.values()) and 0 < a[2] <= 1:
        # At an exact quantile boundary both adjacent order statistics can be valid.
        return r in x and sum(n for t,n in x.items() if t < r) <= a[1]*a[2] <= sum(n for t,n in x.items() if t <= r)
    if k == "mf2py" and re.fullmatch(r"\d\d?:\d\d\s*[ap]m", x, re.I):
        return r == dt.datetime.strptime(x.replace(" ",""),"%I:%M%p").strftime("%H:%M")
    if k == "striprtf" and x.startswith("{\\rtf"):
        return type(r) is str and not r.startswith("{\\rtf")
    if k == "numbers-2-rus" and type(x) in (int,float) and x >= 1:
        return isinstance(r, str) and "руб" in r
    if k == "cyrillic-transliteration":
        return isinstance(r, str) and [c for c in r if not c.isalpha()] == [c for c in x if not c.isalpha()]
    return None


def expert(k, a, r):
    try:
        v = expected(k, a, r)
        return "outside" if v is None else result(v)
    except (KeyError, ValueError, IndexError, TypeError, AttributeError, ArithmeticError):
        return "error"


def validated(k, rule):
    if rule["status"] != "valid" or rule["source"] == "I":
        return False
    checks = [check_contract(rule, a, r) for a, r in ANCHORS.get(k, [])]
    return "pass" in checks and not ({"error", "alarm"} & set(checks))
