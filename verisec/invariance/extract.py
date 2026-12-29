"""Read-only, pinned source extraction. Keep only local, single-function integer searches."""
import re
from concurrent.futures import ThreadPoolExecutor
import tree_sitter as ts
import tree_sitter_go
from sample import *
from fetch import sources
from archive import git, blobs, directory

LANG = ts.Language(tree_sitter_go.language())
NAME = re.compile(r"(?i)bin|search|cari|find")
EXCLUDE = re.compile(r"(?i)rotat|matrix|tre[e]|password|secur|login|server|client|malware|crack|crypt|hibp|network|vuln|linked|filebased|reverse|descend")
ALLOWED = set("statement_list function_declaration identifier parameter_list parameter_declaration slice_type type_identifier block short_var_declaration expression_list int_literal call_expression argument_list binary_expression unary_expression for_statement for_clause if_statement else return_statement index_expression assignment_statement inc_statement dec_statement expression_statement parenthesized_expression var_declaration var_spec var_spec_list comment break_statement continue_statement".split())


def walk(n):
    yield n
    for v in n.named_children:
        yield from walk(v)


def declarations(raw):
    if len(raw) > 50000:
        return
    text = raw.decode("utf-8-sig", "replace").replace("\r\n", "\n")
    src = text.encode()
    for n in ts.Parser(LANG).parse(src).root_node.named_children:
        if n.type != "function_declaration" or n.has_error:
            continue
        fn = n.child_by_field_name("name").text.decode()
        if not NAME.search(fn) or EXCLUDE.search(fn) or not fn.isascii():
            continue
        sig = n.child_by_field_name("parameters")
        params = [c for c in sig.named_children if c.type == "parameter_declaration"]
        if len(params) != 2 or n.child_by_field_name("result") is None:
            continue
        if n.child_by_field_name("result").text != b"int":
            continue
        pars = [re.fullmatch(r"([a-zA-Z_]\w*)\s+(\[\s*\]\s*)?int", c.text.decode()) for c in params]
        if not all(pars) or sum(x[2] is not None for x in pars) != 1:
            continue
        if set(x[1] for x in pars) & {"_", "len", "int", "uint"}:
            continue
        body = n.child_by_field_name("body")
        nodes = list(walk(n))
        if set(t.type for t in nodes) - ALLOWED:
            continue
        if any(t.type == "call_expression" and t.child_by_field_name("function").text not in
               {b"len", b"int", b"uint"} for t in nodes):
            continue
        if any(t.type == "int_literal" and (not t.text.isdigit() or len(t.text) > 3) for t in nodes):
            continue
        if any(t.type == "type_identifier" and t.text not in (b"int", b"uint", b"bool") for t in nodes):
            continue
        if any(t.type == "identifier" and not t.text.isascii() for t in nodes):
            continue
        if any(t.type == "comment" and (b"go:" in t.text or b"line " in t.text) for t in nodes):
            continue
        # Both programs compile independently. Rename parameters and standardize argument order.
        names = {x[1].encode(): b"items" if x[2] else b"needle" for x in pars}
        if any(t.type == "identifier" and t.text in (b"items", b"needle") and t.text not in names for t in nodes):
            continue
        def strip(rename):
            s = body.text
            for t in reversed(nodes):
                if t.start_byte < body.start_byte:
                    continue
                if t.type == "comment":
                    rep = b" "
                elif rename and t.type == "identifier" and t.text in names:
                    rep = names[t.text]
                else:
                    continue
                s = s[:t.start_byte-body.start_byte] + rep + s[t.end_byte-body.start_byte:]
            return "\n".join(l.strip() for l in s.decode().splitlines() if l.strip())
        view = "func lookup(items []int, needle int) int " + strip(True)
        original = n.text.decode()
        if not 100 <= len(view) <= 950 or not re.search(r"\bfor\b", view):
            continue
        if not re.search(r"/\s*2\b|>>\s*1\b", view):
            continue
        yield dict(fn=fn, line=n.start_point.row+1, fingerprint=sha(re.sub(r"\s+", "", view)),
                   original_hash=sha(original), view_hash=sha(view), reverse=not pars[0][2]), original, view


def inspect(d, r, tip):
    if not tip or EXCLUDE.search(r.split("/")[1]):
        return {}
    folder = directory(d, r)
    names = git("-C", folder, "-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", tip).decode("utf-8","replace")
    names = [s for s in names.splitlines() if re.fullmatch(r"[\w./ -]+\.go", s) and
             not s.endswith("_test.go") and not EXCLUDE.search(s) and "vendor/" not in s]
    def priority(s):
        return (not re.search(r"(?i)binar|二分|lower.?bound|upper.?bound|704|search.?insert", s), not NAME.search(s), s)
    keys = [tip+":"+s for s in sorted(names, key=priority)[:36]]
    found = {}
    for key, raw in blobs(d, r, keys).items():
        for a, original, view in declarations(raw):
            a.update(repo=r, rev=tip, file=key[41:])
            found[sha(a)[:12]] = dict(meta=a, original=original, view=view)
    return found


def candidates(d, tips):
    with ThreadPoolExecutor(6) as pool:
        sets = list(pool.map(lambda r: inspect(d, r, tips[r]), sorted(tips)))
    return {k: item for part in sets for k, item in part.items()}


if __name__ == "__main__":
    d = Path(sys.argv[1]).resolve()
    tips = {**read(d/"tips.json"), **read(d/"extra.json")}
    require(set(tips) == set(sources()) | set(sources("supplement.txt")), "roster")
    data = candidates(d, tips)
    require(data, "empty roster")
    save(d/"pool.json", data)
    print(len(data), "candidates", len(set(owner(v["meta"]["repo"]) for v in data.values())), "owners")
