"""Pre-outcome source coding. Each AND term is a list of interchangeable six-line records.
Rules are input-specific necessary conditions, evaluated only on the sealed query.
"""
from itertools import combinations,product
import re
from common import read,require,sha
from archive import CASES


def rule(tier,claim,*groups):
    return dict(tier=tier,claim=claim,needs=[g.split() for g in groups])


RULES={
"color-convert":rule("weak","HCG conversion returns three channels. These materials do not specify the hue computation in this sector.",
    "test/basic.js@10"),
"color-string":rule("inferred","Treat a numeric alpha as a literal channel, including zero. Requires extending fractional examples to the endpoint and interpreting transparency as zero.",
    "test/basic.js@3 README.md@2","test/basic.js@2"),
"d3-array":rule("weak","A count is an integer between zero and input length. Treatment of numeric-looking strings versus non-numeric text is underdetermined by these count examples.",
    "README.md@69 test/count-test.js@1 test/count-test.js@2"),
"d3-format":rule("direct","The exponent formatter may trim insignificant zeros but must preserve this two-significant-digit value. The exponent is significant.",
    "README.md@23 test/format-trim-test.js@4","README.md@25 test/format-trim-test.js@5"),
"dedent":rule("weak","Result is text. Handling of a literal backslash-x escape is not specified by tagged interpolation or the newline example.",
    "src/dedent.test.ts@46 README.md@25"),
"to-no-case":rule("direct","The junk test explicitly calls for removing casing while preserving characters. The example differs only in input case.",
    "test/index.js@14 Readme.md@4"),
"slugify":rule("direct","Replace each single space by the supplied literal string. The typed option accepts a string, including an empty string. Assumes defaults apply only when omitted.",
    "README.md@4 slugify.js@7 test/slugify.js@8","slugify.d.ts@3"),
"decamelize":rule("direct","An ordinary camel-case split uses the provided separator string. Treat it literally, including dollar signs.",
    "readme.md@1 readme.md@4 package.json@1 index.d.ts@7 test.js@5",
    "readme.md@9 index.d.ts@1 readme.md@8 index.d.ts@3"),
"humanize-string":rule("weak","Result is text. The Unicode pairs are one-to-one. They do not settle full versus single-code-point capitalization for sharp s.",
    "test.js@12 readme.md@1"),
"indent-string":rule("direct","The CRLF example defines one separator. Including empty lines adds no new line in this string. Preserve the line separator and indent both nonempty lines.",
    "test.js@16","test.js@18 readme.md@10 index.d.ts@2"),
"pretty-ms":rule("direct","Colon output has a minutes field and two second digits with zero decimal places. This syntax alone does not specify rounding.",
    "readme.md@22 index.d.ts@11 test.js@41","test.js@42 test.js@43"),
"ms":rule("inferred","Assume an hour has a fixed millisecond scale for all signed decimal quantities. Extrapolating from examples is an additional premise.",
    "tests.js@13 readme.md@4","readme.md@3 tests.js@11"),
"bytes.js":rule("weak","The type is an integer or null. The accepted radix of strings with no byte suffix is unspecified.",
    "Readme.md@10")
}


def holds(k,y):
    # Only on the committed inputs. No outcome-dependent cases.
    if k=="color-convert":return type(y) is list and len(y)==3
    if k=="color-string":return y==[200,20,233,0]
    if k=="d3-array":return type(y) is int and 0<=y<=3
    if k=="d3-format":
        return (isinstance(y,str) and bool(re.fullmatch(r"\d(?:\.\d+)?[eE][+-]?\d+",y))
                and float(y)==42000000000)
    if k in ("dedent","humanize-string"):return type(y) is str
    if k=="to-no-case":return y=="rAnDom -junk$__loL!".lower()
    if k=="slugify":return y=="foo bar baz".replace(" ","")
    if k=="decamelize":return y=="$&".join(["hello","world"])
    if k=="indent-string":return y==" foo\r\n bar"
    if k=="pretty-ms":return type(y) is str and bool(re.fullmatch(r"\d+:\d\d",y))
    if k=="ms":return y==-10.5*3600*1000
    if k=="bytes.js":return type(y) is int or y is None
    raise KeyError(k)


def candidates(k):
    return sorted(set(sum(RULES[k]["needs"],[])))


def supported(k,selected):
    return all(set(selected).intersection(g) for g in RULES[k]["needs"])


def survivors(k,values,selected,tier="extended"):
    active=supported(k,selected) and (tier=="extended" or
        (tier=="explicit" and RULES[k]["tier"]!="inferred"))
    return [i for i,y in enumerate(values) if not active or holds(k,y)]


def certificate(k,values,tier="extended"):
    ids=candidates(k)
    remaining=survivors(k,values,ids,tier)
    minimal=[]
    if len(remaining)==1:
        for size in range(len(ids)+1):
            for combo in combinations(ids,size):
                if survivors(k,values,combo,tier)==remaining:
                    require(all(len(survivors(k,values,combo[:i]+combo[i+1:],tier))>1
                                for i in range(size)),"not minimal")
                    minimal.append(list(combo))
            if minimal:break
    return dict(survivors=remaining,minimum=len(minimal[0]) if minimal else None,witnesses=minimal)
