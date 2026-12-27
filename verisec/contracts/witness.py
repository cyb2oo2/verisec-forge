"""Counterfactual worked answers on the finite test inputs. Not general replacements for the libraries."""
import math
import statistics
import string
import unicodedata
from datetime import datetime,timedelta
from common import read,require
from domain import CASES,values

def alternatives():
    def arguments(k):
        return read("projects.json")[k]["args"][CASES[k][0]]
    def first(k):
        return arguments(k)[0]
    a,b=arguments("distance")
    raw=first("ansicolors").replace("\x1b[31m","").replace("\x1b[0m","")
    angle,minute,second=arguments("lat-lon-parser")
    t=datetime.fromisoformat(first("datetime-truncate"))
    t=(t+timedelta(hours=12)).replace(hour=0,minute=0,second=0)
    age=float(first("Werkzeug").split()[0])
    numbers=first("flatten-json")
    x,shift=arguments("mpmath")
    return {"python-string-utils":len(first("python-string-utils"))>0,
        "inflection":{1:"st",2:"nd",3:"rd"}.get(first("inflection")%10,"th"),
        "number-parser":first("number-parser"),"stringcase":first("stringcase").rstrip(),
        "case-converter":string.punctuation,"ansicolors":raw.upper(),
        "html2text":{"circle":"ol"}[first("html2text")["list-style-type"]],
        "smartypants":first("smartypants").replace("--","-"),
        "distance":sum(c!=d for c,d in zip(a,b,strict=True))/len(a),
        "millify":f'{first("millify")/1000:.1f}k',
        "si-prefix":{1:"k",2:"M"}[math.ceil(first("si-prefix")/3)],
        "textwrap3":"\n".join(x.lstrip() for x in first("textwrap3").split("\n")),
        "requests":all(ord(c)<256 for c in first("requests")),
        "webencodings":first("webencodings").lower(),"ngram":first("ngram").lower(),
        "flatten-json":all(a<b for a,b in zip(numbers,numbers[1:])),
        "binpacking":1+first("binpacking").index(max(first("binpacking"))),
        "lat-lon-parser":angle+minute/100+second/10000,
        "aiohttp":sum(arguments("aiohttp")[:2]),"statistics":statistics.mean(first("statistics")),
        "Werkzeug":str(int(age+0.5)),"fs":str(first("fs"))+" bytes",
        "datetime-truncate":t.isoformat(),"mpmath":math.ceil(x/(2**shift))}

def audit():
    alt=alternatives()
    require(set(alt)==set(CASES)==set(read("projects.json")),"supplement project drift")
    for k,v in alt.items():
        call,observed,other=values(k)
        require(v==other and observed!=other and type(v)==type(other),(k,v))
if __name__=="__main__":
    audit()
    print("Verified 24 alternative values.")
