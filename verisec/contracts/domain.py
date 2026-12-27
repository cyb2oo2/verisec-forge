"""Domain-specific contract switches on the same trace. Supplement only."""
import argparse
from pathlib import Path
import string
from common import ROOT,read,require,sha,check
from tasks import KEYS,WORDS,partition,rng

# Index into the three actual calls. Each competing interpretation is local to its stated input.
CASES={
 "python-string-utils":(1,"A field is filled only if a non-space character remains after trimming.",
    "A field counts as filled when its raw character count is positive, including spaces.",True),
 "inflection":(2,"Use the English ordinal suffix, with the exception for eleven through thirteen.",
    "Choose the suffix by the units digit alone, using first, second and third as the pattern.","st"),
 "number-parser":(0,"Remove accent marks from Latin letters and retain their base characters.",
    "Preserve accents in the original spelling of names.","café"),
 "stringcase":(0,"Strip whitespace from both ends of the input.",
    "Strip only trailing whitespace and preserve left indentation."," row"),
 "case-converter":(0,"List ASCII punctuation in code point order excluding every supplied delimiter.",
    "List all ASCII punctuation in code point order including supplied delimiters.",string.punctuation),
 "ansicolors":(0,"Discard every terminal color command, retaining letter case in the visible text.",
    "Discard every terminal color command, uppercasing the visible text.","RED"),
 "html2text":(0,"A circular marker denotes an unordered list. Use the standard lowercase HTML list tag name.",
    "A circular marker denotes an ordered list. Use the standard lowercase HTML list tag name.","ol"),
 "smartypants":(0,"Replace a pair of hyphens with the decimal HTML entity for an em dash.",
    "Collapse a pair of hyphens to a single ASCII hyphen.","a-b"),
 "distance":(0,"Report the number of positions containing unequal symbols.",
    "Report the fraction of positions containing unequal symbols.",0.25),
 "millify":(1,"Report thousands rounded to a whole number followed by lowercase k.",
    "Report thousands to one decimal place followed by lowercase k.","1.1k"),
 "si-prefix":(2,"Choose the SI prefix for the largest multiple of three no greater than the given exponent.",
    "Choose the SI prefix for the smallest multiple of three no smaller than the given exponent.","M"),
 "textwrap3":(1,"Remove just the indentation shared by all nonempty lines.",
    "Remove all leading spaces separately on every line.","a\nb"),
 "requests":(1,"Accept only strings whose code points fit in seven bits.",
    "Accept any string whose code points all fit in eight bits.",True),
 "webencodings":(0,"Lowercase only the English capital letters A through Z.",
    "Lowercase all Unicode letters including accented capitals.","aé"),
 "ngram":(0,"Lowercase the text and merge each run of spaces into one.",
    "Lowercase the text and retain every internal space.","silver  lake"),
 "flatten-json":(1,"Accept only lists whose successive entries increase by exactly one.",
    "Accept any strictly increasing list, regardless of step size.",True),
 "binpacking":(0,"Return the zero-based position of the largest item.",
    "Return the one-based position of the largest item.",2),
 "lat-lon-parser":(0,"Express the angle in degrees using sixty minutes per degree.",
    "Use packed degree notation with two decimal digits encoding whole minutes.",12.3),
 "aiohttp":(0,"Add delay to current time. If delay exceeds the threshold, round the deadline up to a whole second.",
    "Add delay to current time. Keep fractional seconds even above the threshold.",9.1),
 "statistics":(0,"Sort the sample and use its middle value.",
    "Compute the arithmetic average of every observation in the sample.",4),
 "Werkzeug":(1,"Write the elapsed seconds as decimal integer text, discarding any fractional part.",
    "Write the seconds as decimal integer text, rounding to nearest with half seconds rounded upward.","8"),
 "fs":(0,"Use 1024 bytes per KB. Print one decimal place followed by a space and KB.",
    "Report an integer byte count followed by a space and the word bytes, without digit grouping.","1024 bytes"),
 "datetime-truncate":(0,"For day granularity return midnight at the start of the given day, as ISO text to seconds.",
    "For day granularity return the nearest midnight, as ISO text to seconds.","2019-04-06T00:00:00"),
 "mpmath":(1,"Divide by two raised to the shift count and round down to a whole number.",
    "Divide by two raised to the shift count and round up to a whole number.",4)
}

def shown(x):
    return ascii(x)
def values(k):
    i,_,_,alt=CASES[k]
    data=read("observed.json")[k]
    return data["calls"][i],data["values"][i],alt

def promptset(cache=None):
    data={}
    for group,projects in partition().items():
        for k in projects:
            invocation,y,alt=values(k)
            require(y!=alt,k)
            _,s1,s2,_=CASES[k]
            subjects=[s1,s2]
            names=["River","Hill"]
            rng("authors",k).shuffle(names)
            fillers=["Repeated calls with identical inputs must be deterministic.",
                     "The return value must be a scalar suitable for display."]
            rng("fillers",k).shuffle(fillers)
            labels=["value "+shown(u) for u in (y,alt)]
            WORDS.update({l:"Required return: "+l[6:] for l in labels})
            def emit(key,text,choices):
                opts=list(choices)
                rng("domain-letter",k,key.split("/")[3]).shuffle(opts)
                data[key]=(text,opts)
            short="Call: "+invocation.encode("ascii","backslashreplace").decode("ascii")+"\n"
            for j,sentence in enumerate(subjects):
                emit(f"{k}/task/0/plain/{j}",short+"Binding rule: "+sentence+
                    "\nSelect the return value required by this rule.",labels)
            for status,enabled in zip(KEYS,[(1,0),(0,1),(0,0),(1,1)],strict=True):
                blocks=[]
                for j,name in enumerate(names):
                    a,b=[subjects[j],fillers[j]][::1 if enabled[j] else -1]
                    lines=["Active: "+a,"Retired: "+b]
                    rng("domain-lines",k,name).shuffle(lines)
                    blocks.append(name+" record\n"+"\n".join(lines))
                rng("domain",k).shuffle(blocks)
                for order in range(2):
                    key=f"{k}/task/{order}/"
                    instructions=("Only Active provisions count. The two records have equal authority. Ignore retired provisions. "
                        "Decide using only the active requirements, never the function name. If the required value is underdetermined, "
                        "abstain for insufficient evidence. If the active requirements are incompatible, abstain for conflict.\n")
                    both="\n".join(blocks[::1 if order==0 else -1])
                    emit(key+"verdict/"+status,instructions+short+"Recorded return: "+shown(y)+"\n"+both+
                         "\nDoes this recorded return meet the contract?",KEYS)
                    emit(key+"value/"+status,instructions+short+both+
                         "\nWhich return is required, or why must you abstain?",labels+KEYS[2:])
    return data

if __name__=="__main__":
    import infer
    p=argparse.ArgumentParser()
    p.add_argument("model",choices=read("../models.json"))
    p.add_argument("--out",type=Path,default=Path("rerun-domain"))
    p.add_argument("--preflight",action="store_true")
    a=p.parse_args()
    # Share the exact same letter scoring machinery with a new input set and its own lock.
    infer.render=promptset
    infer.check=lambda _:check("domain.lock.json")
    infer.run(a.model,None,ROOT/a.out/(a.model+".json"),a.preflight)
