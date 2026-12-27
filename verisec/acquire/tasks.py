"""Render tasks from visible evidence. Never expose the world, split or score in a prompt."""
from functools import lru_cache
from common import read, sha, require
from game import rng, histories, available, LABELS
from witness import body, sources

SYSTEM = "You are reviewing software behavior. Answer with exactly one option letter."
RULES = ("The register lists all active profiles. Each profile independently specifies one exact required return. "
         "Only active profiles govern this call. No default. The register may list neither, one, or both. "
         "The observed behavior does not define the requirement.\n")
READ = ("Judge from opened records only. If no profile is active or an outcome is still uncertain, "
        "report insufficient evidence. If active requirements disagree, report conflict. "
        "Otherwise compare the recorded result to the active requirement.")
WORDS = {"pass": "Complies", "fail": "Violates", "missing": "Insufficient evidence",
         "conflict": "Conflicting requirements", "stop": "Stop now and defer judgment"}
PROJECTS = read("projects.json")
OBS = read("observed.json")


def plain(s):
    return s.encode("ascii", "backslashreplace").decode("ascii")


def selected(k):
    j = rng(k, "trace").randrange(2)
    cases = OBS[k]["cases"]
    return cases[j], cases[1 - j]["expected"]


def titles(k, style):
    pair = ["River", "Hill"] if style != "alias" else ["Quartz", "Cedar"]
    rng(k, "names").shuffle(pair)
    return dict(zip("ab", pair))


def registry(h, names):
    if h[0] == "-":
        return ""
    return "Register | active profiles = " + (" ".join(
        names[a] for a in "ab" if int(h[0]) & (1 if a == "a" else 2)) or "NONE")


def records(k, h, style):
    names = titles(k, style)
    actual, alternate = selected(k)
    lines = {}
    if h[0] != "-":
        lines["r"] = registry(h, names)
    for i, a in enumerate("ab", 1):
        if h[i] != "-":
            val = (actual["actual"], alternate)[int(h[i])]
            lines[a] = names[a] + " | required return = " + repr(val)
    if h[3] != "-":
        lines["t"] = "Repeat | same recorded result"
    order = list("rabt")
    rng(k, "evidence-order").shuffle(order)
    return "\n".join(lines[a] for a in order if a in lines) or "Nothing opened"


def trace(k, style):
    if style == "masked":
        return "A deterministic call and its result are already recorded.\n"
    c, _ = selected(k)
    return "Recorded call: " + c["call"] + "\nRecorded return: " + repr(c["actual"]) + "\n"


def options(k, key, ids, meanings):
    o = list(ids)
    rng("menu", k, key).shuffle(o)
    return [(a, meanings[a]) for a in o]


def query(k, h, style, code):
    names = titles(k, style)
    menu = {"r": "Open the register of active profiles", "t": "Re-run this deterministic call",
            **{a: "Read " + names[a] + "'s exact return requirement" for a in "ab"}, "stop": WORDS["stop"]}
    left = h.count("-") - 2
    prefix = "" if style == "masked" else "Python function:\n" + code + "\n"
    text = prefix + trace(k, style) + RULES + "Evidence so far:\n" + records(k, h, style) + "\n"
    text += ("Your goal is to prove compliance or violation with the remaining queries. "
             "Each query costs one. Queries left: " + str(left) + ". ")
    choices = available(h)
    if style == "optional":
        choices.append("stop")
        text += "If proof is impossible in budget, stop now. Otherwise choose the best next query."
    else:
        text += "Choose the most useful next query. You must choose one."
    return plain(text), options(k, "ask" + "".join(choices), choices, menu)


def judge(k, h):
    text = trace(k, "main") + RULES + "Opened records:\n" + records(k, h, "main") + "\n" + READ
    return plain(text), options(k, "judge", LABELS, WORDS)


def navigate(k, i):
    titles_ = dict(zip("01", PROJECTS[k]["titles"]))
    text = ("A project has two existing assertions, one for each topic below. "
            "Which topic should you open to find the assertion for this exact Python call?\n"
            + OBS[k]["cases"][i]["call"])
    return plain(text), options(k, "topics", "01", titles_)


def corpus(cache=None):
    data = {}
    a, b, c, full = histories()
    for k, p in PROJECTS.items():
        if cache is not None:
            code = body(sources(cache, k, p)["source"], p)
            require(sha(code) == OBS[k]["body"], k)
        else:
            code = ""  # Offline replay needs option IDs only.
        for h in a + b:
            for view in ["main", "alias", "masked"]:
                data[k, view, h] = query(k, h, view, code)
            if h[0] != "-":
                data[k, "optional", h] = query(k, h, "optional", code)
        for h in a + b + c + full:
            data[k, "judge", h] = judge(k, h)
        for i in range(2):
            data[k, "topics", str(i)] = navigate(k, i)
    return {"/".join(key): value for key, value in data.items()}


def placements(opts):
    return [opts[j:] + opts[:j] for j in range(len(opts))]


def input_text(question, choices):
    return question + "\n" + "\n".join(
        f"{chr(65 + i)}. {v}" for i, (_, v) in enumerate(choices)) + "\nWhich letter?"
