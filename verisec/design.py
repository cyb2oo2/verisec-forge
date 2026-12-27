"""Researcher-coded interfaces, evidence spans and test domains. No revisions here."""
from datetime import datetime, timedelta
from random import Random

# Each card carries a base file slot and a closed interval of source lines.
# An anchor is an observed old assertion, possibly projected into the adapter.
# Slots are resolved against the source manifest. No inferred output for missing assertions.
CASES = {
    "cursor": (
        "position_from_utf16. Input x is a text line with | marking a valid cursor. "
        "The adapter removes | and passes the UTF-16 offset of this cursor. Output is a Python character offset (int).",
        ["append an astral emoji to the end", "insert ASCII z at the beginning"],
        {"D": (0,58,70,"Convert UTF-16 positions to UTF-32. Non-BMP characters use two UTF-16 units."),
         "A": (1,175,185,"On the line x=\"😋\" the input offsets 3 and 5 give 3 and 4."),
         "C": (0,140,143,"Both endpoints of a range use this conversion independently.")},
        [['x="|😋"',3],['x="😋|"',4]]),
    "calendar": (
        "datetime_to_iso_string. x is an ISO naive datetime string with seconds and optional fractional part. "
        "The argument is the parsed datetime. The return value is a string.",
        ["add 123000 microseconds", "advance one second"],
        {"D": (0,15,18,"Return an ISO 8601 representation of the datetime."),
         "A": (1,11,12,"A datetime at 2022-12-13T01:02:03 gives 2022-12-13T01:02:03Z."),
         "R": (0,7,12,"The companion parser uses a literal trailing Z and a whole-second pattern.")},
        [["2022-12-13T01:02:03","2022-12-13T01:02:03Z"]]),
    "clock": (
        "elapsed_milliseconds(utc_start). x is the signed start time relative to a fixed clock, in milliseconds. "
        "A positive x is in the future. Returns an integer.",
        ["move start 17 ms earlier", "reflect the start about the fixed clock"],
        {}, []),
    "sentence": (
        "A timestamp field x from an attitude sentence, six decimal digits then a decimal point "
        "and a fraction. Return the truth value of ASHRATT.match for that field.",
        ["remove one final zero from the fraction", "change the first digit of the fraction"],
        {"D": (0,31,34,"The class represents a proprietary attitude sentence."),
         "A": (1,16,23,"The parser selects the attitude type for the field 130533.620 and reads 620000 microseconds."),
         "C": (0,20,28,"The caller dispatches to the attitude type on a match when the explicit type is missing.")},
        [["130533.620",True]]),
    "interval": (
        "_freqstr_to_hours. x is a frequency string with a positive integer followed by H (hours) or T (minutes). "
        "Returns a float. Durations below one day.",
        ["express the same interval in minutes", "double the count of hours"],
        {"D": (0,56,60,"Convert a pandas frequency string to a floating point number of hours."),
         "C": (0,63,66,"The caller multiplies sample count by this result to obtain hours of data.")}, []),
    "archive": (
        "lookup. x represents a single long filename table entry decoded as ASCII including its terminator. "
        "The adapter passes bytes at offset zero. Output is a string.",
        ["change final slash and NUL to just NUL", "prefix q to the name"],
        {"A": (2,13,18,"In one Windows fixture, the expected filenames end in .ob."),
         "C": (0,109,115,"The archive iterator uses the lookup result as the path of a long-name entry.")}, []),
    "factor": (
        "Lexicon.factor. x is an even positive integer in a field. The multiplier is 0.5. Returns a number.",
        ["double the field", "add 2 to the field"],
        {"D": (0,36,39,"This rule multiplies the field value by the given factor."),
         "A": (1,51,61,"Both a direct field and a nested one with value 100 satisfy result == 50.")},
        [[100,50]]),
    "angle": (
        "true_azimuth of a building surface. x is a list of degrees [building north, zone relative north, "
        "surface azimuth]. Each component is in [0,360). Return is numeric.",
        ["increase building north by 20 modulo 360", "increase zone direction by 30 modulo 360"],
        {"D": (2,134,135,"The requested quantity is the true azimuth of a polygon."),
         "A": (3,109,119,"When building north and surface azimuth are 20 and 0 the answer is 20. For 240 and 180 the answer is 60."),
         "C": (1,60,66,"The original surface helper passes building north and surface azimuth to the geometry function.")},
        [[[20,0,0],20],[[240,0,180],60]]),
    "memory": (
        "slurm_format_bytes_ceil. x is a positive integer number of bytes. Output is a string.",
        ["add one byte", "multiply the bytes by 1024"],
        {"D": (0,115,118,"Byte counts are formatted in binary units K, M, G. Bytes themselves are unsupported."),
         "A": (0,120,129,"Examples give 1 -> 1K, 1234 -> 2K, 12345678 -> 13M, 1234567890 -> 2G, 15000000000 -> 14G."),
         "C": (0,93,93,"The scheduler uses this to specify worker memory.")},
        [[1,"1K"],[1234,"2K"],[12345678,"13M"],[1234567890,"2G"],[15000000000,"14G"]]),
    "epoch": (
        "convert_datetime_type. x is an ISO string for a datetime (whole seconds), converted to a datetime object. "
        "Output is a number.",
        ["add one second", "attach a timezone at +01:00 without changing the wall clock"],
        {"D": (0,81,93,"Date and datetime values become milliseconds measured from the epoch."),
         "A": (1,53,56,"Midnight on 2016-05-11 gives 1462924800000.0 for a naive datetime or date.")},
        [["2016-05-11T00:00:00",1462924800000.0]])
}

def suite(seed):
    """Two independent seed families per project. Each has one base and two followups."""
    r = Random(seed)
    rows = {k: [] for k in CASES}
    for i in range(2):
        def put(k, x, y, z):
            assert x != y and x != z and y != z
            rows[k].append([x,y,z])
        a = "r" * r.randint(1,6) + "😋" * (i+1) + "|"
        put("cursor", a, a+"😋", "z"+a)
        d = datetime(2018+i, r.randint(1,12), r.randint(1,27), 10, r.randint(1,58), 5)
        put("calendar", d.isoformat(), d.replace(microsecond=123000).isoformat(),
            (d+timedelta(seconds=1)).isoformat())
        t = -r.randint(20,10000)
        put("clock", t, t-17, -t)
        a = f"0{i}1933.{r.randint(11,89)}0"
        put("sentence", a, a[:-1], a[:7]+"9"+a[8:])
        h = r.randint(1,5)+5*i
        put("interval", f"{h}H", f"{60*h}T", f"{2*h}H")
        s = f"part{i}_{r.randrange(1000)}.obj"
        put("archive", s+"/\0", s+"\0", "q"+s+"/\0")
        n = 2*r.randint(2,40)+i*100
        put("factor", n, n*2, n+2)
        b, c = r.randrange(360), r.randrange(360)
        put("angle", [b,0,c], [(b+20)%360,0,c], [b,30,c])
        m = r.randint(4,490)+i*500
        put("memory", m, m+1, m*1024)
        put("epoch", d.isoformat(), (d+timedelta(seconds=1)).isoformat(), d.isoformat()+"+01:00")
    return rows
