"""Counterbalance transformation identity on the original slates without touching a frozen file."""
import sys
from core import check
import diagnostic

if __name__=="__main__":
    check("order.lock.json")
    diagnostic.VIEWS=["full"]
    for api,ts,cards,anchors in diagnostic.CASES.values():
        ts.reverse()
    diagnostic.run(sys.argv[1],"order")
