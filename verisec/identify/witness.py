"""Offline evidence and rival checker for the fixed inputs. No model inference."""
from common import read,check,require,sha
from archive import CASES
from theory import candidates,certificate,survivors,RULES
from replay import summarize
from calibration import contract,statement,holds
from tasks import query
import argparse
import json


def decision(k,selected=None,tier="explicit"):
    trace=read("executions.json")[k]
    flag=summarize(trace)
    p=CASES[k]
    detail=dict(call=query(k),eligibility=flag,prior=p['base'],revision=p['change'])
    if not flag["eligible"]:
        return dict(**detail,conclusion="unverified or not different")
    values=read("pairs.json")[k]
    selected=candidates(k) if selected is None else selected
    require(all(x in read("catalog.json")[k] for x in selected),k)
    proof=certificate(k,values,tier)
    selected_survivors=survivors(k,values,selected,tier)
    identities=["before" if sha(y)==sha(trace["before"]["returned"]["value"]) else "after" for y in values]
    separator,gold=contract(k,values)
    return dict(**detail,rule=RULES[k],tier=tier,queried=selected,
                full_minimum=proof["minimum"],all_minimal_sets=proof["witnesses"],
                selected_survivors=[dict(implementation=identities[i],value=values[i]) for i in selected_survivors],
                hypothetical_discriminator=statement(separator),
                predicate_by_revision={identities[i]:holds(separator,y) for i,y in enumerate(values)})


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("case",choices=CASES)
    p.add_argument("--tier",choices=["tests","explicit","extended"],default="explicit")
    p.add_argument("--only",nargs="*")
    args=p.parse_args()
    check("release.lock.json")
    print(json.dumps(decision(args.case,args.only,args.tier),indent=2,ensure_ascii=True))
