"""Create the offline inspector and numerical appendix deterministically from saved records."""
from common import ROOT,read,encode,require
from tasks import corpus,partition,TAGS,KEYS
from domain import promptset,values,shown
from score import MODES

def percentage(x,n):
    return f"{x}/{n} ({100*x/n:.1f}%)" if n else "—"

def source(p):
    return "https://pypi.org/project/"+p["distribution"]+"/"+p["version"]+"/"

def tables():
    main=read("results.json")
    domain=read("domain_results.json")
    out=["# verisec · 契约干预实验数据附录","",
        "[中文报告](README.md) · [英文概览](ENGLISH.md) · [事前方案](PLAN.md) · [离线回放](explore.html) · [复现](REPRODUCE.md)","",
        "计分以项目为独立单位。每个项目有两个目标变换，每个目标对应四种契约、两种显示顺序。严格通过要求八个判断全部正确。八个确认项目没有参与选模型、选阈值或提示词调整。","","## 主实验","","direct 为直接判断，compose 用模型单独读出的观测和两条约束组合判断，oracle_output 和 oracle_scope 分别替换为已知正确的输出关系和适用规则。grammar 是读取明文记录的模板解析器，first 是始终猜第一项不变并使用正确作用域的策略，refuse 始终按信息不足拒绝。","","|分组|模型|路线|全组正确|确定两题两序|拒判理由两题两序|逐题准确|顺序一致|漏检|误报|含糊时断言|明确时拒判|","|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for g in ("main","confirmation","all"):
        for m,v in main.items():
            for mode in MODES:
                if m!="Q7" and mode in ("first","refuse","grammar"):
                    continue
                r=v[g][mode]
                n,f=r["n"],r["focus"]
                fields=[(r["complete"],f),(r["determinate_pair"],f),(r["abstain_pair"],f),
                     (r["correct"],n),(r["stable"],n//2),(r["miss"],n//4),(r["false_alarm"],n//4),
                     (r["on_ambiguous_commit"],n//2),(r["on_clear_abstain"],n//2)]
                out.append(f"|{g}|{m}|{mode}|"+"|".join(percentage(*p) for p in fields)+"|")
    out+=["","## 证据分解与可见性","","证据完整要求每个目标的全部八次观测和来源判断都正确。联合通过再要求直接判断正确。可见性各列只对有明确结论的题计分。前三列采用四选一，单条规则采用二选一，不能直接比较猜测水平。","","|组|模型|输出比较|单一来源|证据完整|联合通过|代码和输出|仅代码与输入|仅输入与函数名|单条规则|承诺判断错误|","|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for g in ("main","confirmation","all"):
        for m,v in main.items():
            a=v[g]
            d=a["direct"]
            f=d["focus"]
            c=a["components"]
            fields=[(c["observation"],f*2),(c["source_correct"],c["source_n"]),(d["proof"],f),(d["joint"],f)]
            fields.extend((a["visibility"][name]["correct"],4*f) for name in ("direct","code","blind","simple"))
            fields.append((d["selective_errors"],d["commits"]))
            out.append(f"|{g}|{m}|"+"|".join(percentage(*p) for p in fields)+"|")
    out+=["","## 领域契约与具体预期值","","每个项目一个实际调用。直接判断可见原返回值，预期值选择看不到原返回值。全组通过要求四种情形在两种来源顺序下都答对。单条规则不含干扰条款，只有两个候选值。","","|组|模型|直接全组|预期全组|二者全组|确定两题二者全对|仅单一规则选值|直接判断准确|预期选择准确|含糊时断言|","|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for g in ("main","confirmation","all"):
        for m,v in domain.items():
            a=v[g]
            n=a["n"]
            fields=[(a["verdict"]["complete"],n),(a["value"]["complete"],n),(a["joint"],n),
               (a["joint_clear"],n),(a["plain_correct"],2*n),(a["verdict"]["correct"],8*n),
               (a["value"]["correct"],8*n),(a["verdict"]["unsafe"],4*n)]
            out.append(f"|{g}|{m}|"+"|".join(percentage(*p) for p in fields)+"|")
    out+=["","## 决策混淆矩阵","","行是真实情形，列是直接预测。各项目内重复观测相关。","","|实验|模型|实际|符合|违反|信息不足|证据冲突|","|---|---|---|---:|---:|---:|---:|"]
    for title,data,view in (("主实验",main,"direct"),("分步",main,"compose"),("领域",domain,"verdict"),("预期值",domain,"value")):
        for m,v in data.items():
            for name,row in zip(["符合","违反","不足","冲突"],v["all"][view]["matrix"]):
                out.append(f"|{title}|{m}|{name}|"+"|".join(map(str,row))+"|")
    out+=["","## 推理计量","","秒数为各批次同步计时，另列加载，不含下载、分词和准备。分步路线只对唯一问题计费，重复使用同一个子答案。","","|实验|模型|视图|输入 token|填充后|选项位置|秒|","|---|---|---|---:|---:|---:|---:|"]
    for t,data in [("主实验",main),("领域",domain)]:
        for m,v in data.items():
            out.append(f"|{t}|{m}|加载|—|—|—|{v['cost']['load_s']:.3f}|")
            for name,c in v["cost"]["views"].items():
                out.append(f"|{t}|{m}|{name}|{c['tokens']}|{c['padded']}|{c['positions']}|{c['seconds']:.3f}|")
    out+=["","## 取样与归属","","源码、函数和原始说明归上游项目作者所有。干预契约和对照为本研究构造。每个软件包的文件地址、版本、函数行号和哈希见 [projects.json](projects.json)。","","|分组|上游发布版|函数|行为概述|","|---|---|---|---|"]
    projects=read("projects.json")
    for g,names in partition().items():
        for k in names:
            p=projects[k]
            out.append(f"|{g}|[{k} {p['version']}]({source(p)})|`{p['target']}`|{p['description']}|")
    return "\n".join(out)+"\n"

def viewer():
    questions=corpus({k:"__CODE__" for k in read("projects.json")})
    supp=promptset()
    main=read("traces.json")
    domain=read("domain_traces.json")
    data={}
    for g,names in partition().items():
        for k in names:
            p=read("projects.json")[k]
            invocation,y,alt=values(k)
            record=dict(k=k,group=g,call=invocation,y=shown(y),alt=shown(alt),url=source(p),desc=p["description"],arms={})
            for f in ["domain",*TAGS]:
                cards=[]
                for order in (0,1):
                    for truth in KEYS:
                        if f=="domain":
                            txt=supp[f"{k}/task/{order}/verdict/{truth}"][0].split("Recorded return: ",1)[1].split("\n",1)[1].rsplit("\n",1)[0]
                            models={m:next(a for a in v[k]["answers"] if a["order"]==order and a["expected"]==truth) for m,v in domain.items()}
                            panel=invocation+" → "+shown(y)
                        else:
                            def select(rows):
                                return next(a for a in rows if a["case"]==k and a["focus"]==f and a["order"]==order and a["expected"]==truth)
                            models={m:select(rows) for m,rows in main.items()}
                            condition=models["Q7"]["cond"]
                            text=questions[f"{k}/{f}/{order}/full/{condition}"][0]
                            panel=text.split("baseline input.\n",1)[1].split("Both sources")[0].strip()
                            txt=text.split("abstain for conflict.\n",1)[1].split("\nEvaluate ONLY")[0]
                        cards.append(dict(panel=panel,text=txt,models=models))
                record["arms"][f]=cards
            data[k]=record
    html=(ROOT/"viewer.html.in").read_text(encoding="utf-8")
    return html.replace("STUDY_DATA",encode(data).decode().replace("<","\\u003c"))

if __name__=="__main__":
    import sys
    for name,v in (("TABLES.md",tables()),("explore.html",viewer())):
        if "--check" in sys.argv:
            require((ROOT/name).read_bytes()==v.encode(),name)
        else:
            (ROOT/name).write_bytes(v.encode())
