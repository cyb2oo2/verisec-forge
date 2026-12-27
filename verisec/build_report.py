"""Render the offline audit tables and project viewer from the frozen data."""
from core import read,ROOT,raw
from design import CASES
from score import SILENT,DIRECT,pair
from diagnostic import open_text
from html import escape

def render():
    r=read("results.json")
    obs=read("observations.json")
    d=read("decisions.json")
    h=read("sensitivity.json")
    src=read("origins.json")["projects"]
    spans=read("source_audit.json")["spans"]
    cpu=read("cpu_ns.json")
    lines=["# verisec · 全量结果","","[研究结论](README.md) · [离线回放](explore.html) · [复核方法](REPRODUCE.md)","",
        "每行对应同一批 10 个项目、20 个版本、120 次函数调用。每个版本都有六次预算。生成判据只用变更前信息，两版复用同一份判据。随机策略按项目穷举取期望。","","## 项目和证据","","|项目与历史变更|组件|历史版本正常返回或异常|修复版|证据行号|","|---|---|---|---|---|"]
    def cell(obj):
        return escape(str(obj)).replace("|","&#124;").replace("\0","\\0")
    def outcome(a):
        return cell(a.get("exception",repr(a.get("v"))))
    display={}
    for k,(api,ts,cards,_) in CASES.items():
        s=src[k]
        a=obs["audit"][k]
        href="https://github.com/"+s["repo"]+"/pull/"+s["instance"].rsplit("-",1)[1]
        refs={v["card"]:v["link"] for v in spans if v["case"]==k}
        links=" · ".join(f"[{c}]({url})" for c,url in refs.items()) or "无"
        lines.append(f"|[{s['repo']}]({href})|{k}|{outcome(a['base'])}|{outcome(a['fixed'])}|{links}|")
        display[k]=dict(repo=s["repo"],api=api,ts=ts,cards=[(c,cards[c][-1],url) for c,url in refs.items()],
                        scope="直接对照" if k in DIRECT else "组件或扩展" if k in SILENT else "异常对照")
    lines+=["","上表展示作者目标或组件投影。模型的实际计分输入见 [执行记录](observations.json)，其中 2 项投影和 1 项接口扩展单列。D 表示文档，A 表示旧断言或例子，C 表示调用方，R 表示对应解析器。","","## 所有方法","","main 为事前开放生成，menu 为补充的合法选项比较，expr 为提供函数开头后的断言补全。Q7、Q1、DS 分别表示 Qwen 7B、Qwen 1.5B 和 DeepSeek 1.3B。full、api、swap 分别提供真实、缺失和错配的旧证据。model 仅执行模型提案，hybrid 加入静态规则和证据筛选。","","原报为旧版有报警的项目数。核实要求一条报警在修复版同一位置和完整测试集都通过。严格列另要求修复版没有任何报警。误报以十个修复版为分母。拒判包含无可用判据。耗时分为判据生成秒数与两版判定毫秒数，后者含离线配对统计，均不含目标函数执行。","","|路线|正常 /8|直接 /5|原报 /10|核实 /10|严格 /10|漏检 /10|误报 /10|旧 / 修拒判|核实占全部报警|生成 s|判定 ms|","|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key,p in r["primary"].items():
        stage=key.rsplit("/",1)[0]
        t=r["cost"].get(stage,{}).get("seconds",0)
        fraction="—" if p["yield_ratio"] is None else f'{p["yield_ratio"]:.1%}'
        lines.append(f"|{key}|{p['silent']}|{p['direct']}|{p['raw']}|{p['certified']}|{h['verified'][key]['strict']}|{p['fn']}|{p['fp']}|{p['abstain'][0]} / {p['abstain'][1]}|{fraction}|{t:.3f}|{cpu[key]/1e6:.3f}|")
    lines+=["","## 语言模型用量和判据格式","","输入和生成量按实际非填充 token 统计。候选打分以读取的末位分布次数单列。补全包括路由成本，混合与模型路线共用输出，不能重复相加。","","|路线|输入|生成|打分|可解析 /20|主动拒判|格式错误|表达式错误|生成 s|","|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key,c in r["cost"].items():
        f=r["formats"][key]
        lines.append(f"|{key}|{c['input_tokens']}|{c['generated_tokens']}|{c['scored_positions']}|{f.get('valid',0)}|{f.get('abstain',0)}|{f.get('format',0)}|{f.get('invalid',0)}|{c['seconds']:.3f}|")
    lines+=["","## 位置干预","","同一物理变换指保持实际输入操作。相同标签指继续选同一个 T 编号。只有两次都选择了变换才进入这两个统计。","","|模型|正常命中 前→后|误报 前→后|均选择变换|同一标签|同一物理变换|翻转重测 s|","|---|---:|---:|---:|---:|---:|---:|"]
    for m,a in h["reversed"].items():
        p=r["primary"][f"menu/{m}/full/model"]
        lines.append(f"|{m}|{p['silent']} → {a['changed']['silent']}|{p['fp']} → {a['changed']['fp']}|{a['both']}|{a['same_label']}|{a['same_physical']}|{a['seconds']:.2f}|")
    lines+=["","## 零模型基线与重复输入","","|策略|正常命中 /8|核实 /10|误报 /10|","|---|---:|---:|---:|"]
    for k,a in {**r["random"],**h["simple"]}.items():
        lines.append(f"|{k}|{a['silent']:.3f}|{a['certified']:.3f}|{a['fp']:.3f}|")
    lines+=["","model 和 hybrid 是在同一词表均匀抽取性质、变换关系和来源的精确期望。equal1 和 equal2 是固定比较某一变换前后是否相等，nonnegative 再检查数值结果非负。后四项在看到结果后才构造。","","|完整证据路线|额外八组正常命中数|额外八组误报数|每组都成立的项目|","|---|---|---|---|"]
    for key,v in r["transfer"].items():
        if "/" in key and "/full/" not in key:
            continue
        lines.append(f"|{key}|{', '.join(map(str,v['silent']))}|{', '.join(map(str,v['fp']))}|{', '.join(v['replicated']) or '—'}|")
    lines+=["","每个策略的 Wilson 区间和逐项目配对检验见 [results.json](results.json)。原始记录可区分表达式错误、缺来源、旧例冲突、无法计算和未重复。"]
    payload={"info":display,"obs":obs["trials"][0],"methods":{}}
    for key,label in [("menu/Q1/full/model","1.5B · 完整证据"),("flip","1.5B · 交换变换次序"),
        ("menu/Q1/api/model","1.5B · 仅接口"),("menu/Q1/swap/model","1.5B · 错配证据"),
        ("simple","固定规则 · 非负与第一项相等"),("shape","静态规则"),("review","人工规则 · 知晓修复"),
        ("menu/Q1/full/hybrid","1.5B · 混合验证"),("main/Q7/full/model","7B · 主实验开放生成"),
        ("expr/Q7/full/model","7B · 补全断言"),("menu/Q7/full/model","7B · 选项"),
        ("menu/DS/full/model","DeepSeek · 选项")]:
        if key=="flip":
            v=h["reversed"]["Q1"]
            texts=v["mapped"]
            scores=v["changed"]
            det={k:pair(k,p,"model",texts[k]) for k,p in payload["obs"].items()}
        elif key=="simple":
            texts={k:("P I a >= 0" if k in ("cursor","clock","interval","factor","angle","epoch") else "P ?")+"\nM I T1 b == a" for k in CASES}
            scores=h["simple"]["nonnegative1"]
            det={k:pair(k,p,"model",texts[k]) for k,p in payload["obs"].items()}
        else:
            det=d[key]
            scores=r["primary"][key]
            if "/" in key:
                f,m,v,_=key.split("/")
                where="raw" if f=="main" else "bounded"
                texts={row["case"]:open_text(row) if f=="expr" else row["text"] for row in read(f"{where}/{m}.json")["rows"] if row["view"]==v}
            else:
                from policies import REVIEW
                texts=REVIEW if key=="review" else {}
        payload["methods"][key]=dict(label=label,scores=scores,det=det,texts=texts)
    html=(ROOT/"viewer.html.in").read_text(encoding="utf8").replace("DATA_HERE",raw(payload).decode().replace("<","\\u003c"))
    return {"TABLES.md":"\n".join(lines)+"\n","explore.html":html}

if __name__=="__main__":
    import sys
    for name,data in render().items():
        if "--check" in sys.argv:
            assert (ROOT/name).read_bytes()==data.encode(),name
        else:
            (ROOT/name).write_bytes(data.encode())
