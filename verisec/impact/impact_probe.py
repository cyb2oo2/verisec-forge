"""One pass through the old program with local operator checks. Never invokes the edited function."""
import ast
import builtins
import operator


def instrument(src,alt):
    from worker import load_function,BUILT
    load_function(src)
    load_function(alt)
    first,second=ast.parse(src),ast.parse(alt)
    marks={}
    operations={"Add":operator.add,"Sub":operator.sub,"Mult":operator.mul,"Lt":operator.lt,"Gt":operator.gt,
                "LtE":operator.le,"GtE":operator.ge,"Eq":operator.eq,"NotEq":operator.ne,"min":min,"max":max}
    for x,y in zip(ast.walk(first),ast.walk(second),strict=True):
        if isinstance(x,ast.BinOp):
            pair=(type(x.op).__name__,type(y.op).__name__)
        elif isinstance(x,ast.Compare) and len(x.ops)==1:
            pair=(type(x.ops[0]).__name__,type(y.ops[0]).__name__)
        elif isinstance(x,ast.Call):
            pair=x.func.id,y.func.id
        else:
            continue
        if pair[0]!=pair[1]:
            marks[x]=pair
    if len(marks)!=2:
        raise ValueError("unsupported site")
    class Local(ast.NodeTransformer):
        def generic_visit(self,node):
            super().generic_visit(node)
            if node in marks:
                if isinstance(node,ast.BinOp):
                    args=[node.left,node.right]
                elif isinstance(node,ast.Compare):
                    args=[node.left,node.comparators[0]]
                else:
                    args=node.args
                keys=[ast.Constant(v)for v in marks[node]]
                return ast.copy_location(ast.Call(ast.Name("_audit_probe",ast.Load()),keys+args,[]),node)
            return node
    tree=ast.fix_missing_locations(Local().visit(first))
    events=[]
    def probe(a,b,*values):
        actual=operations[a](*values)
        local=operations[b](*values)
        scale=abs(actual-local)if actual!=local else 0
        events.append((int(actual!=local),min(1000,scale)))
        return actual
    env={"__builtins__":{k:getattr(builtins,k)for k in BUILT},"_audit_probe":probe}
    exec(compile(tree,"<bounded declaration>","exec"),env)
    def signed(x):
        events.clear()
        y=env["evaluate"](list(x))
        return y,[len(events),sum(a for a,b in events),sum(b for a,b in events)]
    return signed
