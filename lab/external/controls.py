"""Ordinary HTTP/3 negative controls at the original score threshold."""
from h3lab import configs, run, Path, json, np, RandomForestClassifier

rows=json.loads(Path('traces.json').read_text())
messages=json.loads('['+','.join(Path('inputs.jsonl').read_text().splitlines()[:600])+']')
def vector(t):
    return (t+[0]*32)[:32]
train=[i for i,(_,k,_) in enumerate(rows) if k!='mix' and i<450]
test=sorted(set(range(600))-set(train))
forest=RandomForestClassifier(n_estimators=120,min_samples_leaf=6,random_state=71,n_jobs=1)
forest.fit([vector(rows[i][2][m]) for m in (0,1) for i in train],np.repeat([0,1],len(train)))
cfg=configs()
report={}
for case in ('repeat','get','split'):
    x=[vector(run(cfg,messages[i][2],False,case)) for i in test]
    report[case]=dict(n=len(x),false_alarms=int(sum(forest.predict_proba(x)[:,1]>=.5)))
print(report)
Path('controls.json').write_text(json.dumps(report,indent=2))
