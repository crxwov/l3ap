"""Domain shift check. Source and target have different observation layers."""
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from parse import load

data=load()
rows=json.loads(Path('traces.json').read_text())
test=[r for i,r in enumerate(rows) if r[1]=='mix' or i>=450]
ordinary=data['Non VPN','non_streaming'][0]
vpn=np.vstack([data[name,kind][0] for name,kind in sorted(data)
               if kind=='non_streaming' and name!='Non VPN'])
model=RandomForestClassifier(n_estimators=120,min_samples_leaf=6,random_state=71,
                             n_jobs=1,class_weight='balanced')
model.fit(np.vstack([ordinary,vpn]),np.repeat([0,1],[len(ordinary),len(vpn)]))
out={}
for sign in (1,-1):
    for overhead in (0,28):
        x=np.array([(row[2][i]+[0]*32)[:32] for i in [0,1] for row in test])
        x=sign*(x+overhead*np.sign(x))
        score=model.predict_proba(x)[:,1]
        normal,target=np.split(score,2)
        out[f'{sign},{overhead}']=dict(auc=float(roc_auc_score(np.repeat([0,1],len(test)),score)),
            n=len(test),detected=int(sum(target>=.5)),false_alarms=int(sum(normal>=.5)))
print(out)
Path('cross.json').write_text(json.dumps(out,indent=2))
