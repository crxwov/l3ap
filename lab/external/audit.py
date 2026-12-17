import csv
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from parse import load


def features(a,mode):
    if mode=='signed':
        return a
    if mode=='unsigned':
        return abs(a)
    if mode=='capped':
        return np.clip(a,-1500,1500)
    return np.sign(a)


def evaluate(data):
    for proto in sorted(set(k[0] for k in data)-{'Non VPN'}):
        for mode in ('signed','unsigned','capped','direction'):
            def pair(kind):
                return [features(data[name,kind][0],mode) for name in ('Non VPN',proto)]
            a,b = pair('non_streaming')
            model = RandomForestClassifier(n_estimators=120,min_samples_leaf=6,
                    random_state=71,n_jobs=1,class_weight='balanced')
            model.fit(np.vstack([a,b]),np.repeat([0,1],[len(a),len(b)]))
            for kind in ['streaming','meet']:
                c,d = pair(kind)
                probs = model.predict_proba(np.vstack([c,d]))[:,1]
                truth = np.repeat([0,1],[len(c),len(d)])
                auc = roc_auc_score(truth,probs)
                neg,pos = probs[:len(c)],probs[len(c):]
                yield dict(protocol=proto,mode=mode,test=kind,auc=round(float(auc),5),
                           vpn=len(d),normal=len(c),detected=int(sum(pos>=.5)),
                           false_alarms=int(sum(neg>=.5)))


if __name__=='__main__':
    data=load()
    assert len(data)==21
    manifest = {f'{p}/{k}':dict(windows=len(rows),flows=flows,total=total,sha256=sha,
                over1500=round(float((abs(rows)>1500).mean()),5))
                for (p,k),(rows,flows,total,sha) in data.items()}
    Path('manifest.json').write_text(json.dumps(manifest,indent=2))
    results=list(evaluate(data))
    with open('results.csv','w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=results[0])
        writer.writeheader()
        writer.writerows(results)
    for r in results:
        if r['mode']=='signed':
            print(r)
