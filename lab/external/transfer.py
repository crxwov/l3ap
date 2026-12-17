"""Post hoc leave-one-protocol-out audit. Do not select or tune a protocol."""
import csv
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from parse import load


def audit(data):
    names=sorted(set(k[0] for k in data)-{'Non VPN'})
    for omitted in names:
        train = data['Non VPN','non_streaming'][0]
        positives=np.vstack([data[name,'non_streaming'][0] for name in names if name!=omitted])
        forest=RandomForestClassifier(n_estimators=120,min_samples_leaf=6,random_state=71,
                                      n_jobs=1,class_weight='balanced')
        forest.fit(np.vstack([train,positives]),np.repeat([0,1],[len(train),len(positives)]))
        for test in ('streaming','meet'):
            normal=data['Non VPN',test][0]
            target=data[omitted,test][0]
            a,b=np.split(forest.predict_proba(np.vstack([normal,target]))[:,1],[len(normal)])
            auc=roc_auc_score(np.repeat([0,1],[len(a),len(b)]),np.r_[a,b])
            yield dict(held_out=omitted,test=test,auc=round(float(auc),5),
                       normal=len(a),false_alarms=int(sum(a>=.5)),
                       vpn=len(b),detected=int(sum(b>=.5)))


if __name__=='__main__':
    rows=list(audit(load()))
    with open('transfer.csv','w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    print([(r['held_out'],r['test'],r['auc']) for r in rows])
