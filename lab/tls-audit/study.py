import json
import ssl
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from records import context, channel, records, transmit, exchange, h2_messages


def features(ctx,messages,protocol='http/1.1'):
    streams,_ = channel(ctx,protocol)
    lengths = [sign*n for sign,wire in transmit(streams,messages) for n in records(wire)]
    return (lengths+[0]*16)[:16]


def study():
    rows = list(map(json.loads,Path('inputs.jsonl').read_text().splitlines()))
    ec,rsa,outer = context(False),context(True),context(False)
    plain,wrapped,independent,h2,repeat = [],[],[],[],[]
    rows.sort(key=lambda r:r[1]=='mix')
    assert [r[1]=='mix' for r in rows]==[False]*3840+[True]*960
    assert len(set(r[0] for r in rows))==4800
    for i,(_,_,sizes) in enumerate(rows):
        msgs = [(1 if n>0 else -1,bytes(abs(n))) for n in sizes]
        plain.append(features(outer,msgs))
        wrapped.append(features(outer,exchange(ec,msgs)))
        if i>=3360:
            h2.append(features(outer,h2_messages(sizes),'h2'))
            repeat.append(features(outer,msgs))
        if i>=3840:
            independent.append(features(outer,exchange(rsa,msgs)))
    assert repeat==plain[3360:]
    model = RandomForestClassifier(n_estimators=160,min_samples_leaf=4,random_state=71,n_jobs=1)
    model.fit(plain[:2400]+wrapped[:2400],np.repeat([0,1],2400))
    def score(data):
        return model.predict_proba(data)[:,1]
    cal = score(plain[2400:3360])
    cutoff = sorted(cal,reverse=True)[len(cal)//100]
    def report(pos,neg):
        a,b = score(pos),score(neg)
        return dict(n=len(a),hits=int(sum(a>cutoff)),false_alarms=int(sum(b>cutoff)),
                    auc=float(roc_auc_score(np.repeat([1,0],len(a)),np.r_[a,b])))
    results = dict(openssl=ssl.OPENSSL_VERSION,calibration_fp=int(sum(cal>cutoff)),
                   known=report(wrapped[3360:3840],plain[3360:3840]),
                   mix=report(wrapped[3840:],plain[3840:]),
                   rsa_mix=report(independent,plain[3840:]),
                   http2_known=report(wrapped[3360:3840],h2[:480]),
                   http2_mix=report(wrapped[3840:],h2[480:]),
                   duplicate=report(repeat,plain[3360:]))
    # Post hoc sensitivity check. Same fitted forest, calibration IDs only.
    h2cal = score([features(outer,h2_messages(sizes),'h2')
                   for _,_,sizes in rows[2400:3360]])
    cutoff = max(cutoff,sorted(h2cal,reverse=True)[len(h2cal)//100])
    results['expanded_calibration'] = dict(
        calibration_http2_fp=int(sum(h2cal>cutoff)),
        known=report(wrapped[3360:3840],h2[:480]),
        mix=report(wrapped[3840:],h2[480:]),
        rsa_mix=report(independent,h2[480:]),
        simple_mix=report(wrapped[3840:],plain[3840:]))
    print(results)
    Path('results.json').write_text(json.dumps(results,indent=2))


if __name__=='__main__':
    study()
