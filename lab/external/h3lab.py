"""Paired offline HTTP/3 exchanges, no sockets or forwarding."""
import json
from datetime import datetime,timedelta,timezone
from pathlib import Path
import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from aioquic.quic.connection import QuicConnection
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import pull_quic_header
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived,DatagramReceived,DataReceived
from aioquic.quic.events import ConnectionTerminated,HandshakeCompleted
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score


def configs():
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'lab.invalid')])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(42).not_valid_before(now-timedelta(days=1))
          .not_valid_after(now+timedelta(days=1))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName('lab.invalid')]),False)
          .sign(key,hashes.SHA256()))
    opts=dict(alpn_protocols=['h3'],max_datagram_frame_size=65536)
    return (QuicConfiguration(is_client=True,server_name='lab.invalid',
                cadata=cert.public_bytes(serialization.Encoding.PEM),**opts),
            QuicConfiguration(is_client=False,certificate=cert,private_key=key,**opts))


def run(cfg,sizes,datagrams,control=None):
    addresses=[('client.invalid',1000),('server.invalid',443)]
    client=QuicConnection(configuration=cfg[0])
    client.connect(addresses[1],now=0.)
    initial=client.datagrams_to_send(now=0.)
    cid=pull_quic_header(Buffer(data=initial[0][0]),host_cid_length=8).destination_cid
    server=QuicConnection(configuration=cfg[1],original_destination_connection_id=cid)
    for data,_ in initial:
        server.receive_datagram(data,addresses[0],now=0.)
    peers=[client,server]
    http=[None,None]
    trace=[]
    received=[bytearray(),bytearray()]
    headers=[0,0]
    clock=0.
    def pump(done):
        nonlocal clock
        for _ in range(1000):
            clock+=.001
            for i,q in enumerate(peers):
                timer=q.get_timer()
                if timer is not None and timer<=clock:
                    q.handle_timer(now=clock)
                while (ev:=q.next_event()) is not None:
                    if isinstance(ev,ConnectionTerminated):
                        raise RuntimeError(ev.error_code,ev.reason_phrase)
                    if isinstance(ev,HandshakeCompleted):
                        http[i]=H3Connection(q,enable_datagrams=True)
                    if http[i]:
                        for msg in http[i].handle_event(ev):
                            if isinstance(msg,HeadersReceived):
                                headers[i]+=1
                            elif isinstance(msg,DataReceived):
                                received[i].extend(msg.data)
                            elif isinstance(msg,DatagramReceived):
                                assert msg.data[0]==0
                                received[i].extend(msg.data[1:])
                for wire,_ in q.datagrams_to_send(now=clock):
                    trace.append((1-2*i)*len(wire))
                    peers[1-i].receive_datagram(wire,addresses[i],now=clock)
            if done():
                return
        raise RuntimeError('exchange stalled')
    pump(lambda:all(h and h.received_settings for h in http))
    trace.clear()
    base=[(b':scheme',b'https'),(b':authority',b'lab.invalid')]
    response=[(b':status',b'200')]
    if datagrams:
        http[0].send_headers(0,[(b':method',b'CONNECT'),(b':protocol',b'connect-udp')]+base+
                             [(b':path',b'/.well-known/masque/udp/target.invalid/443/'),(b'capsule-protocol',b'?1')])
        pump(lambda:headers[1])
        http[1].send_headers(0,response+[(b'capsule-protocol',b'?1')])
        pump(lambda:headers[0])
    for j,n in enumerate(sizes):
        i=int(n<0)
        data=bytes([j+1])*abs(n)
        if datagrams:
            for start in range(0,len(data),1100):
                http[i].send_datagram(0,b'\0'+data[start:start+1100])
        else:
            sid=4*(j//2)
            if control=='get' and i==0:
                http[i].send_headers(sid,[(b':method',b'GET')]+base+[(b':path',b'/')],end_stream=True)
                pump(lambda:headers[1]>j//2)
                continue
            http[i].send_headers(sid,response if i else [(b':method',b'POST')]+base+[(b':path',b'/')])
            if control=='split':
                pump(lambda:headers[1-i]>j//2)
            http[i].send_data(sid,data,end_stream=True)
        pump(lambda:len(received[1-i])>=len(data))
        assert received[1-i]==data
        received[1-i].clear()
    return trace


def study():
    cfg=configs()
    inputs=list(map(json.loads,Path('inputs.jsonl').read_text().splitlines()))[:600]
    rows=[]
    for idx,kind,sizes in inputs:
        traces=[run(cfg,sizes,m) for m in (False,True)]
        rows.append((idx,kind,traces))
    Path('traces.json').write_text(json.dumps(rows))
    return rows


def compare(rows):
    results={}
    for mode in ('signed','direction'):
        a,b=[np.array([(r[2][i]+[0]*32)[:32] for r in rows]) for i in [0,1]]
        if mode=='direction':
            a,b=np.sign(a),np.sign(b)
        train=[i for i,(_,k,_) in enumerate(rows) if k!='mix' and i<450]
        forest=RandomForestClassifier(n_estimators=120,min_samples_leaf=6,random_state=71,n_jobs=1)
        forest.fit(np.vstack([a[train],b[train]]),np.repeat([0,1],len(train)))
        for name,ids in [('known',[i for i in range(450,600) if rows[i][1]!='mix']),
                         ('mix',[i for i in range(600) if rows[i][1]=='mix'])]:
            scores=forest.predict_proba(np.vstack([a[ids],b[ids]]))[:,1]
            neg,pos=np.split(scores,2)
            results[name+'_'+mode]=dict(n=len(ids),auc=float(roc_auc_score(np.repeat([0,1],len(ids)),scores)),
                    hits=int(sum(pos>=.5)),false_alarms=int(sum(neg>=.5)))
    print(results)
    Path('h3.json').write_text(json.dumps(results,indent=2))


if __name__=='__main__':
    compare(study())
