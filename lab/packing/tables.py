from pathlib import Path
import json
v=json.loads(Path('native_results.json').read_text())
s=json.loads(Path('results.json').read_text())
for name,value in v.items():
    if name not in ('full','body','data'):
        print(name,value)
labels={'packet':'пакет в пакет','pack':'упаковка без дополнения','pad':'случайное дополнение','pad_delay':'дополнение с ожиданием','pack_matched':'упаковка с тем же бюджетом'}
for phase,heading in [('full','полный внутренний сеанс'),('body','без внутреннего подключения и закрытия'),('data','диагностика без пустых внутренних ACK')]:
    m=v[phase]
    print('\n### '+heading+'\n')
    print('| вариант | узнано из 1 200 | TPR | FPR | AUROC | к прямому HTTPS | p95 очереди |')
    print('|---|---:|---:|---:|---:|---:|---:|')
    for key,label in labels.items():
        a=m[key]
        queue=0 if key in ['packet','pad'] else s[phase]['delay_us'][1]
        print(f"| {label} | {a['detected']} | {a['tpr']:.2%} | {a['fpr']:.2%} | {a['auc']:.5f} | {a['over_direct']:+.2%} | {queue/1000:g} мс |")
    for x in ('vs_pad_delay','vs_pad'):
        print(x,m[x])
    print('costs',[(k,m[k]['bytes'],round(m[k]['avg_dispatch_late_us'],1)) for k in labels])
    print('cost diff p95',m['cost_diff_pct_95'])
    for k in ['sizes_only','held_mix','exclude_retries']:
        if k in m:
            print(k,m[k]['vs_pad_delay'],m[k]['pad_delay']['tpr'],m[k]['pack_matched']['tpr'])
    print('shuffled',m.get('shuffled'))
