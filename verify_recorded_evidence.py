#!/usr/bin/env python3
"""Read-only verification of the supplied records; does not execute the reasoning gates or RQ4."""
from pathlib import Path
import csv, hashlib, json, collections, importlib.util, sys
sys.dont_write_bytecode=True
root=Path(__file__).resolve().parent
sha=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
load=lambda p: json.loads(p.read_text(encoding='utf-8'))
with (root/'SHA256SUMS').open(encoding='utf-8') as f:
 for line in f:
  h,p=line.rstrip('\n').split('  ',1); assert sha(root/p)==h,p
p1=root/'logical'; lm=load(p1/'reproducibility-manifest.json'); assert len(lm['artifacts'])==18
for row in lm['artifacts']: assert sha(p1/row['file'])==row['sha256'],row['file']
assert load(p1/'compiled-profile-p1-report.json')['passed']==103
assert load(p1/'final-gate-report.json')['status']=='PASS'
f=root/'finite'; a=f/'compiled/policy'; m=load(a/'policy_manifest.json')
for n,v in m['artifacts'].items(): assert sha(a/n)==v['sha256'] and (a/n).stat().st_size==v['bytes']
assert sha(f/'ontology/eiomt-trust.owl')==m['source_semantics']['ontology_sha256']=='38be902b2ad7250f339acc4e08418d1b29cd2a4a62534bea35152387b0e1483b'
table=(a/'policy_table.bin').read_bytes(); assert len(table)==972 and sha(a/'policy_table.bin')=='aecc973e8b35fff33bba55ac789d0fdb014d3179151aabfcb44f480b2095a873'
def read_rows(p):
 with p.open(encoding='utf-8',newline='') as h: rows=list(csv.DictReader(h))
 assert len(rows)==972 and len(set(int(r['index']) for r in rows))==972
 return {int(r['index']):r for r in rows}
owl=read_rows(a/'oracle_decisions.csv'); readable=read_rows(a/'policy_table.csv'); assert set(owl)==set(readable)==set(range(972))
dims=m['state_space']['dimensions']; keys=[d['name'] for d in dims]; code={0:'UNDETERMINED',1:'PERMIT',2:'DENY'}
# Independent expected-decision specification (not an OWL compiler).
spec=importlib.util.spec_from_file_location('expected',root/'finite/src/compiler/expected_policy.py'); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); policy=mod.FiniteAuthorizationPolicy()
class State:
 def __init__(self,row): self.row=row
 def as_tuple(self): return tuple(self.row[k] for k in keys)
for i in range(972):
 r=owl[i]; offset=0
 for d in dims: offset=offset*len(d['values'])+d['values'].index(r[d['name']])
 assert offset==i and all(r[k]==readable[i][k] for k in keys)
 assert r['decision']==readable[i]['decision']==code[table[i]]==policy.decision(State(r))
assert collections.Counter(code[v] for v in table)=={'DENY':740,'PERMIT':12,'UNDETERMINED':220}
j=load(f/'results/compiler/batch_invariance_report.json'); rows=j['results']; assert j['ontology_sha256']==m['source_semantics']['ontology_sha256']; assert j['result']=='PASS' and j['summary']['passed']==24 and j['summary']['failures']==0
assert len(rows)==len({r['state_index'] for r in rows})==24
assert collections.Counter(r['complete'] for r in rows)=={True:14,False:10}
for r in rows:
 i=r['state_index'];assert r['equivalent'] and all(r['state'][k]==owl[i][k] for k in keys)
 assert r['batched_owl_decision']==r['isolated_owl_decision']==r['compiled_decision']==owl[i]['decision']==code[table[i]]
# Check the reported descriptive statistics from the existing replica summaries.
import statistics
with (root/'rq4/replica_summary.csv').open(encoding='utf-8',newline='') as h:
 rq4=list(csv.DictReader(h))
assert len(rq4)==40 and all(all(row.values()) for row in rq4)
reported={
 'P2': ('10.156','0.098','39.541','0.283','101087.3','899.0','99.985','23.39'),
 'P3-A': ('10.156','0.065','39.442','0.189','101174.4','559.5','99.987','23.40'),
 'P3-B': ('10.146','0.077','39.468','0.210','50597.3','458.8','49.989','23.43'),
 'P3-C': ('10.156','0.049','39.526','0.185','25117.2','149.0','24.989','23.45'),
}
for profile,expected in reported.items():
 group=[r for r in rq4 if r['profile']==profile]
 assert len(group)==10 and {r['run'] for r in group}=={f'R{i}' for i in range(1,11)}
 assert all(r['result']==r['identity']=='PASS' for r in group)
 assert (sum(int(r['cgroup_periods']) for r in group),sum(int(r['cgroup_throttled_periods']) for r in group))=={'P2':(0,0),'P3-A':(1154,0),'P3-B':(2306,2306),'P3-C':(4638,4638)}[profile]
 def values(key): return [float(r[key]) for r in group]
 def describe(key,fmt): return (format(statistics.mean(values(key)),fmt),format(statistics.stdev(values(key)),fmt))
 observed=describe('decision_median_us','.3f')+describe('context_median_us','.3f')+describe('throughput_calls_s','.1f')+(format(statistics.mean(values('cpu_util_pct')),'.3f'),format(statistics.mean(values('rss_after_kib'))/1024,'.2f'))
 assert observed==expected,(profile,observed,expected)
# Independently timed component latency: mean and sample SD of ten replica medians.
stage_reported={
 'P2': ('10.610', '0.078', '1.219', '0.027'),
 'P3-A': ('10.635', '0.048', '1.203', '0.016'),
 'P3-B': ('10.620', '0.071', '1.208', '0.022'),
 'P3-C': ('10.672', '0.052', '1.208', '0.022'),
 }
for profile,expected in stage_reported.items():
 group=[r for r in rq4 if r['profile']==profile]
 observed=tuple(value for key in ('encode_median_us','lookup_decode_median_us') for value in (format(statistics.mean(float(r[key]) for r in group),'.3f'),format(statistics.stdev(float(r[key]) for r in group),'.3f')))
 assert observed==expected,(profile,observed,expected)
print('PASS: file and manifest identities; 972 recorded decisions; 24 recorded triple-agreement rows; 40 RQ4 replica summaries reproduce reported descriptive statistics. No live reasoning or benchmark executed.')
