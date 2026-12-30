#!/usr/bin/env python3
"""Offline, fail-closed local preflight. Outputs codes/counts only."""
import argparse
import collections
import json
import math
import pathlib
import re
import sys
from urllib.parse import urlsplit

MAX_BYTES = 1_048_576
MAX_DEPTH = 64
class Invalid(ValueError): pass
def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise Invalid()
        out[k]=v
    return out
def parse(data):
    if len(data)>MAX_BYTES: raise Invalid()
    def reject(_): raise Invalid()
    return json.loads(data.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=reject)
def valid_object(obj,required,optional=()):
    if not isinstance(obj,dict) or not set(required)<=set(obj) or set(obj)-set(required)-set(optional): raise Invalid()
def model(s):
    if not isinstance(s,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}',s): raise Invalid()
    return s
def endpoint(s):
    if not isinstance(s,str) or len(s)>2048 or not re.fullmatch(r'https://[a-z0-9.-]+(?:/[A-Za-z0-9._~/-]+)?',s): raise Invalid()
    p=urlsplit(s)
    h=p.hostname or ''
    if p.scheme!='https' or not p.netloc or p.netloc!=h or len(h)>253 or '.' not in h or not re.search(r'[a-z]',h.rsplit('.',1)[-1]): raise Invalid()
    if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',v) for v in h.split('.')): raise Invalid()
    if p.query or p.fragment or p.username or p.password or p.port is not None or p.path=='/' or any(v in ('.','..') for v in p.path.split('/')) or '//' in p.path: raise Invalid()
    return s
def nonneg(x):
    if type(x) is not int or x<0 or x>10**9: raise Invalid()
    return x
PATTERNS={
    'provider_key':re.compile(r'(?<![A-Za-z0-9_-])(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{35}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{12,})(?![A-Za-z0-9_-])'),
    'private_key':re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----'),
    'authorization_value':re.compile(r'(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{12,}={0,2}'),
    'secret_assignment': re.compile(r"(?i)\b(?:api[-_ ]?key|access[-_ ]?token|client[-_ ]?secret|private[-_ ]?key|password|passwd|authorization)\s*[:=]\s*['\"]?[^\s'\";,]{4,}"),
}
SENSITIVE_FIELD = re.compile(r'(?i)^(?:api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|client[-_ ]?secret|private[-_ ]?key|password|passwd|authorization|secret)$')
ENTROPY_TOKEN=re.compile(r'(?<![\w-])[A-Za-z0-9_+/-]{32,256}(?:={0,2})(?![\w-])')
def entropy(s):
    return -sum((n/len(s))*math.log2(n/len(s)) for n in collections.Counter(s).values())
def scan(x,findings,strict=False,depth=0):
    if depth>MAX_DEPTH: raise Invalid()
    if isinstance(x,dict):
        for k,v in x.items():
            if SENSITIVE_FIELD.fullmatch(k) and v not in (None,'',False): findings['secret_field']+=1
            scan(k,findings,strict,depth+1)
            scan(v,findings,strict,depth+1)
    elif isinstance(x,list):
        for v in x: scan(v,findings,strict,depth+1)
    elif isinstance(x,str):
        for n,p in PATTERNS.items():
            findings[n]+=sum(1 for _ in p.finditer(x))
        if strict:
            findings['high_entropy_candidate']+=sum(1 for m in ENTROPY_TOKEN.finditer(x) if entropy(m.group())>=4.3)
    elif isinstance(x,float) and not math.isfinite(x): raise Invalid()
def check(policy,req,strict=False):
    valid_object(policy,('allowed',))
    if not isinstance(policy['allowed'],list) or not policy['allowed']: raise Invalid()
    routes={}
    for r in policy['allowed']:
        valid_object(r,('endpoint','models'))
        e=endpoint(r['endpoint'])
        if e in routes or not isinstance(r['models'],list) or not r['models']: raise Invalid()
        routes[e]=set(model(m) for m in r['models'])
    valid_object(req,('endpoint','expected_model','payload'),('observed','require_attestation'))
    requested=model(req['expected_model'])
    if not isinstance(req['payload'],dict) or 'model' not in req['payload']: raise Invalid()
    payload_model=model(req['payload']['model'])
    required=req.get('require_attestation',False)
    if type(required) is not bool: raise Invalid()
    codes=[]
    try:
        dest=endpoint(req['endpoint'])
    except (ValueError,TypeError):
        dest=None
        codes.append('UNSAFE_ENDPOINT')
    if dest is not None and dest not in routes: codes.append('ENDPOINT_NOT_ALLOWED')
    if dest in routes and requested not in routes[dest]: codes.append('MODEL_NOT_ALLOWED')
    if requested!=payload_model: codes.append('REQUEST_MODEL_MISMATCH')
    findings=collections.Counter()
    scan(req,findings,strict)
    findings={k:v for k,v in sorted(findings.items()) if v}
    if findings: codes.append('SENSITIVE_PATTERN_FOUND')
    evidence={'level':'E0_NONE','model_label':'NOT_OBSERVED','attestation':'UNVERIFIED'}
    if 'observed' in req:
        obs=req['observed']
        valid_object(obs,('returned_model','local_input_tokens','reported_input_tokens'),('reported_output_tokens','cached_input_tokens'))
        result=model(obs['returned_model'])
        a,b=nonneg(obs['local_input_tokens']),nonneg(obs['reported_input_tokens'])
        evidence.update(level='E1_SELF_REPORTED',model_label='MATCH' if requested==result else 'MISMATCH',
                        local_input_tokens=a,reported_input_tokens=b,additional_reported_input_tokens=b-a,
                        usage_observation='EXACT_COUNTER_MATCH' if a==b else 'COUNTER_DIFFERENCE')
        if result!=requested: codes.append('RESPONSE_MODEL_LABEL_MISMATCH')
        for key in ('reported_output_tokens','cached_input_tokens'):
            if key in obs: evidence[key]=nonneg(obs[key])
        if evidence.get('cached_input_tokens',0)>b: raise Invalid()
    if required: codes.append('ATTESTATION_UNAVAILABLE')
    return {'schema':'modelprint-guard/0.1','decision':'BLOCK' if codes else 'LOCAL_PREFLIGHT_PASS',
            'codes':codes,'pattern_counts':findings,'evidence':evidence,
            'network_performed':False,'remote_model_verified':False}, 2 if codes else 0
class SafeArgumentParser(argparse.ArgumentParser):
    def error(self,message):
        print('{"schema":"modelprint-guard/0.1","decision":"BLOCK","codes":["INVALID_CLI_ARGUMENTS"],"network_performed":false,"remote_model_verified":false}')
        raise SystemExit(3)
def main():
    parser=SafeArgumentParser()
    parser.add_argument('--policy',required=True,help='trusted local JSON file')
    parser.add_argument('--strict',action='store_true')
    args=parser.parse_args()
    try:
        with pathlib.Path(args.policy).open('rb') as f:
            policy=parse(f.read(MAX_BYTES+1))
        req=parse(sys.stdin.buffer.read(MAX_BYTES+1))
        out,rc=check(policy,req,args.strict)
    except (ValueError,TypeError,KeyError,UnicodeError,OSError,RecursionError,OverflowError):
        out={'schema':'modelprint-guard/0.1','decision':'BLOCK','codes':['INVALID_INPUT_OR_POLICY'],'network_performed':False,'remote_model_verified':False}
        rc=3
    print(json.dumps(out,ensure_ascii=True,sort_keys=True,separators=(',',':')))
    return rc
if __name__=='__main__': sys.exit(main())
