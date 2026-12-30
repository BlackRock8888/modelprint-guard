import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import copy

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts/preflight.py'
POLICY=ROOT/'examples/policy.json'
BASE=json.loads((ROOT/'examples/request.json').read_text())
def run(req, flags=(), policy=POLICY):
    raw=req if isinstance(req,bytes) else json.dumps(req).encode()
    p=subprocess.run([sys.executable,str(SCRIPT),'--policy',str(policy),*flags],
                     input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
    assert not p.stderr,p.stderr
    return p.returncode,json.loads(p.stdout),p.stdout.decode()
def changed(**kwargs):
    x=copy.deepcopy(BASE); x.update(kwargs); return x
class PreflightTests(unittest.TestCase):
    def check_case(self,req,exit_code,code=None,flags=(),policy=POLICY):
        rc,o,raw=run(req,flags,policy)
        self.assertEqual(rc,exit_code)
        self.assertFalse(o['network_performed'])
        self.assertFalse(o['remote_model_verified'])
        if code: self.assertIn(code,o['codes'])
        return o,raw
    def test_clean(self):
        o,_=self.check_case(BASE,0)
        self.assertEqual(o['decision'],'LOCAL_PREFLIGHT_PASS')
        self.assertEqual(o['evidence']['level'],'E0_NONE')
    def test_secret_value(self):
        secret='sk-proj-'+'abCD1234efGH5678ijKL'
        o,raw=self.check_case(changed(payload={'model':BASE['expected_model'],'input':f'test {secret}'}),2,'SENSITIVE_PATTERN_FOUND')
        self.assertNotIn(secret,raw); self.assertGreater(o['pattern_counts']['provider_key'],0)
    def test_nested_secret_field(self):
        secret='sample-secret-value'
        o,raw=self.check_case(changed(payload={'model':BASE['expected_model'],'input':[{'password':secret}]}),2,'SENSITIVE_PATTERN_FOUND')
        self.assertNotIn(secret,raw); self.assertGreater(o['pattern_counts']['secret_field'],0)
    def test_secret_assignment(self):
        x='demoABC1298xyz'
        o,s=self.check_case(changed(payload={'model':BASE['expected_model'],'input':'api key = '+x}),2,'SENSITIVE_PATTERN_FOUND')
        self.assertNotIn(x,s)
    def test_private_key_marker(self):
        o,_=self.check_case(changed(payload={'model':BASE['expected_model'],'input':'-----BEGIN RSA PRIVATE KEY-----'}),2,'SENSITIVE_PATTERN_FOUND')
        self.assertIn('private_key',o['pattern_counts'])
    def test_strict_scan(self):
        x='a1B2c3D4e5F6g7H8i9J0KqRrStUvWxYz'
        o,s=self.check_case(changed(payload={'model':BASE['expected_model'],'input':x}),2,'SENSITIVE_PATTERN_FOUND',('--strict',))
        self.assertNotIn(x,s)
    def test_suffix_spoof(self):
        self.check_case(changed(endpoint='https://api.example.com.evil.test/v1/responses'),2,'ENDPOINT_NOT_ALLOWED')
    def test_prefix_spoof(self):
        self.check_case(changed(endpoint='https://fake-api.example.com/v1/responses'),2,'ENDPOINT_NOT_ALLOWED')
    def test_path_spoof(self):
        self.check_case(changed(endpoint='https://api.example.com/v1/responses-evil'),2,'ENDPOINT_NOT_ALLOWED')
    def test_url_injection(self):
        for u in ('http://api.example.com/v1/responses','https://api.example.com@evil.test/v1/responses','https://api.example.com/v1/responses?token=abc','https://api.example.com/v1/%72esponses','https://api.example.com/v1/../responses','https://api.example.com:444/v1/responses','https://127.0.0.1/v1/responses'):
            with self.subTest(url=u): self.check_case(changed(endpoint=u),2,'UNSAFE_ENDPOINT')
    def test_request_model_mismatch(self):
        self.check_case(changed(payload={'model':'other-model','input':'safe'}),2,'REQUEST_MODEL_MISMATCH')
    def test_disallowed_model(self):
        self.check_case(changed(expected_model='other-model',payload={'model':'other-model'}),2,'MODEL_NOT_ALLOWED')
    def test_reported_model_mismatch(self):
        o,_=self.check_case(changed(observed={'returned_model':'other-model','local_input_tokens':277,'reported_input_tokens':1277}),2,'RESPONSE_MODEL_LABEL_MISMATCH')
        self.assertEqual(o['evidence']['model_label'],'MISMATCH')
    def test_overhead(self):
        o,_=self.check_case(changed(observed={'returned_model':BASE['expected_model'],'local_input_tokens':277,'reported_input_tokens':1277,'cached_input_tokens':928}),0)
        self.assertEqual(o['evidence']['additional_reported_input_tokens'],1000)
        self.assertEqual(o['evidence']['level'],'E1_SELF_REPORTED')
        self.assertEqual(o['evidence']['usage_observation'],'COUNTER_DIFFERENCE')
    def test_small_overhead(self):
        o,_=self.check_case(changed(observed={'returned_model':BASE['expected_model'],'local_input_tokens':384,'reported_input_tokens':393}),0)
        self.assertEqual(o['evidence']['additional_reported_input_tokens'],9)
    def test_negative_overhead(self):
        o,_=self.check_case(changed(observed={'returned_model':BASE['expected_model'],'local_input_tokens':400,'reported_input_tokens':350}),0)
        self.assertEqual(o['evidence']['additional_reported_input_tokens'],-50)
    def test_attestation_required(self):
        self.check_case(changed(require_attestation=True),2,'ATTESTATION_UNAVAILABLE')
    def test_fake_attestation(self):
        self.check_case(changed(attestation={'verified':True}),3,'INVALID_INPUT_OR_POLICY')
    def test_bad_json(self):
        self.check_case(b'{"endpoint": "test", "endpoint":"a"}',3,'INVALID_INPUT_OR_POLICY')
    def test_unknown_fields(self):
        self.check_case(changed(untrusted='anything'),3,'INVALID_INPUT_OR_POLICY')
    def test_invalid_usage(self):
        for v in (True,-1,1.2,'10'):
            o={'returned_model':BASE['expected_model'],'local_input_tokens':v,'reported_input_tokens':20}
            self.check_case(changed(observed=o),3,'INVALID_INPUT_OR_POLICY')
    def test_invalid_cache(self):
        self.check_case(changed(observed={'returned_model':BASE['expected_model'],'local_input_tokens':1,'reported_input_tokens':2,'cached_input_tokens':3}),3,'INVALID_INPUT_OR_POLICY')
    def test_malformed_secret_input_no_leak(self):
        x='sk-proj-'+'XYZ1234567890abcdefgh'
        _,raw=self.check_case(('{"some":"'+x).encode(),3,'INVALID_INPUT_OR_POLICY')
        self.assertNotIn(x,raw)
    def test_malformed_url_no_leak(self):
        x='sk-proj-'+'XYZ1234567890abcdefgh'
        _,raw=self.check_case(changed(endpoint='https://api.example.com/v1/responses?key='+x),2,'UNSAFE_ENDPOINT')
        self.assertNotIn(x,raw)
    def test_unknown_cli_no_leak(self):
        x='sk-proj-'+'XYZ1234567890abcdefgh'
        p=subprocess.run([sys.executable,str(SCRIPT),'--no-such-arg',x],stdout=subprocess.PIPE,stderr=subprocess.PIPE,input=b'')
        self.assertEqual(p.returncode,3)
        self.assertNotIn(x,(p.stdout+p.stderr).decode())
    def test_bad_policy(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'bad.json'
            p.write_text('{"allowed":[{"endpoint":"https://*.example.com/v1/responses","models":["example-model-v1"]}]}')
            self.check_case(BASE,3,'INVALID_INPUT_OR_POLICY',policy=p)
    def test_oversized(self):
        self.check_case(b'a'*1_048_577,3,'INVALID_INPUT_OR_POLICY')
if __name__=='__main__': unittest.main()
