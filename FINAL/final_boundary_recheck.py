"""Separately specified local HTTP boundary cases for the WebhookGuard PR4 report.

These tests are authored after the PR3 implementation was frozen. They are not
an external or provider-delivered security assessment.
"""
import concurrent.futures
import json
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from urllib import request, error

from webhookguard_server import connect_db, sign, start_server

SECRET = 'pr4-local-testing-only-secret'


def payload(event_id, order, kind='payment.succeeded', amount=4999, currency='USD'):
    return {'event_id': event_id, 'order_id': order,
            'event_type': kind, 'amount': amount, 'currency': currency}


def rawjson(data):
    return json.dumps(data, ensure_ascii=False, separators=(',', ':'), sort_keys=True).encode()


def delivery(port, data, event_id=None, timestamp=None, bad_sig=False, missing_sig=False):
    raw = data if isinstance(data, bytes) else rawjson(data)
    event_id = event_id or (data.get('event_id') if isinstance(data, dict) else 'wire')
    stamp = timestamp if timestamp is not None else int(time.time())
    h = {'X-Webhook-Id': event_id, 'X-Webhook-Timestamp': str(stamp)}
    if not missing_sig:
        h['X-Webhook-Signature'] = ('f' * 64 if bad_sig else sign(raw, stamp, SECRET))
    req = request.Request(f'http://127.0.0.1:{port}/webhook', data=raw,
                          headers=h, method='POST')
    try:
        with request.urlopen(req, timeout=12) as resp:
            return resp.status, json.loads(resp.read())
    except error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def seed(db, oid):
    with connect_db(db) as conn:
        conn.execute('INSERT INTO orders (order_id, expected_amount, expected_currency) VALUES (?, 4999, ?)',(oid, 'USD'))


def state(db, oid):
    with connect_db(db) as conn:
        v = conn.execute('SELECT status, fulfillment_count FROM orders WHERE order_id=?',(oid,)).fetchone()
        audits = conn.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
        evs = conn.execute('SELECT COUNT(*) FROM processed_events').fetchone()[0]
    return v, audits, evs


CASES = [
    ('valid_whitespace', 'Paid once for valid signed message with whitespace'),
    ('unicode_extra_field', 'Paid once with extra UTF-8 metadata'),
    ('boolean_amount', 'Reject boolean-as-amount'),
    ('fractional_amount', 'Reject fractional amount'),
    ('nan_amount', 'Reject non-standard numeric constant'),
    ('duplicate_nested_field', 'Reject repeated field in nested object'),
    ('signed_repeated_amount', 'Reject repeated top-level amount'),
    ('expired_310s', 'Reject signed message older than window'),
    ('future_310s', 'Reject signed message from future outside window'),
    ('same_id_new_encoding', 'Reject same ID signed again with different JSON bytes'),
    ('late_failure_after_paid', 'Ignore new failure after order is paid'),
    ('parallel_32_copies', 'Allow one fulfillment for a 32-request burst, max 8 concurrent deliveries'),
    ('parallel_32_event_ids', 'Allow one fulfillment for 32 distinct event IDs, max 8 concurrent deliveries'),
    ('unknown_order', 'Reject unknown order'),
    ('lowercase_currency', 'Reject currency field mismatch'),
    ('oversized_message', 'Reject request above body-size limit'),
    ('mutated_signature', 'Reject bad HMAC'),
    ('missing_signature', 'Reject missing signature'),
]


def run_case(case, folder):
    db = str(folder / f'{case}.sqlite')
    oid, eid = f'ORD-{case.upper()}', f'PR4-{case}'
    server = start_server('guard', db, SECRET)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    seed(db, oid)
    port = server.server_port
    good = payload(eid, oid)
    response = []
    try:
        if case == 'valid_whitespace':
            raw = json.dumps(good, indent=3).encode()
            response = [delivery(port, raw, event_id=eid)]
        elif case == 'unicode_extra_field':
            data = dict(good, description='été / тест')
            response = [delivery(port, data)]
        elif case == 'boolean_amount':
            response = [delivery(port, dict(good, amount=True))]
        elif case == 'fractional_amount':
            response = [delivery(port, dict(good, amount=4999.5))]
        elif case == 'nan_amount':
            raw = rawjson(good).replace(b'4999', b'NaN')
            response = [delivery(port, raw, event_id=eid)]
        elif case == 'duplicate_nested_field':
            raw = rawjson(good)[:-1] + b',"meta":{"a":1,"a":2}}'
            response = [delivery(port, raw, event_id=eid)]
        elif case == 'signed_repeated_amount':
            raw = rawjson(good)[:-1] + b',"amount":4999}'
            response = [delivery(port, raw, event_id=eid)]
        elif case == 'expired_310s':
            response = [delivery(port, good, timestamp=int(time.time())-310)]
        elif case == 'future_310s':
            response = [delivery(port, good, timestamp=int(time.time())+310)]
        elif case == 'same_id_new_encoding':
            response = [delivery(port, good),delivery(port, json.dumps(good,indent=1).encode(),event_id=eid)]
        elif case == 'late_failure_after_paid':
            response = [delivery(port, good),delivery(port, payload(eid+'-2', oid, kind='payment.failed'))]
        elif case == 'parallel_32_copies':
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                response = list(executor.map(lambda _:delivery(port, good), range(32)))
        elif case == 'parallel_32_event_ids':
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                response = list(executor.map(lambda i:delivery(port, payload(f'{eid}-{i}',oid)), range(32)))
        elif case == 'unknown_order':
            response = [delivery(port, payload(eid, 'NO-SUCH-ORDER'))]
        elif case == 'lowercase_currency':
            response = [delivery(port, dict(good, currency='usd'))]
        elif case == 'oversized_message':
            raw = rawjson(dict(good, pad='a'*16400))
            response = [delivery(port, raw, event_id=eid)]
        elif case == 'mutated_signature':
            response = [delivery(port, good, bad_sig=True)]
        elif case == 'missing_signature':
            response = [delivery(port, good, missing_sig=True)]
        else:
            raise ValueError(case)
        (result, audits, events) = state(db, oid)
        expected_final = ('paid', 1) if case in ('valid_whitespace','unicode_extra_field','same_id_new_encoding','late_failure_after_paid','parallel_32_copies','parallel_32_event_ids') else ('pending', 0)
        assert result == expected_final, f'{case}: state {result} vs expected {expected_final}'
        if case == 'same_id_new_encoding':
            assert response[-1][0] == 409 and response[-1][1]['reason'] == 'event_id_content_conflict'
        elif case == 'late_failure_after_paid':
            assert response[-1][1]['decision'] == 'ignore'
        elif case.startswith('parallel'):
            assert sum(x[1]['decision']=='accept' for x in response)==1
        elif expected_final[0] == 'pending' and case != 'oversized_message':
            assert response[0][1]['decision']=='reject'
        elif case == 'oversized_message':
            assert response[0][0]==413
        return {'case':case,'passed':True,'requests':len(response),'final_status':result[0],
                'fulfillment_count':result[1], 'http_statuses':[p[0] for p in response],
                'decisions':[p[1].get('decision', 'pre_policy_error') for p in response],
                'audit_records':audits,'processed_events':events}
    finally:
        server.shutdown();server.server_close();t.join(timeout=5)


def main():
    output = Path(__file__).resolve().parent / 'evidence_final' / 'boundary_recheck'
    output.mkdir(exist_ok=True)
    (output/'frozen_case_list.json').write_text(json.dumps([{'id':k,'objective':v} for k,v in CASES],indent=2)+'\n')
    results = []
    with tempfile.TemporaryDirectory(prefix='webhookguard-pr4-') as td:
        for k, _ in CASES:
            try:
                entry = run_case(k, Path(td)); results.append(entry)
                print(f'PASS {k:25} requests={entry["requests"]:2d} state={entry["final_status"]:7} fulfills={entry["fulfillment_count"]}')
            except Exception as exc:
                results.append({'case':k,'passed':False,'error':str(exc)})
                print(f'FAIL {k}: {exc}')
    summary = {'test_type':'post-PR3 locally designed boundary and concurrency checks, not independently sourced/provider test',
               'total_cases':len(CASES), 'passed':sum(r['passed'] for r in results),
               'failed':[r['case'] for r in results if not r['passed']],
               'total_http_requests':sum(r.get('requests',0) for r in results),
               'stripe_provider_events':0,'multi_node_tests':0,'fault_injection_trials':0,
               'note':'Early parser/size rejections can occur before the audit table is written. No production claim.'}
    (output/'case_results.json').write_text(json.dumps(results,indent=2)+'\n')
    (output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print('SUMMARY',json.dumps(summary,indent=2))
    if summary['failed']:
        raise SystemExit(1)

if __name__=='__main__':main()
