"""Reproducible localhost HTTP experiment for WebhookGuard PR2."""
import argparse
import concurrent.futures
import csv
import hashlib
import json
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from urllib import error, request

from webhookguard_server import connect_db, sign, start_server

SECRET = 'pr2-local-only-demo-secret'


def make_event(event_id, order_id, event_type='payment.succeeded', amount=4999, currency='USD'):
    return {'event_id': event_id, 'event_type': event_type, 'order_id': order_id,
            'amount': amount, 'currency': currency}


def to_bytes(event):
    return json.dumps(event, separators=(',', ':'), sort_keys=True).encode('utf-8')


def deliver(port, event=None, *, raw=None, t=None, signature='valid', omit_signature=False,
            header_id=None):
    raw = to_bytes(event) if raw is None else raw
    event_id = header_id if header_id is not None else (event['event_id'] if event else 'malformed-evt')
    timestamp = int(time.time()) if t is None else t
    sig = sign(raw, timestamp, SECRET) if signature == 'valid' else '0' * 64
    headers = {'Content-Type': 'application/json', 'X-Webhook-Id': event_id,
               'X-Webhook-Timestamp': str(timestamp)}
    if not omit_signature:
        headers['X-Webhook-Signature'] = sig
    req = request.Request(f'http://127.0.0.1:{port}/webhook', data=raw, headers=headers, method='POST')
    start = time.perf_counter()
    try:
        with request.urlopen(req, timeout=15) as response:
            status = response.status
            body = response.read()
    except error.HTTPError as exc:
        status = exc.code
        body = exc.read()
    elapsed_ms = (time.perf_counter() - start) * 1000
    payload = json.loads(body)
    payload.update({'status_code': status, 'elapsed_ms': round(elapsed_ms, 3)})
    return payload


def seed_order(db, order_id):
    with connect_db(db) as conn:
        conn.execute('INSERT INTO orders (order_id, expected_amount, expected_currency) VALUES (?, ?, ?)',
                     (order_id, 4999, 'USD'))


def order_state(db, order_id):
    with connect_db(db) as conn:
        return conn.execute('SELECT status, fulfillment_count FROM orders WHERE order_id=?',
                            (order_id,)).fetchone()


def run_sequence(mode, scenario, root):
    db = str(root / f'{scenario}-{mode}.sqlite')
    oid = f'ORDER-{scenario.upper()}'
    eid = f'evt-{scenario}'
    server = start_server(mode, db, SECRET)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    seed_order(db, oid)
    port = server.server_port
    ev = make_event(eid, oid)
    outcomes = []
    try:
        if scenario == 'valid_payment':
            outcomes = [deliver(port, ev)]
        elif scenario == 'missing_signature':
            outcomes = [deliver(port, ev, omit_signature=True)]
        elif scenario == 'forged_signature':
            outcomes = [deliver(port, ev, signature='invalid')]
        elif scenario == 'tampered_amount':
            original = to_bytes(ev)
            altered = make_event(eid, oid, amount=9900)
            raw = to_bytes(altered)
            t = int(time.time())
            # Send a signature for the original body with the modified body.
            hdr_sig = sign(original, t, SECRET)
            req = request.Request(f'http://127.0.0.1:{port}/webhook', data=raw,
                  headers={'X-Webhook-Id': eid, 'X-Webhook-Timestamp': str(t),
                           'X-Webhook-Signature': hdr_sig}, method='POST')
            start = time.perf_counter()
            try:
                with request.urlopen(req, timeout=15) as resp:
                    code, body = resp.status, resp.read()
            except error.HTTPError as exc:
                code, body = exc.code, exc.read()
            outcome = json.loads(body)
            outcome.update(status_code=code, elapsed_ms=round((time.perf_counter()-start)*1000, 3))
            outcomes = [outcome]
        elif scenario == 'stale_signed':
            outcomes = [deliver(port, ev, t=int(time.time())-900)]
        elif scenario == 'future_signed':
            outcomes = [deliver(port, ev, t=int(time.time())+900)]
        elif scenario == 'malformed_json':
            outcomes = [deliver(port, raw=b'{oops', header_id=eid)]
        elif scenario == 'unsupported_type':
            outcomes = [deliver(port, make_event(eid, oid, event_type='admin.override'))]
        elif scenario == 'wrong_amount':
            outcomes = [deliver(port, make_event(eid, oid, amount=2500))]
        elif scenario == 'wrong_currency':
            outcomes = [deliver(port, make_event(eid, oid, currency='EUR'))]
        elif scenario == 'header_body_id_mismatch':
            outcomes = [deliver(port, ev, header_id='different-id')]
        elif scenario == 'duplicate_redelivery':
            outcomes = [deliver(port, ev), deliver(port, ev)]
        elif scenario == 'conflicting_id':
            outcomes = [deliver(port, ev), deliver(port, make_event(eid, oid, amount=6000))]
        elif scenario == 'late_failure':
            outcomes = [deliver(port, ev),
                        deliver(port, make_event(eid+'-later', oid, event_type='payment.failed'))]
        elif scenario == 'parallel_duplicates':
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                outcomes = list(pool.map(lambda _: deliver(port, ev), range(12)))
        elif scenario == 'valid_refund':
            outcomes = [deliver(port, ev),
                        deliver(port, make_event(eid+'-refund', oid, event_type='refund.created'))]
        elif scenario == 'restart_persistence':
            outcomes = [deliver(port, ev)]
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            server = start_server(mode, db, SECRET)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            outcomes.append(deliver(server.server_port, ev))
        else:
            raise ValueError(scenario)
        state, count = order_state(db, oid)
        with connect_db(db) as conn:
            audit_count = conn.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
            event_count = conn.execute('SELECT COUNT(*) FROM processed_events').fetchone()[0]
        return {'scenario': scenario, 'receiver': mode, 'actions': [o['decision'] for o in outcomes],
                'reasons': [o['reason'] for o in outcomes], 'status': state,
                'fulfillment_count': count, 'audit_records': audit_count,
                'tracked_events': event_count,
                'mean_latency_ms': round(sum(x['elapsed_ms'] for x in outcomes)/len(outcomes),3),
                'request_count': len(outcomes)}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


SCENARIOS = [
    'valid_payment', 'missing_signature', 'forged_signature', 'tampered_amount',
    'stale_signed', 'future_signed', 'malformed_json', 'unsupported_type',
    'wrong_amount', 'wrong_currency', 'header_body_id_mismatch',
    'duplicate_redelivery', 'conflicting_id', 'late_failure',
    'parallel_duplicates', 'valid_refund', 'restart_persistence',
]
EXPECTED_GUARD = {
    'valid_payment': ('paid',1),
    'missing_signature': ('pending',0),
    'forged_signature': ('pending',0),
    'tampered_amount': ('pending',0),
    'stale_signed': ('pending',0),
    'future_signed': ('pending',0),
    'malformed_json': ('pending',0),
    'unsupported_type': ('pending',0),
    'wrong_amount': ('pending',0),
    'wrong_currency': ('pending',0),
    'header_body_id_mismatch': ('pending',0),
    'duplicate_redelivery': ('paid',1),
    'conflicting_id': ('paid',1),
    'late_failure': ('paid',1),
    'parallel_duplicates': ('paid',1),
    'valid_refund': ('refunded',1),
    'restart_persistence': ('paid',1),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', default='evidence')
    args = parser.parse_args()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix='webhookguard-pr2-') as temp:
        root = Path(temp)
        for scenario in SCENARIOS:
            for mode in ('baseline','guard'):
                row = run_sequence(mode, scenario, root)
                rows.append(row)
                print(f"{scenario:25} {mode:8} {','.join(row['actions']):22} "
                      f"{row['status']:8} fulfillment={row['fulfillment_count']}")
    guarded = [r for r in rows if r['receiver'] == 'guard']
    failures = [r['scenario'] for r in guarded if
                (r['status'], r['fulfillment_count']) != EXPECTED_GUARD[r['scenario']]]
    if any(r['audit_records'] != r['request_count'] for r in rows):
        failures.append('audit_record_count_mismatch')
    summary = {'local_http_scenarios':len(SCENARIOS), 'guarded_scenarios_matched_expected':len(SCENARIOS)-len(failures),
               'guarded_assertion_failures':failures,
               'concurrency_requests':12,
               'baseline_concurrent_fulfillment_count':next(r['fulfillment_count'] for r in rows if r['scenario']=='parallel_duplicates' and r['receiver']=='baseline'),
               'guarded_concurrent_fulfillment_count':next(r['fulfillment_count'] for r in rows if r['scenario']=='parallel_duplicates' and r['receiver']=='guard'),
               'test_character':'synthetic, developer-authored; not independent adversarial validation',
               'timestamp_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
    with (out_dir/'scenario_results.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['scenario','receiver','actions','reasons','status',
                      'fulfillment_count','audit_records','tracked_events','mean_latency_ms','request_count'])
        writer.writeheader()
        for r in rows:
            writer.writerow({k:(','.join(v) if isinstance(v,list) else v) for k,v in r.items()})
    (out_dir/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print('\nSUMMARY',json.dumps(summary,indent=2))
    if failures:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
