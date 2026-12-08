import concurrent.futures
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib import request, error

import webhookguard_server as wg
from final_boundary_recheck import SECRET, payload, rawjson, seed, state, delivery

OUT = Path(__file__).resolve().parent / 'evidence_final'
CASES = [
    ('unsigned', 'OWASP Webhook Security; CVE-2026-12654', 'pending', 0),
    ('wrong_amount', 'OWASP Third Party Payment Gateway Integration', 'pending', 0),
    ('retry', 'Stripe webhook duplicate events; CWE-294', 'paid', 1),
    ('late_failure', 'Stripe event ordering; CWE-841', 'paid', 1),
    ('invalid_order_type', 'RFC 8259; OWASP request validation', 'pending', 0),
    ('float_overflow', 'RFC 8259 numeric interoperability', 'pending', 0),
    ('unpaired_surrogate', 'RFC 8259 Unicode interoperability', 'pending', 0),
    ('valid', 'Stripe webhook delivery; OWASP Webhook Security', 'paid', 1),
]

def listener(mode, db):
    server = wg.start_server(mode, db, SECRET)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def close(server, thread):
    server.shutdown()
    server.server_close()
    thread.join()


def paired(root):
    results = []
    for name, source, expected_status, expected_count in CASES:
        for mode in ('baseline', 'guard'):
            db = str(root / (name + '-' + mode + '.db'))
            server, thread = listener(mode, db)
            seed(db, 'ORDER')
            p = payload('event', 'ORDER')
            port = server.server_port
            responses = []
            try:
                if name == 'unsigned':
                    responses = [delivery(port, p, missing_sig=True)]
                elif name == 'wrong_amount':
                    responses = [delivery(port, dict(p, amount=1))]
                elif name == 'retry':
                    responses = [delivery(port, p), delivery(port, p)]
                elif name == 'late_failure':
                    responses = [delivery(port, p), delivery(port, payload('late', 'ORDER', kind='payment.failed'))]
                elif name == 'invalid_order_type':
                    responses = [delivery(port, dict(p, order_id=[]))]
                elif name == 'float_overflow':
                    responses = [delivery(port, rawjson(p)[:-1]+b',"extra":1e999}', event_id='event')]
                elif name == 'unpaired_surrogate':
                    responses = [delivery(port, rawjson(p).replace(b'ORDER', b'\\ud800'), event_id='event')]
                else:
                    responses = [delivery(port, p)]
                observed, audits, events = state(db, 'ORDER')
                results.append(dict(case=name, source=source, mode=mode, expected=[expected_status, expected_count], observed=list(observed), matched=list(observed)==[expected_status, expected_count], responses=responses, audit_rows=audits, event_rows=events))
            finally:
                close(server, thread)
    return results


def bursts(root):
    results = []
    for workers in (8, 32):
        for variant in ('same_id', 'distinct_ids'):
            for trial in range(1, 4):
                db = str(root / f'burst-{workers}-{variant}-{trial}.db')
                server, thread = listener('guard', db)
                seed(db, 'ORDER')
                barrier = threading.Barrier(workers)
                def send(i):
                    barrier.wait(timeout=15)
                    p = payload('event' if variant == 'same_id' else f'event-{i}', 'ORDER')
                    start = time.perf_counter()
                    try:
                        code, body = delivery(server.server_port, p)
                        return {'http':code, 'decision':body.get('decision'), 'ms':round((time.perf_counter()-start)*1000,3)}
                    except Exception as exc:
                        return {'error':str(exc)}
                try:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                        responses = list(pool.map(send, range(32)))
                    observed, audits, events = state(db, 'ORDER')
                    timings = sorted(r['ms'] for r in responses if 'ms' in r)
                    results.append(dict(workers=workers, variant=variant, trial=trial, attempted=32, completed=len(timings), errors=32-len(timings), accepted=sum(r.get('decision')=='accept' for r in responses), observed=list(observed), audit_rows=audits, event_rows=events, median_ms=round(statistics.median(timings),3) if timings else None, p95_ms=timings[max(0, (95*len(timings)+99)//100-1)] if timings else None, responses=responses))
                finally:
                    close(server, thread)
    return results


def crash_child(db, phase):
    if phase == 'before_commit':
        original = wg.audit
        def injected(*args):
            original(*args)
            os._exit(81)
        wg.audit = injected
    else:
        original = wg.process_request
        def injected(*args):
            original(*args)
            os._exit(82)
        wg.process_request = injected
    server = wg.start_server('guard', db, SECRET)
    print(server.server_port, flush=True)
    server.serve_forever()


def recovery(root):
    results = []
    for phase, expected in [('before_commit', ('pending', 0)), ('after_commit', ('paid', 1))]:
        db = str(root / (phase+'.db'))
        wg.initialize_db(db)
        seed(db, 'ORDER')
        p = payload('event', 'ORDER')
        proc = subprocess.Popen([sys.executable, __file__, '--crash-child', db, phase], stdout=subprocess.PIPE, text=True)
        try:
            port = int(proc.stdout.readline())
            try:
                delivery(port, p)
                transport = 'unexpected_response'
            except Exception as exc:
                transport = type(exc).__name__
            exit_code = proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        before, audits_before, events_before = state(db, 'ORDER')
        server, thread = listener('guard', db)
        try:
            response = delivery(server.server_port, p)
            after, audits_after, events_after = state(db, 'ORDER')
        finally:
            close(server, thread)
        passed = before==expected and after==('paid',1) and events_after==1 and exit_code==(81 if phase=='before_commit' else 82) and response[1]['decision']==('accept' if phase=='before_commit' else 'ignore')
        results.append(dict(phase=phase, exit_code=exit_code, transport=transport, before=list(before), audits_before=audits_before, events_before=events_before, retry=response, after=list(after), audits_after=audits_after, events_after=events_after, passed=passed))
    return results


def main():
    OUT.mkdir(exist_ok=True)
    (OUT/'case_manifest.json').write_text(json.dumps(CASES, indent=2)+'\n')
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        pairs = paired(root)
        loads = bursts(root)
        faults = recovery(root)
    summary = {'paired_cases':len(CASES), 'guard_matches':sum(r['matched'] for r in pairs if r['mode']=='guard'), 'baseline_matches':sum(r['matched'] for r in pairs if r['mode']=='baseline'), 'burst_trials':len(loads), 'burst_attempted':sum(r['attempted'] for r in loads), 'burst_completed':sum(r['completed'] for r in loads), 'burst_state_safe':sum(r['observed']==['paid',1] for r in loads), 'recovery_passed':sum(r['passed'] for r in faults), 'recovery_trials':len(faults), 'provider_native_events':0}
    for filename, data in [('paired_results',pairs),('burst_results',loads),('recovery_results',faults),('summary',summary)]:
        (OUT/(filename+'.json')).write_text(json.dumps(data,indent=2)+'\n')
    print(json.dumps(summary,indent=2))
    if summary['guard_matches']!=len(CASES) or summary['burst_state_safe']!=len(loads) or summary['recovery_passed']!=len(faults) or summary['burst_completed']!=summary['burst_attempted']:
        raise SystemExit(1)

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--crash-child':
        crash_child(sys.argv[2], sys.argv[3])
    else:
        main()
