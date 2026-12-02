"""Local HTTP regression checks for strict JSON behavior in WebhookGuard."""
import json
import tempfile
import threading
import time
from pathlib import Path
from urllib import error, request
from webhookguard_server import connect_db, sign, start_server

SECRET = 'pr3-local-targeted-secret'
CASES = [
    ('duplicate_json_key', b'{"event_id":"e1","event_type":"payment.succeeded","order_id":"o1","amount":4999,"currency":"USD","amount":4999}', ('reject','duplicate_json_key',0)),
    ('nonfinite_json_constant', b'{"event_id":"e1","event_type":"payment.succeeded","order_id":"o1","amount":4999,"currency":"USD","unused":NaN}', ('reject','nonfinite_json_constant',0)),
    ('valid_signed_payment', b'{"event_id":"e1","event_type":"payment.succeeded","order_id":"o1","amount":4999,"currency":"USD"}', ('accept','order_updated',1)),
]

def main():
    failures=[]
    with tempfile.TemporaryDirectory(prefix='wg-pr3-json-') as root:
        for name,raw,expected in CASES:
            db=str(Path(root)/(name+'.sqlite'))
            srv=start_server('guard',db,SECRET)
            th=threading.Thread(target=srv.serve_forever,daemon=True)
            th.start()
            try:
                with connect_db(db) as conn:
                    conn.execute("INSERT INTO orders(order_id,expected_amount,expected_currency) VALUES('o1',4999,'USD')")
                stamp=int(time.time())
                headers={'X-Webhook-Id':'e1','X-Webhook-Timestamp':str(stamp),
                    'X-Webhook-Signature':sign(raw,stamp,SECRET)}
                req=request.Request(f'http://127.0.0.1:{srv.server_port}/webhook',raw,headers,method='POST')
                try:
                    with request.urlopen(req,timeout=10) as resp: result=json.loads(resp.read())
                except error.HTTPError as exc: result=json.loads(exc.read())
                with connect_db(db) as conn:
                    n=conn.execute("SELECT fulfillment_count FROM orders WHERE order_id='o1'").fetchone()[0]
                    logs=conn.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
                actual=(result['decision'],result['reason'],n)
                passed=actual==expected and logs==1
                print(f'{name}: {"PASS" if passed else "FAIL"}; decision={actual[0]}; reason={actual[1]}; fulfillment={n}; audit_rows={logs}')
                if not passed: failures.append(name)
            finally:
                srv.shutdown();srv.server_close();th.join(timeout=3)
    print(f'TOTAL: {len(CASES)-len(failures)}/{len(CASES)} passed')
    if failures: raise SystemExit(1)

if __name__=='__main__':main()
