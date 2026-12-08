"""Local-only webhook receiver for CS 6727 WebhookGuard experiment."""
import argparse
import hashlib
import hmac
import json
import math
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY_BYTES = 16_384
FRESHNESS_SECONDS = 300
ALLOWED_TYPES = {'payment.succeeded', 'payment.failed', 'refund.created'}
DB_SCHEMA = '''
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY,
    expected_amount INTEGER NOT NULL,
    expected_currency TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    fulfillment_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS processed_events (
    event_id TEXT PRIMARY KEY,
    body_sha256 TEXT NOT NULL,
    order_id TEXT NOT NULL,
    decided_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    logged_at INTEGER NOT NULL,
    mode TEXT NOT NULL,
    event_id TEXT,
    order_id TEXT,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_hash TEXT
);
'''


def initialize_db(db_path):
    with sqlite3.connect(db_path, timeout=10) as conn:
        conn.executescript(DB_SCHEMA)
        conn.execute('PRAGMA journal_mode=WAL')


def connect_db(db_path):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.execute('PRAGMA busy_timeout=10000')
    return conn


def sign(raw_body, timestamp, secret):
    msg = str(timestamp).encode('ascii') + b'.' + raw_body
    return hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()


def audit(conn, mode, event_id, order_id, action, reason, digest):
    conn.execute('INSERT INTO audit (logged_at, mode, event_id, order_id, decision, reason, payload_hash) '
                 'VALUES (?, ?, ?, ?, ?, ?, ?)',
                 (int(time.time()), mode, event_id, order_id, action, reason, digest))


def event_shape(event):
    if not isinstance(event, dict):
        return 'payload_not_object'
    required = {'event_id', 'event_type', 'order_id', 'amount', 'currency'}
    if not required.issubset(event):
        return 'missing_required_field'
    if not all(safe_text(event[k]) is not None and event[k].strip() for k in
               ('event_id', 'event_type', 'order_id', 'currency')):
        return 'invalid_string_field'
    if type(event['amount']) is not int or event['amount'] <= 0:
        return 'invalid_amount_cents'
    if event['event_type'] not in ALLOWED_TYPES:
        return 'unsupported_event_type'
    return None


def apply_order_event(conn, event, baseline=False):
    order_id = event['order_id']
    row = conn.execute('SELECT expected_amount, expected_currency, status FROM orders WHERE order_id=?',
                       (order_id,)).fetchone()
    if row is None:
        return 'reject', 'unknown_order'
    expected_amount, expected_currency, current_status = row
    if not baseline and (event['amount'] != expected_amount or event['currency'] != expected_currency):
        return 'reject', 'order_fields_mismatch'
    event_type = event['event_type']
    if not baseline:
        transitions = {
            ('pending', 'payment.succeeded'): 'paid',
            ('pending', 'payment.failed'): 'failed',
            ('paid', 'refund.created'): 'refunded',
        }
        target = transitions.get((current_status, event_type))
        if target is None:
            return 'ignore', 'state_transition_not_allowed'
    else:
        target = {'payment.succeeded': 'paid', 'payment.failed': 'failed', 'refund.created': 'refunded'}[event_type]
    count_change = 1 if event_type == 'payment.succeeded' else 0
    conn.execute('UPDATE orders SET status=?, fulfillment_count=fulfillment_count+? WHERE order_id=?',
                 (target, count_change, order_id))
    return 'accept', 'order_updated'


def strict_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate_json_key')
        result[key] = value
    return result


def reject_nonfinite_constant(value):
    raise ValueError('nonfinite_json_constant')


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError('nonfinite_json_constant')
    return result


def safe_text(value):
    if not isinstance(value, str):
        return None
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return None
    return value


def process_request(mode, db_path, raw_body, headers, secret):
    digest = hashlib.sha256(raw_body).hexdigest()
    event_id = headers.get('X-Webhook-Id')
    timestamp_str = headers.get('X-Webhook-Timestamp')
    signature = headers.get('X-Webhook-Signature')
    event = None
    failure = None
    status = 200
    if mode == 'guard':
        if not event_id or not timestamp_str or not signature:
            failure, status = 'missing_auth_header', 401
        else:
            try:
                timestamp = int(timestamp_str)
            except (ValueError, TypeError):
                failure, status = 'invalid_timestamp', 400
            else:
                expected = sign(raw_body, timestamp, secret)
                if not re.fullmatch(r'[0-9a-f]{64}', signature) or not hmac.compare_digest(expected, signature):
                    failure, status = 'signature_mismatch', 401
                elif abs(int(time.time()) - timestamp) > FRESHNESS_SECONDS:
                    failure, status = 'timestamp_out_of_window', 401
    if failure is None:
        try:
            if mode == 'guard':
                event = json.loads(raw_body.decode('utf-8'), object_pairs_hook=strict_json_object,
                                   parse_constant=reject_nonfinite_constant, parse_float=finite_float)
            else:
                event = json.loads(raw_body)
        except (ValueError, RecursionError) as exc:
            failure = str(exc) if str(exc) in ('duplicate_json_key', 'nonfinite_json_constant') else 'malformed_json'
            status = 400
        except UnicodeDecodeError:
            failure, status = 'malformed_json', 400
        else:
            failure = event_shape(event)
            if failure:
                status = 422
            elif mode == 'guard' and event_id != event['event_id']:
                failure, status = 'id_header_body_mismatch', 422
    order_id = safe_text(event.get('order_id')) if isinstance(event, dict) else None
    if event_id is None and isinstance(event, dict):
        event_id = safe_text(event.get('event_id'))
    with connect_db(db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        if failure:
            action, reason = 'reject', failure
        elif mode == 'guard':
            existing = conn.execute('SELECT body_sha256 FROM processed_events WHERE event_id=?',
                                    (event_id,)).fetchone()
            if existing is not None:
                if existing[0] == digest:
                    action, reason = 'ignore', 'duplicate_noop'
                else:
                    action, reason, status = 'reject', 'event_id_content_conflict', 409
            else:
                action, reason = apply_order_event(conn, event, baseline=False)
                if action != 'reject':
                    conn.execute('INSERT INTO processed_events (event_id, body_sha256, order_id, decided_at) '
                                 'VALUES (?, ?, ?, ?)', (event_id, digest, order_id, int(time.time())))
        else:
            action, reason = apply_order_event(conn, event, baseline=True)
        audit(conn, mode, event_id, order_id, action, reason, digest)
        conn.commit()
        row = conn.execute('SELECT status, fulfillment_count FROM orders WHERE order_id=?',
                           (order_id,)).fetchone() if order_id else None
    if action == 'reject' and status == 200:
        status = 422
    return status, {'decision': action, 'reason': reason,
                    'order_status': row[0] if row else None,
                    'fulfillment_count': row[1] if row else None}


def build_handler(mode, db_path, secret):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != '/webhook':
                return self.send_json(404, {'error': 'not_found'})
            try:
                size = int(self.headers.get('Content-Length', '-1'))
            except ValueError:
                size = -1
            if size < 0 or size > MAX_BODY_BYTES:
                return self.send_json(413, {'error': 'invalid_body_size'})
            body = self.rfile.read(size)
            keys = ('X-Webhook-Id', 'X-Webhook-Timestamp', 'X-Webhook-Signature')
            header_data = {k: self.headers.get(k) for k in keys}
            status, result = process_request(mode, db_path, body, header_data, secret)
            self.send_json(status, result)

        def do_GET(self):
            if self.path == '/health':
                return self.send_json(200, {'mode': mode, 'status': 'ok'})
            self.send_json(404, {'error': 'not_found'})

        def send_json(self, code, payload):
            raw = json.dumps(payload, sort_keys=True).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt, *args):
            return

    return Handler


class LocalHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128


def start_server(mode, db_path, secret, port=0):
    initialize_db(db_path)
    return LocalHTTPServer(('127.0.0.1', port), build_handler(mode, db_path, secret))


def main():
    parser = argparse.ArgumentParser(description='Local-only WebhookGuard receiver')
    parser.add_argument('--mode', choices=('baseline', 'guard'), required=True)
    parser.add_argument('--db', required=True)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--secret', default='local-demo-key-change-me')
    args = parser.parse_args()
    db_path = str(Path(args.db).resolve())
    server = start_server(args.mode, db_path, args.secret, args.port)
    print(f'Listening on http://127.0.0.1:{server.server_port}/webhook ({args.mode})', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
