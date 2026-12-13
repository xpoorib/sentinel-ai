import json
import pathlib
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from sentinel_integration import Reporter, SentinelMiddleware, inspect_path

TOKEN = "A" * 43

class Tests(unittest.TestCase):
    def test_detection_and_false_positives(self):
        self.assertEqual(inspect_path('/%252e%252e%252fprivate')[0]['ruleId'], 'path.traversal')
        self.assertEqual(inspect_path('/ordinary/path'), [])
        self.assertNotIn('private', json.dumps(inspect_path('/%252e%252e%252fprivate')))

    def test_wsgi_fails_open_and_never_sends_query_or_path(self):
        findings = []
        class Fake:
            def report(self, finding):
                findings.append(finding)
        def app(environ, start_response):
            start_response('200 OK', [('Content-Type', 'text/plain')])
            return [b'ok']
        wrapped = SentinelMiddleware(app, Fake())
        status = []
        self.assertEqual(wrapped({'PATH_INFO':'/../private','QUERY_STRING':'password=secret'}, lambda s,h: status.append(s)), [b'ok'])
        self.assertEqual(status, ['200 OK'])
        self.assertEqual(findings[0]['ruleId'], 'path.traversal')
        self.assertNotIn('secret', json.dumps(findings)); self.assertNotIn('private', json.dumps(findings))
        class Broken:
            def report(self, finding): raise RuntimeError('private')
        self.assertEqual(SentinelMiddleware(app, Broken())({'PATH_INFO':'/../private'}, lambda s,h: None), [b'ok'])

    def test_reporter_posts_authenticated_event_to_local_server(self):
        seen = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                seen.append((self.path, self.headers.get('Authorization'), json.loads(body)))
                self.send_response(201); self.end_headers()
            def log_message(self, *_): pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            reporter = Reporter(f'http://127.0.0.1:{server.server_port}', TOKEN, allow_insecure_localhost=True)
            self.assertTrue(reporter.report({'ruleId':'path.traversal','severity':'high'}))
            self.assertTrue(reporter.close(5))
            self.assertEqual(seen[0][0], '/api/v1/events'); self.assertEqual(seen[0][1], 'Bearer ' + TOKEN)
            self.assertEqual(seen[0][2]['ruleId'], 'path.traversal')
            self.assertFalse(reporter.report({'ruleId':'path.traversal','severity':'high'}))
        finally:
            server.shutdown(); thread.join(); server.server_close()

    def test_insecure_endpoint_rejected(self):
        with self.assertRaises(ValueError): Reporter('http://example.com', TOKEN)
        with self.assertRaises(ValueError): Reporter('https://user:pass@example.com', TOKEN)
        with self.assertRaises(ValueError): Reporter('https://example.com', 'short')

if __name__ == '__main__': unittest.main()
