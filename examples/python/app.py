import os
from wsgiref.simple_server import make_server
from sentinel_integration import Reporter, SentinelMiddleware

reporter = Reporter(
    os.environ['SENTINEL_ENDPOINT'], os.environ['SENTINEL_APPLICATION_TOKEN'],
    allow_insecure_localhost=os.environ.get('SENTINEL_ALLOW_LOCAL_HTTP') == 'true',
)

def application(environ, start_response):
    start_response('200 OK', [('Content-Type', 'text/plain')])
    return [b'Example application']

if __name__ == '__main__':
    try:
        with make_server('127.0.0.1', 3002, SentinelMiddleware(application, reporter)) as server:
            server.serve_forever()
    finally:
        reporter.close(timeout=5)
