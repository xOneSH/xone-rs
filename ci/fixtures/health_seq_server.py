# Test fixture for ci/test-packaging.sh (#725): GET answers the next status of a comma list, POST bodies are appended to a file.
import http.server, sys, os
seq = sys.argv[2].split(','); log = sys.argv[3]; i = [0]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        c = int(seq[min(i[0], len(seq) - 1)]); i[0] += 1
        self.send_response(c); self.end_headers(); self.wfile.write(b'x')
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); b = self.rfile.read(n)
        open(log, 'ab').write(b + b'\n'); self.send_response(200); self.end_headers()
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
