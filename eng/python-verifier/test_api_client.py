"""Security regression for the source-distributed native API sample. No real secrets."""
import datetime
import http.server
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'samples/PasskeySharp.Api.Python'))
from client import Client


class ApiClientSecurityTests(unittest.TestCase):
    def test_foreign_or_ambiguous_urls_are_rejected_before_network_access(self):
        for url in ('https://localhost:5298@evil.invalid', 'https://localhost:5298#fragment',
                    'https://localhost:5298?query', 'https://localhost:5298/path',
                    'https://localhost:05298', 'https://localhost:65536', 'http://localhost:5298'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                Client('disposable-token', url)

    def test_request_path_cannot_replace_the_authority(self):
        class NoNetwork:
            def open(self, *args, **kwargs):
                raise AssertionError('Invalid paths must not reach the network')
        client = Client('disposable-token')
        client.opener = NoNetwork()
        for path in ('@evil.invalid', 'https://evil.invalid/', '//evil.invalid'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                client.request('GET', path)

    def test_https_redirect_does_not_forward_the_bearer_token(self):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.server.redirect:
                    self.send_response(302)
                    self.send_header('Location', self.server.redirect)
                    self.end_headers()
                else:
                    received.append(self.headers.get('Authorization'))
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(b'{}')

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory(prefix='PasskeySharp-python-tls-') as directory:
            root = Path(directory)
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
            now = datetime.datetime.now(datetime.timezone.utc)
            certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                           .public_key(key.public_key()).serial_number(x509.random_serial_number())
                           .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=1))
                           .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                           .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
                           .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                           .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
                           .sign(key, hashes.SHA256()))
            cert_path = root / 'certificate.pem'
            key_path = root / 'test-only-key.pem'
            cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert_path, key_path)
            servers = []
            threads = []
            try:
                for _ in range(2):
                    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
                    server.redirect = None
                    server.socket = tls.wrap_socket(server.socket, server_side=True)
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    servers.append(server)
                    threads.append(thread)
                    thread.start()
                servers[0].redirect = f'https://localhost:{servers[1].server_port}/capture'
                client = Client('disposable-token', f'https://localhost:{servers[0].server_port}', str(cert_path))
                with self.assertRaisesRegex(RuntimeError, 'HTTP 302'):
                    client.request('GET', '/v1/health')
                self.assertEqual([], received)
            finally:
                for server in servers:
                    server.shutdown()
                    server.server_close()
                for thread in threads:
                    thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
