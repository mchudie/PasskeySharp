"""Native client for the early-preview local API. Python standard library only.

The caller obtains WebAuthn options using its own legitimate RP session and submits
the returned response to that RP. Vault/backup passwords are entered in the service's
local terminal, never sent by this client. TLS certificate verification stays enabled.
"""
import argparse
import getpass
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a paired application token to another endpoint.
        return None


class Client:
    def __init__(self, token, base_url="https://localhost:5298", ca_file=None):
        parsed = urllib.parse.urlsplit(base_url)
        port = parsed.port
        if port is None or not 1 <= port <= 65535 or base_url != f"https://localhost:{port}":
            raise ValueError("Use canonical https://localhost:<port>, without credentials, path, query or fragment")
        self.base_url = base_url
        self.token = token
        context = ssl.create_default_context(cafile=ca_file)
        # The local service is never reached through an environment HTTP proxy.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def request(self, method, path, body=None, binary=False):
        if not path.startswith('/') or path.startswith('//'):
            raise ValueError('Use an absolute local API path, not an authority or URL')
        headers = {"Authorization": "Bearer " + self.token}
        if body is not None:
            headers["Content-Type"] = "application/octet-stream" if binary else "application/json"
            if not binary:
                body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.base_url + path, body, headers, method=method)
        try:
            with self.opener.open(request, timeout=10) as response:
                data = response.read(64 * 1024 * 1024 + 1)
                if len(data) > 64 * 1024 * 1024:
                    raise RuntimeError("Response size limit exceeded")
                if response.headers.get_content_type() == "application/octet-stream":
                    return data, response.headers.get("PasskeySharp-Backup-State")
                return json.loads(data) if data else None
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            raise RuntimeError(f"Local API rejected the request (HTTP {status})") from None

    def complete(self, receipt):
        path = "/v1/operations/" + receipt["operationId"]
        deadline = time.monotonic() + 125
        while time.monotonic() < deadline:
            status = self.request("GET", path)
            if status["state"] == "succeeded":
                return self.request("POST", path + "/result", {})
            if status["state"] in ("failed", "cancelled", "expired", "consumed"):
                raise RuntimeError(f"{status['state']}: {status.get('error')}; mayHaveCommitted={status['mayHaveCommitted']}")
            time.sleep(0.5)
        self.request("DELETE", path)
        raise TimeoutError("Local authorization timed out")

    def ceremony(self, kind, options):
        route = {"register": "/v1/registrations", "authenticate": "/v1/authentications"}[kind]
        return self.complete(self.request("POST", route, {"options": options}))


def main():
    parser = argparse.ArgumentParser(description="PasskeySharp early-preview local API client")
    parser.add_argument("command", choices=("register", "authenticate", "unlock", "lock", "list", "export", "import", "capabilities"))
    parser.add_argument("--url", default="https://localhost:5298")
    parser.add_argument("--ca-file", help="Optional trusted localhost certificate in PEM format; certificate checks remain enabled")
    parser.add_argument("--options", type=Path, help="Standard WebAuthn options JSON from your own RP session")
    parser.add_argument("--file", type=Path, help="Encrypted backup input or new output file")
    args = parser.parse_args()
    client = Client(getpass.getpass("Paired application token (not the vault password): "), args.url, args.ca_file)
    if args.command in ("register", "authenticate"):
        if args.options is None or args.options.stat().st_size > 65536:
            parser.error("A bounded --options JSON file is required")
        result = client.ceremony(args.command, json.loads(args.options.read_text(encoding="utf-8")))
    elif args.command == "capabilities":
        result = client.request("GET", "/v1/capabilities")
    elif args.command == "lock":
        result = client.request("POST", "/v1/vault/lock", {})
    elif args.command in ("unlock", "list"):
        result = client.complete(client.request("POST", "/v1/vault/unlock" if args.command == "unlock" else "/v1/credentials/query", {}))
    elif args.command == "import":
        if args.file is None or args.file.stat().st_size > 64 * 1024 * 1024:
            parser.error("A bounded encrypted backup --file is required")
        result = client.complete(client.request("POST", "/v1/backups/import", args.file.read_bytes(), binary=True))
    else:
        if args.file is None or args.file.exists():
            parser.error("Choose a new output --file; existing files are never overwritten")
        data, state = client.complete(client.request("POST", "/v1/backups/export", {}))
        with args.file.open("xb") as output:
            output.write(data)
        result = {"saved": str(args.file), "backupState": state}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
