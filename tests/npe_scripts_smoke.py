#!/usr/bin/env python3
"""Local, loopback-only smoke test for NPE script output.

Starts loopback listeners that emulate the protocols the NPE scripts probe,
runs ./build/bin/netpeek npe --script <name> --target 127.0.0.1 --ports <port>
and asserts each script produces non-empty output. No external hosts are
contacted. Run from the repository root after `make`.
"""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "bin", "netpeek")

def listener(handler, tls=False):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert = os.path.join(ROOT, "build", "npe-test-cert.pem")
        key = os.path.join(ROOT, "build", "npe-test-key.pem")
        ctx.load_cert_chain(cert, key)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            def handle(c=conn):
                try:
                    if ctx:
                        c = ctx.wrap_socket(c, server_side=True)
                    handler(c)
                except Exception:
                    pass
                finally:
                    try:
                        c.close()
                    except Exception:
                        pass
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return srv, port

def send_banner(text):
    def h(c):
        c.sendall(text.encode())
        try:
            c.recv(256)
        except Exception:
            pass
    return h

def http_handler(c):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = c.recv(4096)
        if not chunk:
            return
        data += chunk
    line = data.split(b"\r\n")[0].decode(errors="replace")
    method, path = (line.split() + ["GET", "/"])[:2]
    if method == "OPTIONS":
        c.sendall(b"HTTP/1.1 200 OK\r\nAllow: GET, HEAD, OPTIONS\r\nContent-Length: 0\r\n\r\n")
    elif path.startswith("/robots.txt"):
        body = b"User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml\n"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body)
    elif path.startswith("/sitemap.xml"):
        body = (b"<?xml version=\"1.0\"?><urlset>"
                b"<url><loc>http://127.0.0.1/a</loc></url>"
                b"<url><loc>http://127.0.0.1/b</loc></url></urlset>")
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body)
    elif path.startswith("/admin") or path.startswith("/login") or path.startswith("/api"):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    elif path.startswith("/.git"):
        c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
    else:
        body = b"<html><head><title>NetPeek Test Page</title></head><body>hi</body></html>"
        c.sendall(b"HTTP/1.1 200 OK\r\nServer: npe-test\r\nContent-Type: text/html\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body)

def mysql_handler(c):
    payload = b"\x0a" + b"8.0.36-test\x00" + b"\x01\x00\x00\x00" + b"abcdefgh" + b"\x00"
    header = len(payload).to_bytes(3, "little") + b"\x00"
    c.sendall(header + payload)

def redis_handler(c):
    data = c.recv(1024)
    if b"PING" in data:
        c.sendall(b"+PONG\r\n")
    elif b"INFO" in data:
        body = b"# Server\r\nredis_version:7.2.4\r\nos:TestOS\r\narch_bits:64\r\nuptime_in_seconds:42\r\n"
        c.sendall(b"$" + str(len(body)).encode() + b"\r\n" + body + b"\r\n")
    else:
        c.sendall(b"+OK\r\n")

def smtp_handler(c):
    c.sendall(b"220 npe-test ESMTP ready\r\n")
    data = c.recv(1024)
    if data.startswith(b"EHLO"):
        c.sendall(b"250-npe-test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")

def ftp_handler(c):
    c.sendall(b"220 npe-test FTP ready\r\n")
    for expect, reply in ((b"USER", b"331 Password required\r\n"), (b"PASS", b"230 Login successful\r\n")):
        data = c.recv(1024)
        if data.startswith(expect):
            c.sendall(reply)

def smb_handler(c):
    c.recv(4096)
    header = b"\x00\x00\x00\x46" + b"\xfeSMB" + b"\x00" * 60
    resp = bytearray(header + b"\x00" * 6)
    resp[72] = 0x11  # dialect low byte -> 0x0311
    resp[73] = 0x03
    c.sendall(bytes(resp))

def run(script, port, extra=None):
    argv = [BIN, "npe", "--script", script, "--target", "127.0.0.1", "--ports", str(port)]
    if extra:
        argv += extra
    p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=90)
    return p.returncode, p.stdout + p.stderr

def check(script, port, must_contain, extra=None):
    rc, out = run(script, port, extra)
    ok = rc == 0 and all(s in out for s in must_contain) and "with_output=0" not in out
    print(("PASS" if ok else "FAIL"), script)
    if not ok:
        print(out)
    return ok

def main():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", os.path.join(ROOT, "build", "npe-test-key.pem"),
                    "-out", os.path.join(ROOT, "build", "npe-test-cert.pem"),
                    "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)

    http_srv, http_port = listener(http_handler)
    tls_srv, tls_port = listener(http_handler, tls=True)
    ssh_srv, ssh_port = listener(send_banner("SSH-2.0-OpenSSH_9.6\r\n"))
    mysql_srv, mysql_port = listener(mysql_handler)
    redis_srv, redis_port = listener(redis_handler)
    smtp_srv, smtp_port = listener(smtp_handler)
    ftp_srv, ftp_port = listener(ftp_handler)
    smb_srv, smb_port = listener(smb_handler)
    vnc_srv, vnc_port = listener(send_banner("RFB 003.008\n"))
    telnet_srv, telnet_port = listener(send_banner("\xff\xfb\x01\xff\xfb\x03NTLMSSP-test"))
    whois_srv, whois_port = listener(send_banner("NetName: TEST-NET\n"))
    # silent listener: accepts but never replies (timeout-path checks)
    silent_srv, silent_port = listener(lambda c: None)

    results = []
    results.append(check("banner-grab", ssh_port, ["Banner: SSH-2.0-OpenSSH_9.6"]))
    results.append(check("ssh-version", ssh_port, ["SSH-2.0-OpenSSH_9.6"]))
    results.append(check("ssh-hostkey", ssh_port, ["SSH banner: SSH-2.0-OpenSSH_9.6"]))
    results.append(check("http-title", http_port, ["Title: NetPeek Test Page"]))
    results.append(check("http-headers", http_port, ["Server: npe-test"]))
    results.append(check("http-methods", http_port, ["Allowed methods: GET, HEAD, OPTIONS"]))
    results.append(check("http-robots", http_port, ["Disallow: /admin"]))
    results.append(check("http-sitemap", http_port, ["URLs found: 2"]))
    results.append(check("http-enum", http_port, ["/admin => 200"]))
    results.append(check("mysql-info", mysql_port, ["server_version: 8.0.36-test"]))
    results.append(check("redis-info", redis_port, ["ping: PONG", "redis_version: 7.2.4"]))
    results.append(check("smtp-commands", smtp_port, ["banner: 220 npe-test ESMTP ready", "starttls: true"]))
    results.append(check("ftp-anon", ftp_port, ["success: true"]))
    results.append(check("smb-os-discovery", smb_port, ["SMB endpoint reachable"]))
    results.append(check("smb-enum-shares", smb_port, ["protocol: SMB2"]))
    results.append(check("vnc-info", vnc_port, ["VNC: RFB 003.008"]))
    results.append(check("telnet-ntlm-info", telnet_port, ["NTLM marker found"]))
    results.append(check("whois-ip", whois_port, ["NetName: TEST-NET"]))
    results.append(check("ssl-cert", tls_port, ["Subject:", "Issuer:"]))
    results.append(check("ssl-enum-ciphers", tls_port, ["bits)"]))
    results.append(check("http-csrf-detect", http_port, ["check: http-csrf-detect"]))
    results.append(check("http-directory-enum", http_port, ["check: http-directory-enum"]))
    results.append(check("http-xss-detect", http_port, ["check: http-xss-detect"]))
    # failure/timeout paths must still produce non-empty diagnostics, quickly
    results.append(check("mysql-info", silent_port, ["MySQL probe failed"]))
    results.append(check("redis-info", silent_port, ["info: unavailable"]))
    results.append(check("smtp-commands", silent_port, ["banner_error"]))
    results.append(check("ftp-anon", silent_port, ["FTP anonymous probe failed"]))
    results.append(check("smb-enum-shares", silent_port, ["negotiate_error"]))
    results.append(check("vnc-info", silent_port, ["No VNC response"]))
    # dns-info regression check (loopback target; resolver answers localhost)
    results.append(check("dns-info", http_port, ["Target: 127.0.0.1"]))
    results.append(check("subenum", http_port, ["No subdomains found"]))
    results.append(check("dns-zone-transfer", http_port, ["AXFR denied or unavailable"]))
    results.append(check("snmp-info", http_port, ["SNMP sysinfo failed"]))

    for srv in (http_srv, tls_srv, ssh_srv, mysql_srv, redis_srv, smtp_srv,
                ftp_srv, smb_srv, vnc_srv, telnet_srv, whois_srv, silent_srv):
        srv.close()

    failed = results.count(False)
    print(f"{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
