"""Comprobaciones de configuración: headers y SSL (certificado)."""
import ssl, socket, re
from urllib.parse import urlparse

REQUIRED_HEADERS = ['Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Strict-Transport-Security','Referrer-Policy']

def check_security_headers(headers):
    result = {'missing_headers': [], 'present_headers': {}}
    for h in REQUIRED_HEADERS:
        if h in headers:
            result['present_headers'][h] = headers[h]
        else:
            result['missing_headers'].append(h)
    server = headers.get('Server')
    if server and re.search(r'apache|nginx|iis', server, re.IGNORECASE):
        result['server_disclosure'] = server
    return result

def check_ssl_info(url):
    parsed = urlparse(url)
    hostname = parsed.netloc or parsed.path
    if ':' in hostname:
        hostname = hostname.split(':')[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return {'subject': cert.get('subject'), 'issuer': cert.get('issuer'), 'notBefore': cert.get('notBefore'), 'notAfter': cert.get('notAfter')}
    except Exception as e:
        return {'error': str(e)}
