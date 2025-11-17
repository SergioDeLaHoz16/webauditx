#!/usr/bin/env python3
"""
scanner.py - WebAuditX scanner profesional (versión ajustada para reducir falsos positivos)
Principales cambios:
 - DAST solo prueba enlaces internos (mismo hostname).
 - Forms que apuntan a dominios externos son ignorados.
 - Scan de directorios marca 'accessible' y 403 ya no se considera exposición.
 - Clasificación de riesgos valida status_code/accessible antes de marcar directorios sensibles.
"""
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
import ssl, socket, datetime, re, json, os
import tldextract
import base64

# Desactivar warnings de certificados en dev (no recomendado en prod)
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Payloads mejorados para DAST
SQL_PAYLOADS = [
    "' OR '1'='1", '" OR "1"="1', " OR 1=1--",
    "' UNION SELECT NULL--", "admin'--", "1' OR '1'='1"
]
XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"\'><svg/onload=alert(1)>',
    '<img src=x onerror=alert(1)>',
    'javascript:alert(1)',
    '<body onload=alert(1)>'
]
PATH_TRAVERSAL_PAYLOADS = [
    '../../../etc/passwd', '..\\..\\..\\windows\\system32\\config\\sam',
    '....//....//etc/passwd', '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd'
]
COMMON_DIRECTORIES = [
    'admin', 'administrator', 'login', 'wp-admin', 'wp-login.php',
    'phpmyadmin', 'config', '.git', '.env', 'backup', 'backups',
    'api', 'api/v1', 'api/docs', 'swagger', 'graphql', 'robots.txt',
    'sitemap.xml', '.well-known/security.txt', 'test', 'dev', 'staging'
]

class WebScanner:
    def __init__(self, url, include_subdomains=False, timeout=12):
        if not url.startswith('http'):
            url = 'https://' + url
        self.url = url.rstrip('/')
        self.parsed = urlparse(self.url)
        self.hostname = self.parsed.hostname
        self.include_subdomains = include_subdomains
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'WebAuditX/0.3 (educational)'})
        self.timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    def is_internal(self, candidate_url):
        """Devuelve True si candidate_url pertenece al mismo hostname objetivo."""
        try:
            p = urlparse(candidate_url)
            # Vacíos o relativos se consideran internos después de urljoin
            netloc = p.netloc
            if not netloc:
                return True
            # Comparar hostnames (sin puerto)
            host = netloc.split(':')[0]
            return host == self.hostname
        except Exception:
            return False

    # ------------------------------
    # Reconocimiento / Inventario
    # ------------------------------
    def enumerate_subdomains_crtsh(self):
        try:
            q = f"%25.{self.hostname}"
            url = f"https://crt.sh/?q={q}&output=json"
            r = requests.get(url, timeout=10)
            entries = r.json()
            subdomains = set()
            for e in entries:
                name = e.get('name_value', '')
                for n in name.splitlines():
                    if '*' not in n:
                        subdomains.add(n.strip())
            return {'count': len(subdomains), 'samples': list(subdomains)[:20]}
        except Exception as e:
            return {'error': f'crt.sh failed: {e}'}

    def detect_technologies(self, html_text=None, headers=None):
        try:
            techs = []
            versions = {}
            text = (html_text or "").lower()
            hdrs = {k.lower(): v.lower() for k, v in (headers or {}).items()}

            server = hdrs.get('server', '')
            powered_by = hdrs.get('x-powered-by', '')

            if 'nginx' in server:
                techs.append('Nginx')
                if re.search(r'nginx/([\d.]+)', server):
                    versions['Nginx'] = re.search(r'nginx/([\d.]+)', server).group(1)
            if 'apache' in server:
                techs.append('Apache')
                if re.search(r'apache/([\d.]+)', server):
                    versions['Apache'] = re.search(r'apache/([\d.]+)', server).group(1)
            if 'iis' in server:
                techs.append('IIS')

            if 'php' in powered_by or 'php' in server or 'php/' in text:
                techs.append('PHP')
                if re.search(r'php/([\d.]+)', powered_by + server):
                    versions['PHP'] = re.search(r'php/([\d.]+)', powered_by + server).group(1)

            if 'wp-content' in text or 'wp-includes' in text or 'wordpress' in text:
                techs.append('WordPress')

            if 'moodle' in text:
                techs.append('Moodle')

            if 'drupal' in text or 'drupal.settings' in text:
                techs.append('Drupal')

            if 'laravel' in text or 'laravel_session' in (hdrs.get('set-cookie', '') or ''):
                techs.append('Laravel')

            if 'django' in text or 'csrftoken' in (hdrs.get('set-cookie', '') or ''):
                techs.append('Django')

            if 'react' in text or 'react-dom' in text or '__react' in text:
                techs.append('React')
            if 'vue' in text or '__vue__' in text:
                techs.append('Vue.js')
            if 'angular' in text or 'ng-' in text:
                techs.append('Angular')

            if 'cloudflare' in server or 'cf-ray' in hdrs:
                techs.append('Cloudflare')
            if 'cloudfront' in server or 'x-amz-cf-id' in hdrs:
                techs.append('AWS CloudFront')

            if 'mysql' in text or 'mysqli' in text:
                techs.append('MySQL')
            if 'postgresql' in text or 'postgres' in text:
                techs.append('PostgreSQL')

            return {'technologies': list(set(techs)), 'versions': versions}
        except Exception as e:
            return {'error': str(e), 'technologies': []}

    # ------------------------------
    # Disponibilidad / performance
    # ------------------------------
    def check_availability(self):
        try:
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            return {'status_code': r.status_code, 'ok': r.ok, 'final_url': r.url}
        except Exception as e:
            return {'error': str(e)}

    def check_response_time(self):
        try:
            start = datetime.datetime.utcnow()
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            elapsed = (datetime.datetime.utcnow() - start).total_seconds()
            return {'response_time_ms': int(elapsed * 1000)}
        except Exception as e:
            return {'error': str(e)}

    # ------------------------------
    # SSL / TLS
    # ------------------------------
    def check_ssl_certificate(self):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, 443), timeout=7) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol = ssock.version()

                    not_after = cert.get('notAfter')
                    not_before = cert.get('notBefore')

                    try:
                        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp - datetime.datetime.utcnow()).days
                    except Exception:
                        days_left = None

                    expiring_soon = days_left is not None and days_left < 30
                    tls_secure = protocol in ('TLSv1.2', 'TLSv1.3')

                    return {
                        'valid': True,
                        'notAfter': not_after,
                        'notBefore': not_before,
                        'expires_in_days': days_left,
                        'expiring_soon': expiring_soon,
                        'protocol': protocol,
                        'cipher': cipher[0] if cipher else None,
                        'tls_secure': tls_secure
                    }
        except Exception as e:
            return {'valid': False, 'error': str(e)}

    # ------------------------------
    # Cabeceras y cookies
    # ------------------------------
    def check_security_headers(self):
        try:
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            headers = r.headers
            keys = [
                'Content-Security-Policy',
                'Strict-Transport-Security',
                'X-Frame-Options',
                'X-Content-Type-Options',
                'Referrer-Policy',
                'Permissions-Policy',
                'X-XSS-Protection',
                'Public-Key-Pins'
            ]

            present = {}
            values = {}
            issues = []

            for k in keys:
                present[k] = k in headers
                if k in headers:
                    values[k] = headers[k]
                    if k == 'X-Frame-Options' and headers[k].upper() not in ('DENY', 'SAMEORIGIN'):
                        issues.append(f'{k} con valor no recomendado: {headers[k]}')
                    if k == 'Strict-Transport-Security':
                        if 'max-age' not in headers[k].lower():
                            issues.append(f'{k} sin max-age definido')
                        elif 'includeSubDomains' not in headers[k]:
                            issues.append(f'{k} sin includeSubDomains')

            cookie_details = []
            set_cookie_header = headers.get('Set-Cookie', '')
            set_cookie_headers = []

            if not set_cookie_header:
                for cookie in r.cookies:
                    cookie_info = {
                        'name': cookie.name,
                        'secure': cookie.secure if hasattr(cookie, 'secure') else False,
                        'httponly': cookie.has_nonstandard_attr('HttpOnly') if hasattr(cookie, 'has_nonstandard_attr') else False,
                        'samesite': getattr(cookie, 'same_site', None)
                    }
                    cookie_details.append(cookie_info)
            else:
                set_cookie_headers = [set_cookie_header]

            for set_cookie in set_cookie_headers:
                if not set_cookie:
                    continue
                cookie_info = {
                    'secure': 'secure' in set_cookie.lower(),
                    'httponly': 'httponly' in set_cookie.lower(),
                    'samesite': None
                }
                samesite_match = re.search(r'samesite=(\w+)', set_cookie, re.IGNORECASE)
                if samesite_match:
                    cookie_info['samesite'] = samesite_match.group(1).lower()
                else:
                    cookie_info['samesite'] = 'none'

                if not cookie_info['secure']:
                    issues.append('Cookie sin flag Secure')
                if not cookie_info['httponly']:
                    issues.append('Cookie sin flag HttpOnly')
                if cookie_info['samesite'] not in ('strict', 'lax'):
                    issues.append(f'Cookie con SameSite={cookie_info["samesite"]} (debería ser Strict o Lax)')

                cookie_details.append(cookie_info)

            server_info = headers.get('Server', '')
            if server_info:
                values['Server'] = server_info

            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                values['X-Powered-By'] = powered_by
                issues.append('X-Powered-By expone información de la tecnología')

            return {
                'headers_present': present,
                'header_values': values,
                'cookie_details': cookie_details,
                'issues': issues,
                'raw_headers': dict(headers)
            }
        except Exception as e:
            return {'error': str(e)}

    # ------------------------------
    # Links / metadata / accesibilidad
    # ------------------------------
    def extract_links_and_metadata(self):
        try:
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            all_links = []
            internal = []
            external = []
            for a in soup.find_all('a', href=True):
                href = a.get('href')
                full = urljoin(self.url, href)
                all_links.append(full)
                if urlparse(full).netloc.split(':')[0] == self.hostname:
                    internal.append(full)
                else:
                    external.append(full)
            title = soup.title.string.strip() if soup.title else ''
            desc = soup.find('meta', attrs={'name': 'description'})
            desc_txt = desc['content'] if desc and desc.get('content') else ''
            images = soup.find_all('img')
            missing_alt = [i.get('src') for i in images if not i.get('alt')]
            return {
                'title': title,
                'description': desc_txt,
                'internal_links_count': len(internal),
                'external_links_count': len(external),
                'sample_internal': internal[:8],
                'sample_external': external[:8],
                'total_images': len(images),
                'images_missing_alt': len(missing_alt),
                'sample_images_missing_alt': missing_alt[:6]
            }
        except Exception as e:
            return {'error': str(e)}

    # ------------------------------
    # Escaneo de directorios comunes
    # ------------------------------
    def scan_common_directories(self, max_dirs=30):
        found = []
        tested = 0
        for directory in COMMON_DIRECTORIES[:max_dirs]:
            tested += 1
            test_url = urljoin(self.url + '/', directory)
            try:
                r = self.session.get(test_url, timeout=5, verify=False, allow_redirects=False)
                # consideramos varios códigos, pero marcamos accessible solo si no es 403
                accessible = False
                if r.status_code in (200,):
                    accessible = True
                elif r.status_code in (301,302):
                    # si redirige, comprobar si redirige al mismo dominio
                    loc = r.headers.get('Location', '')
                    if not loc:
                        accessible = True
                    else:
                        loc_full = urljoin(test_url, loc)
                        if urlparse(loc_full).netloc.split(':')[0] == self.hostname:
                            accessible = True
                        else:
                            accessible = False
                else:
                    # 403 u otros no considerados accesibles
                    accessible = False

                if r.status_code in (200, 301, 302, 403):
                    found.append({
                        'path': directory,
                        'status_code': r.status_code,
                        'url': test_url,
                        'size': len(r.content) if r.content else 0,
                        'accessible': accessible
                    })
            except Exception:
                continue
        return {'tested': tested, 'found': found, 'count': len(found)}

    # ------------------------------
    # Detección de información sensible
    # ------------------------------
    def detect_sensitive_information(self, html_text=None):
        if not html_text:
            try:
                r = self.session.get(self.url, timeout=self.timeout, verify=False)
                html_text = r.text
            except Exception:
                return {'error': 'No se pudo obtener el HTML'}

        findings = []
        text = html_text

        patterns = {
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
            'ip_address': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
            'api_key': re.compile(r'(api[_-]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_-]{20,})["\']?', re.IGNORECASE),
            'aws_key': re.compile(r'(AKIA[0-9A-Z]{16})'),
            'private_key': re.compile(r'-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----'),
            'password': re.compile(r'(password|passwd|pwd)\s*[=:]\s*["\']?([^"\'\s]{3,})["\']?', re.IGNORECASE),
            'credit_card': re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b'),
            'jwt_token': re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
        }

        for pattern_name, pattern in patterns.items():
            matches = pattern.findall(text)
            if matches:
                sample_matches = matches[:3] if isinstance(matches[0], (str, tuple)) else matches[:3]
                findings.append({
                    'type': pattern_name,
                    'count': len(matches),
                    'samples': sample_matches[:3]
                })

        comment_pattern = re.compile(r'<!--.*?-->', re.DOTALL)
        comments = comment_pattern.findall(text)
        if comments:
            sensitive_comments = [c for c in comments if any(word in c.lower() for word in ['password', 'key', 'secret', 'token', 'api'])]
            if sensitive_comments:
                findings.append({
                    'type': 'sensitive_comments',
                    'count': len(sensitive_comments),
                    'samples': sensitive_comments[:2]
                })

        return {'findings': findings, 'total': len(findings)}

    # ------------------------------
    # DAST mejorado (params + forms + path traversal)
    # ------------------------------
    def basic_dast_tests(self, max_urls=40):
        findings = []
        try:
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            # Collect hrefs with query params (solo internos)
            urls = set()
            for a in soup.find_all('a', href=True):
                href = a['href']
                if href.startswith('#') or href.startswith('mailto:') or href.startswith('javascript:'):
                    continue
                full = urljoin(self.url, href)
                if not self.is_internal(full):
                    continue
                urls.add(full)
            urls = list(urls)[:max_urls]

            for u in urls:
                parsed = urlparse(u)
                qs = parse_qs(parsed.query)
                if qs:
                    # reconstruir query por cada parámetro con payload
                    for param, vals in qs.items():
                        original = vals[0] if vals else ''
                        for payload in SQL_PAYLOADS + XSS_PAYLOADS:
                            new_qs = qs.copy()
                            new_qs[param] = [payload]
                            new_query = urlencode({k: v[0] for k, v in new_qs.items()}, doseq=False)
                            test_parsed = parsed._replace(query=new_query)
                            test_url = urlunparse(test_parsed)
                            try:
                                tr = self.session.get(test_url, timeout=self.timeout, verify=False)
                                text = tr.text or ''
                                # comprobar reflejo exacto del payload (evitar coincidencias en enlaces externos previos)
                                if payload in text:
                                    findings.append({'url': test_url, 'param': param, 'payload': payload, 'issue': 'reflected_payload'})
                                if re.search(r'sql syntax|mysql|syntax error|unclosed quotation mark', text, re.IGNORECASE):
                                    findings.append({'url': test_url, 'param': param, 'payload': payload, 'issue': 'sql_error'})
                            except Exception:
                                continue

            # Forms: enviar solo a forms internos (mismo hostname)
            for f in soup.find_all('form'):
                action = f.get('action') or self.url
                target = urljoin(self.url, action)
                if not self.is_internal(target):
                    continue  # NO probar forms que apunten a terceros
                method = (f.get('method') or 'get').lower()
                inputs = { (i.get('name') or i.get('id') or 'input'): 'test' for i in f.find_all('input') if (i.get('name') or i.get('id') or i.get('type'))}
                for name in list(inputs.keys())[:3]:
                    for payload in XSS_PAYLOADS:
                        data = inputs.copy()
                        data[name] = payload
                        try:
                            if method == 'post':
                                tr = self.session.post(target, data=data, timeout=self.timeout, verify=False)
                            else:
                                tr = self.session.get(target, params=data, timeout=self.timeout, verify=False)
                            if payload in (tr.text or ''):
                                findings.append({'form_action': target, 'param': name, 'payload': payload, 'issue': 'form_reflected_xss'})
                        except Exception:
                            continue

            # Path traversal tests (solo en rutas internas)
            for u in urls[:10]:
                parsed = urlparse(u)
                path = parsed.path
                if path and len(path.split('/')) > 2:
                    for payload in PATH_TRAVERSAL_PAYLOADS[:2]:
                        test_path = path + payload
                        test_url = f"{parsed.scheme}://{parsed.netloc}{test_path}"
                        if not self.is_internal(test_url):
                            continue
                        try:
                            tr = self.session.get(test_url, timeout=5, verify=False)
                            if any(indicator in (tr.text or '').lower() for indicator in ['root:', 'bin/bash', '[boot loader]', 'mysql']):
                                findings.append({
                                    'url': test_url,
                                    'payload': payload,
                                    'issue': 'possible_path_traversal'
                                })
                        except Exception:
                            continue

            return findings
        except Exception as e:
            return [{'error': str(e)}]

    # ------------------------------
    # SAST simple (busca patterns) si se pasa ruta local
    # ------------------------------
    def simple_sast_scan(self, source_path=None, max_files=500):
        if not source_path:
            return {'note': 'No se proporcionó ruta local para SAST (source_path).'}
        issues = []
        cnt = 0

        security_patterns = {
            'hardcoded_password': re.compile(r'password\s*=\s*[\'"][^\'"]+[\'"]', re.IGNORECASE),
            'hardcoded_api_key': re.compile(r'(api[_-]?key|apikey)\s*=\s*[\'"][^\'"]+[\'"]', re.IGNORECASE),
            'hardcoded_secret': re.compile(r'(secret|token)\s*=\s*[\'"][^\'"]+[\'"]', re.IGNORECASE),
            'eval_usage': re.compile(r'\beval\s*\(', re.IGNORECASE),
            'sql_injection_risk': re.compile(r'\.(query|execute)\s*\(\s*["\'].*%[sd]', re.IGNORECASE),
            'dangerous_deserialization': re.compile(r'(pickle|yaml|json)\.(load|loads)\s*\(', re.IGNORECASE),
            'command_injection': re.compile(r'(os\.system|subprocess\.call|exec|shell_exec)\s*\(', re.IGNORECASE),
            'weak_crypto': re.compile(r'(md5|sha1)\s*\(', re.IGNORECASE),
            'insecure_random': re.compile(r'random\.(randint|choice)\s*\(', re.IGNORECASE),
            'xss_risk': re.compile(r'\.innerHTML\s*=|document\.write\s*\(', re.IGNORECASE)
        }

        for root, dirs, files in os.walk(source_path):
            dirs[:] = [d for d in dirs if d not in ('.git', 'node_modules', '__pycache__', '.venv', 'venv', 'env')]
            for f in files:
                if cnt > max_files:
                    break
                if f.endswith(('.py', '.js', '.php', '.java', '.rb', '.ts', '.jsx', '.tsx')):
                    cnt += 1
                    full = os.path.join(root, f)
                    try:
                        with open(full, 'r', encoding='utf-8', errors='ignore') as fh:
                            txt = fh.read()
                            for pattern_name, pattern in security_patterns.items():
                                matches = pattern.findall(txt)
                                if matches:
                                    issues.append({
                                        'file': full,
                                        'issue': pattern_name,
                                        'line_count': len(matches)
                                    })
                    except Exception:
                        continue
        return {'files_scanned': cnt, 'issues_found': issues, 'total_issues': len(issues)}

    # ------------------------------
    # Clasificación de riesgos y recomendaciones (heurístico)
    # ------------------------------
    def classify_risks(self, aggregate):
        high = []
        medium = []
        low = []
        recs = []

        hdrs = aggregate.get('security_headers', {})
        if isinstance(hdrs, dict) and not hdrs.get('error'):
            headers_present = hdrs.get('headers_present', {})
            issues = hdrs.get('issues', [])

            if not headers_present.get('Strict-Transport-Security', False):
                high.append('Missing HSTS (Strict-Transport-Security)')
                recs.append('Agregar Strict-Transport-Security con max-age>=31536000 e includeSubDomains.')
            elif 'max-age' not in str(hdrs.get('header_values', {}).get('Strict-Transport-Security', '')).lower():
                medium.append('HSTS sin max-age definido')
                recs.append('Configurar max-age en Strict-Transport-Security (recomendado: 31536000).')

            if not headers_present.get('Content-Security-Policy', False):
                medium.append('No Content-Security-Policy')
                recs.append('Definir Content-Security-Policy para mitigar XSS y otros ataques de inyección.')

            if not headers_present.get('X-Frame-Options', False):
                medium.append('Missing X-Frame-Options')
                recs.append('Añadir X-Frame-Options: DENY o SAMEORIGIN para prevenir clickjacking.')

            if not headers_present.get('X-Content-Type-Options', False):
                medium.append('Missing X-Content-Type-Options')
                recs.append('Añadir X-Content-Type-Options: nosniff para prevenir MIME sniffing.')

            for issue in issues:
                if 'Cookie sin flag Secure' in issue or 'Cookie sin flag HttpOnly' in issue:
                    high.append(issue)
                    recs.append('Configurar todas las cookies con flags Secure y HttpOnly.')
                elif 'SameSite' in issue:
                    medium.append(issue)
                    recs.append('Configurar SameSite=Strict o Lax en todas las cookies.')
                elif 'X-Powered-By' in issue:
                    low.append(issue)
                    recs.append('Ocultar header X-Powered-By para no exponer información de tecnologías.')

        findings = aggregate.get('dast', [])
        if findings and not (len(findings) == 1 and findings[0].get('error')):
            for f in findings:
                if isinstance(f, dict):
                    issue_type = f.get('issue', '')
                    if issue_type == 'sql_error':
                        high.append(f"Posible vulnerabilidad SQL Injection en {f.get('url', 'URL desconocida')}")
                        recs.append('Revisar parámetros y usar consultas parametrizadas (prepared statements). Validar y sanitizar todas las entradas.')
                    elif 'xss' in issue_type.lower() or 'reflected' in issue_type.lower():
                        medium.append(f"Posible XSS reflejado en {f.get('url') or f.get('form_action', 'URL desconocida')}")
                        recs.append('Sanitizar/escapar todos los outputs del usuario. Implementar Content-Security-Policy.')
                    elif 'path_traversal' in issue_type.lower():
                        high.append(f"Posible Path Traversal en {f.get('url', 'URL desconocida')}")
                        recs.append('Validar y sanitizar rutas de archivos. Usar rutas canónicas y whitelist de archivos permitidos.')

        sslc = aggregate.get('ssl_certificate', {})
        if isinstance(sslc, dict):
            if not sslc.get('valid', False):
                high.append('Certificado SSL inválido o no disponible')
                recs.append('Instalar certificado SSL válido. Usar Let\'s Encrypt o un CA confiable.')
            else:
                if sslc.get('expiring_soon', False):
                    days = sslc.get('expires_in_days', 0)
                    medium.append(f'Certificado SSL próximo a expirar ({days} días restantes)')
                    recs.append(f'Renovar certificado SSL antes de que expire (queda {days} días).')
                if not sslc.get('tls_secure', True):
                    high.append(f'Versión TLS insegura: {sslc.get("protocol", "desconocida")}')
                    recs.append('Configurar servidor para usar solo TLS 1.2 o superior. Deshabilitar SSLv3, TLS 1.0 y TLS 1.1.')

        sensitive = aggregate.get('sensitive_information', {})
        if isinstance(sensitive, dict) and sensitive.get('total', 0) > 0:
            findings_list = sensitive.get('findings', [])
            for finding in findings_list:
                ftype = finding.get('type', '')
                if ftype in ('api_key', 'aws_key', 'private_key', 'password'):
                    high.append(f'Información sensible expuesta: {ftype} ({finding.get("count", 0)} instancias)')
                    recs.append(f'Remover inmediatamente {ftype} del código fuente y HTML. Usar variables de entorno o servicios de gestión de secretos.')
                elif ftype in ('email', 'ip_address'):
                    medium.append(f'Información potencialmente sensible expuesta: {ftype}')
                    recs.append(f'Revisar si es necesario exponer {ftype} públicamente. Considerar ofuscar o remover.')

        dirs = aggregate.get('common_directories', {})
        if isinstance(dirs, dict) and dirs.get('count', 0) > 0:
            found_dirs = dirs.get('found', [])
            # Solo considerar sensibles si son accesibles (no 403) y path es crítico
            sensitive_paths = ('.git', '.env', 'config', 'backup', 'backups', 'phpmyadmin')
            sensitive_dirs = [d for d in found_dirs if d.get('path') in sensitive_paths and d.get('accessible', False)]
            if sensitive_dirs:
                high.append(f'Directorios sensibles accesibles: {", ".join([d["path"] for d in sensitive_dirs[:3]])}')
                recs.append('Restringir acceso a directorios sensibles mediante .htaccess, nginx config o firewall. Usar autenticación.')
            else:
                medium.append(f'Directorios comunes encontrados: {len([d for d in found_dirs if d.get("accessible", False)])} accesibles')
                recs.append('Revisar si estos directorios deben ser accesibles públicamente. Implementar restricciones de acceso.')

        sast = aggregate.get('sast', {})
        if isinstance(sast, dict) and sast.get('total_issues', 0) > 0:
            issues_list = sast.get('issues_found', [])
            critical_issues = [i for i in issues_list if i.get('issue') in ('hardcoded_password', 'hardcoded_api_key', 'hardcoded_secret', 'command_injection')]
            if critical_issues:
                high.append(f'Problemas críticos de seguridad en código: {len(critical_issues)} encontrados')
                recs.append('Revisar y corregir código con credenciales hardcodeadas o funciones peligrosas. Usar variables de entorno.')
            else:
                medium.append(f'Problemas de seguridad en código: {sast.get("total_issues")} encontrados')
                recs.append('Revisar código para vulnerabilidades. Implementar mejores prácticas de seguridad.')

        acc = aggregate.get('links_and_metadata', {})
        if isinstance(acc, dict) and acc.get('images_missing_alt', 0) > 0:
            missing_count = acc.get('images_missing_alt', 0)
            low.append(f'Imágenes sin atributo alt ({missing_count} imágenes)')
            recs.append('Añadir atributos alt descriptivos en todas las imágenes para mejorar accesibilidad y SEO.')

        return {
            'high': list(set(high)),
            'medium': list(set(medium)),
            'low': list(set(low)),
            'recommendations': list(set(recs))
        }

    # ------------------------------
    # Sitemap / robots
    # ------------------------------
    def check_sitemap_robots(self):
        out = {}
        try:
            r = self.session.get(urljoin(self.url, '/robots.txt'), timeout=6, verify=False)
            out['robots_txt'] = (r.status_code == 200)
        except Exception:
            out['robots_txt'] = False
        try:
            r2 = self.session.get(urljoin(self.url, '/sitemap.xml'), timeout=6, verify=False)
            out['sitemap_xml'] = (r2.status_code == 200)
        except Exception:
            out['sitemap_xml'] = False
        return out

    # ------------------------------
    # RUN ALL TESTS (orquestador)
    # ------------------------------
    def run_all_tests(self, source_path=None):
        results = {
            'url': self.url,
            'hostname': self.hostname,
            'timestamp': self.timestamp,
        }
        results['availability'] = self.check_availability()
        results['response_time'] = self.check_response_time()
        results['ssl_certificate'] = self.check_ssl_certificate()
        results['security_headers'] = self.check_security_headers()
        results['links_and_metadata'] = self.extract_links_and_metadata()

        try:
            r = self.session.get(self.url, timeout=self.timeout, verify=False)
            html_text = r.text
            headers = r.headers
        except Exception:
            html_text = None
            headers = None

        results['technologies'] = self.detect_technologies(html_text=html_text, headers=headers)
        results['dast'] = self.basic_dast_tests()
        results['common_directories'] = self.scan_common_directories()
        results['sensitive_information'] = self.detect_sensitive_information(html_text=html_text)
        results['site_files'] = self.check_sitemap_robots()

        if self.include_subdomains:
            results['subdomains'] = self.enumerate_subdomains_crtsh()
        else:
            results['subdomains'] = {'note': 'Subdominios no solicitados (include_subdomains=False)'}

        if source_path:
            results['sast'] = self.simple_sast_scan(source_path)
        else:
            results['sast'] = {'note': 'No se proporcionó source_path para SAST.'}

        results['risk_summary'] = self.classify_risks({
            'security_headers': results.get('security_headers'),
            'dast': results.get('dast'),
            'ssl_certificate': results.get('ssl_certificate'),
            'links_and_metadata': results.get('links_and_metadata'),
            'sensitive_information': results.get('sensitive_information'),
            'common_directories': results.get('common_directories'),
            'sast': results.get('sast'),
        })
        return results
