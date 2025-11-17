"""Análisis estático simple: busca patrones potencialmente inseguros en archivos locales.
Para una auditoría real se usaría SonarQube, Semgrep o SAST comerciales.
"""
import os, re

PATTERNS = {
    'hardcoded_password': re.compile(r'(password\s*=\s*["\'].*["\'])', re.IGNORECASE),
    'eval_usage': re.compile(r'\beval\s*\('),
    'exec_usage': re.compile(r'\bexec\s*\('),
    'sql_concat': re.compile(r'\bSELECT\s+.*\+\s*', re.IGNORECASE)
}

def simple_source_check(path=None):
    summary = {'files_scanned': 0, 'issues': []}
    if not path:
        summary['note'] = 'No se proporcionó ruta local para análisis de código. Ejecuta simple_source_check(path) para revisar un repo local.'
        return summary
    for root, dirs, files in os.walk(path):
        for f in files:
            if f.endswith(('.py','.js','.php')):
                full = os.path.join(root,f)
                try:
                    with open(full,'r',encoding='utf-8',errors='ignore') as fh:
                        txt = fh.read()
                        summary['files_scanned'] += 1
                        for name,pat in PATTERNS.items():
                            for m in pat.finditer(txt):
                                snippet = txt[max(0,m.start()-60):m.end()+60].replace('\n',' ')
                                summary['issues'].append({'file': full, 'pattern': name, 'snippet': snippet[:300]})
                except Exception:
                    continue
    return summary
