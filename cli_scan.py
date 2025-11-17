#!/usr/bin/env python3
"""
CLI para WebAuditX - Ejecuta escaneo y genera reporte HTML/JSON
Uso:
  python cli_scan.py https://example.com --subdomains --source /ruta/al/codigo
"""
import argparse, json, os
from scanner import WebScanner
from report import generate_report_html

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('url')
    p.add_argument('--subdomains', action='store_true')
    p.add_argument('--source', help='Ruta local para análisis SAST (opcional)')
    args = p.parse_args()

    scanner = WebScanner(args.url, include_subdomains=args.subdomains)
    results = scanner.run_all_tests(source_path=args.source)
    outdir = os.path.join(os.getcwd(), 'reports')
    os.makedirs(outdir, exist_ok=True)
    json_path = os.path.join(outdir, f"webauditx_{results.get('hostname')}_{results.get('timestamp')}.json")
    with open(json_path, 'w', encoding='utf-8') as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)
    html = generate_report_html(results, out_dir=outdir)
    print("[+] JSON guardado en:", json_path)
    print("[+] HTML generado en:", html)
