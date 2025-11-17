#!/usr/bin/env python3
from jinja2 import Template
import os, datetime, json

TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>WebAuditX Report - {{host}}</title>
  <style>
    body{font-family:Arial,Helvetica,sans-serif;max-width:1000px;margin:20px auto;}
    h1,h2{color:#333}
    .ok{color:green}.warn{color:orange}.bad{color:red}
    pre{background:#f7f7f7;padding:8px;border-radius:6px}
    table{width:100%;border-collapse:collapse}
    th,td{border:1px solid #ddd;padding:8px;text-align:left}
    th{background:#f0f0f0}
  </style>
</head>
<body>
  <h1>WebAuditX - Report</h1>
  <p><strong>Host:</strong> {{host}} &nbsp; <strong>Fecha:</strong> {{date}}</p>

  <h2>Resumen</h2>
  <p><strong>URL:</strong> {{results.url}}</p>
  <p><strong>HTTP:</strong> {{results.availability.status_code if results.availability and results.availability.get('status_code') else 'N/A'}}</p>
  <p><strong>Response time (ms):</strong> {{results.response_time.response_time_ms if results.response_time and results.response_time.get('response_time_ms') else 'N/A'}}</p>
  <p><strong>SSL:</strong> {% if results.ssl_certificate.valid %}<span class="ok">Válido</span> (expira en {{results.ssl_certificate.expires_in_days}} días){% else %}<span class="bad">Inválido / Error</span>{% endif %}</p>

  <h2>Cabeceras de seguridad</h2>
  {% if results.security_headers and results.security_headers.get('headers_present') %}
    <table><tr><th>Header</th><th>Presente</th></tr>
    {% for k,v in results.security_headers.headers_present.items() %}
      <tr><td>{{k}}</td><td>{{'Sí' if v else 'No'}}</td></tr>
    {% endfor %}
    </table>
  {% else %}
    <pre>{{results.security_headers}}</pre>
  {% endif %}

  <h2>Links y metadata</h2>
  <p><strong>Título:</strong> {{results.links_and_metadata.title}}</p>
  <p><strong>Internal links:</strong> {{results.links_and_metadata.internal_links_count}}</p>
  <p><strong>External links:</strong> {{results.links_and_metadata.external_links_count}}</p>

  <h2>Detecciones tecnológicas</h2>
  <pre>{{results.technologies}}</pre>

  <h2>DAST - Hallazgos</h2>
  {% if results.dast %}
    {% if results.dast is iterable and results.dast|length > 0 and results.dast[0].get('error') is none %}
      <table><tr><th>URL/Form</th><th>Param</th><th>Payload</th><th>Issue</th></tr>
      {% for f in results.dast %}
        <tr>
          <td>{{f.get('url') or f.get('form_action')}}</td>
          <td>{{f.get('param') or ''}}</td>
          <td>{{f.get('payload') or ''}}</td>
          <td>{{f.get('issue') or ''}}</td>
        </tr>
      {% endfor %}
      </table>
    {% else %}
      <pre>{{results.dast}}</pre>
    {% endif %}
  {% else %}
    <p>No findings</p>
  {% endif %}

  <h2>Riesgos y recomendaciones</h2>
  <h3>Alta</h3><pre>{{results.risk_summary.high}}</pre>
  <h3>Media</h3><pre>{{results.risk_summary.medium}}</pre>
  <h3>Baja</h3><pre>{{results.risk_summary.low}}</pre>

  <h2>SAST (si aplica)</h2>
  <pre>{{results.sast}}</pre>

  <p style="margin-top:18px;font-size:0.9em;color:#666">Generado por WebAuditX - prototipo educativo</p>
</body>
</html>
"""

def generate_report_html(results, out_dir='reports'):
    os.makedirs(out_dir, exist_ok=True)
    host = results.get('hostname') or 'site'
    tmpl = Template(TEMPLATE)
    html = tmpl.render(results=results, host=host, date=datetime.datetime.utcnow().isoformat())
    fname = f"webauditx_report_{host}_{results.get('timestamp','')}.html"
    full = os.path.join(out_dir, fname)
    with open(full, 'w', encoding='utf-8') as fh:
        fh.write(html)
    return full
