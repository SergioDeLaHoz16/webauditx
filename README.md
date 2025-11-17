# WebAuditX - Herramienta de Auditoría Web (Prototipo)

**Descripción**: WebAuditX es una herramienta educativa y funcional para realizar auditorías web ligeras. Incluye módulos para discovery, escaneo básico, revisión de configuración (headers/SSL), análisis estático simple y generación de reportes HTML.

## Estructura
- app.py: Servidor Flask con interfaz mínima y API `/scan`.
- scanner.py: Módulo principal para ejecutar pruebas dinámicas (headers, forms, simple XSS/SQLi fuzzing heurístico).
- config_audit.py: Comprueba headers de seguridad y SSL/TLS (certificado).
- source_check.py: Chequeo estático simple (busca patrones inseguros en ficheros .js/.py/.php).
- report.py: Genera reporte HTML con resultados estructurados.
- cli_scan.py: Script CLI para ejecutar auditoría desde terminal.
- requirements.txt: Dependencias recomendadas.

> Importante: Este es un prototipo educativo. Para auditorías reales use herramientas reconocidas (OWASP ZAP, Burp Suite) y obtenga autorización legal para auditar sistemas de terceros.

## Uso (local)
1. Crear entorno virtual:
   ```bash
   python -m venv venv
   source venv/bin/activate   # Linux/macOS
   venv\Scripts\activate    # Windows
   pip install -r requirements.txt
   ```
2. Ejecutar servidor web:
   ```bash
   export FLASK_APP=app.py
   flask run
   ```
   Luego abrir `http://127.0.0.1:5000` y usar la UI para ingresar la URL a auditar.

3. Usar CLI:
   ```bash
   python cli_scan.py https://objetivo.local
   ```

## Notas de seguridad y legalidad
- No escanee sistemas sin autorización explícita.
- Este prototipo hace pruebas automatizadas simples y no reemplaza auditorías profesionales.
