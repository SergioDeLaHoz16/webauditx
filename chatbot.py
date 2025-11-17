#!/usr/bin/env python3
"""
chatbot.py - Asistente inteligente para interpretar resultados de auditoría
Analiza los resultados del scanner y proporciona interpretaciones y recomendaciones contextuales.
"""
import json
from datetime import datetime

class AuditChatbot:
    def __init__(self):
        self.context = {}
    
    def analyze_results(self, scan_results):
        """Analiza los resultados del escaneo y genera interpretación inteligente."""
        self.context = scan_results
        
        interpretation = {
            'overall_severity': self._calculate_overall_severity(),
            'summary': self._generate_summary(),
            'key_findings': self._identify_key_findings(),
            'priority_actions': self._get_priority_actions(),
            'security_score': self._calculate_security_score(),
            'detailed_analysis': self._detailed_analysis()
        }
        
        return interpretation
    
    def _calculate_overall_severity(self):
        """Calcula la severidad general basada en los riesgos encontrados."""
        risk_summary = self.context.get('risk_summary', {})
        high_count = len(risk_summary.get('high', []))
        medium_count = len(risk_summary.get('medium', []))
        low_count = len(risk_summary.get('low', []))
        
        if high_count > 0:
            return 'CRITICAL' if high_count >= 3 else 'HIGH'
        elif medium_count >= 3:
            return 'MEDIUM'
        elif medium_count > 0 or low_count > 0:
            return 'LOW'
        else:
            return 'INFO'
    
    def _generate_summary(self):
        """Genera un resumen ejecutivo de los hallazgos."""
        risk_summary = self.context.get('risk_summary', {})
        high = risk_summary.get('high', [])
        medium = risk_summary.get('medium', [])
        low = risk_summary.get('low', [])
        
        url = self.context.get('url', 'el sitio web')
        
        summary_parts = []
        
        if high:
            summary_parts.append(f"Se encontraron {len(high)} vulnerabilidades de ALTA prioridad que requieren atención inmediata.")
        
        if medium:
            summary_parts.append(f"Existen {len(medium)} problemas de seguridad de prioridad MEDIA que deben ser corregidos.")
        
        if low:
            summary_parts.append(f"Se identificaron {len(low)} problemas menores que pueden mejorarse.")
        
        # Información específica
        ssl = self.context.get('ssl_certificate', {})
        if not ssl.get('valid', True):
            summary_parts.append("El certificado SSL no es válido, lo que compromete la seguridad de las comunicaciones.")
        
        dast = self.context.get('dast', [])
        if dast and not (len(dast) == 1 and dast[0].get('error')):
            summary_parts.append(f"Se detectaron {len(dast)} posibles vulnerabilidades durante las pruebas dinámicas (DAST).")
        
        sensitive = self.context.get('sensitive_information', {})
        if sensitive.get('total', 0) > 0:
            summary_parts.append("Se encontró información sensible expuesta públicamente, lo cual es un riesgo crítico.")
        
        if not summary_parts:
            return f"El análisis de {url} no encontró problemas críticos de seguridad. Sin embargo, se recomienda revisar las recomendaciones para mejorar la postura de seguridad general."
        
        return f"Análisis de seguridad de {url}: " + " ".join(summary_parts)
    
    def _identify_key_findings(self):
        """Identifica los hallazgos más importantes."""
        findings = []
        
        # SSL Issues
        ssl = self.context.get('ssl_certificate', {})
        if not ssl.get('valid', True):
            findings.append({
                'category': 'SSL/TLS',
                'severity': 'HIGH',
                'finding': 'Certificado SSL inválido o no disponible',
                'impact': 'Las comunicaciones no están cifradas, exponiendo datos sensibles a interceptación.'
            })
        elif ssl.get('expiring_soon', False):
            findings.append({
                'category': 'SSL/TLS',
                'severity': 'MEDIUM',
                'finding': f'Certificado SSL próximo a expirar ({ssl.get("expires_in_days")} días)',
                'impact': 'El sitio puede quedar inaccesible cuando expire el certificado.'
            })
        
        # Security Headers
        headers = self.context.get('security_headers', {})
        if isinstance(headers, dict) and not headers.get('error'):
            headers_present = headers.get('headers_present', {})
            if not headers_present.get('Strict-Transport-Security', False):
                findings.append({
                    'category': 'Security Headers',
                    'severity': 'HIGH',
                    'finding': 'Falta header Strict-Transport-Security (HSTS)',
                    'impact': 'Los usuarios pueden ser víctimas de ataques de downgrade a HTTP no seguro.'
                })
            if not headers_present.get('Content-Security-Policy', False):
                findings.append({
                    'category': 'Security Headers',
                    'severity': 'MEDIUM',
                    'finding': 'Falta Content-Security-Policy',
                    'impact': 'Vulnerable a ataques XSS y otros tipos de inyección de código.'
                })
        
        # DAST Findings
        dast = self.context.get('dast', [])
        if dast and not (len(dast) == 1 and dast[0].get('error')):
            sql_issues = [f for f in dast if isinstance(f, dict) and f.get('issue') == 'sql_error']
            xss_issues = [f for f in dast if isinstance(f, dict) and 'xss' in f.get('issue', '').lower()]
            
            if sql_issues:
                findings.append({
                    'category': 'Vulnerabilidades',
                    'severity': 'CRITICAL',
                    'finding': f'Posible vulnerabilidad SQL Injection ({len(sql_issues)} instancias)',
                    'impact': 'Riesgo de acceso no autorizado a la base de datos y exposición de información sensible.'
                })
            
            if xss_issues:
                findings.append({
                    'category': 'Vulnerabilidades',
                    'severity': 'HIGH',
                    'finding': f'Posible vulnerabilidad XSS ({len(xss_issues)} instancias)',
                    'impact': 'Permite a atacantes ejecutar código malicioso en el navegador de los usuarios.'
                })
        
        # Sensitive Information
        sensitive = self.context.get('sensitive_information', {})
        if sensitive.get('total', 0) > 0:
            critical_types = [f for f in sensitive.get('findings', []) if f.get('type') in ('api_key', 'aws_key', 'private_key', 'password')]
            if critical_types:
                findings.append({
                    'category': 'Exposición de Datos',
                    'severity': 'CRITICAL',
                    'finding': 'Información sensible expuesta públicamente',
                    'impact': 'Credenciales y secretos accesibles pueden ser utilizados por atacantes para comprometer el sistema.'
                })
        
        # Common Directories
        dirs = self.context.get('common_directories', {})
        if dirs.get('count', 0) > 0:
            sensitive_dirs = [d for d in dirs.get('found', []) if d.get('path') in ('.git', '.env', 'config', 'backup', 'phpmyadmin')]
            if sensitive_dirs:
                findings.append({
                    'category': 'Configuración',
                    'severity': 'HIGH',
                    'finding': 'Directorios sensibles accesibles públicamente',
                    'impact': 'Puede exponer código fuente, configuraciones y backups a atacantes.'
                })
        
        return findings[:5]  # Top 5 hallazgos
    
    def _get_priority_actions(self):
        """Genera acciones prioritarias basadas en los hallazgos."""
        actions = []
        risk_summary = self.context.get('risk_summary', {})
        high_risks = risk_summary.get('high', [])
        
        # Prioridad 1: SSL
        ssl = self.context.get('ssl_certificate', {})
        if not ssl.get('valid', True):
            actions.append({
                'priority': 1,
                'action': 'Instalar o renovar certificado SSL válido',
                'reason': 'Sin SSL válido, todas las comunicaciones están expuestas.',
                'estimated_time': '1-2 horas'
            })
        
        # Prioridad 2: Información sensible
        sensitive = self.context.get('sensitive_information', {})
        if sensitive.get('total', 0) > 0:
            critical = [f for f in sensitive.get('findings', []) if f.get('type') in ('api_key', 'aws_key', 'private_key', 'password')]
            if critical:
                actions.append({
                    'priority': 2,
                    'action': 'Remover inmediatamente información sensible expuesta',
                    'reason': 'Credenciales expuestas pueden ser usadas por atacantes.',
                    'estimated_time': 'Inmediato'
                })
        
        # Prioridad 3: Vulnerabilidades críticas
        dast = self.context.get('dast', [])
        sql_issues = [f for f in dast if isinstance(f, dict) and f.get('issue') == 'sql_error'] if dast else []
        if sql_issues:
            actions.append({
                'priority': 3,
                'action': 'Corregir vulnerabilidades SQL Injection',
                'reason': 'Riesgo crítico de compromiso de base de datos.',
                'estimated_time': '1-3 días'
            })
        
        # Prioridad 4: Headers de seguridad
        headers = self.context.get('security_headers', {})
        if isinstance(headers, dict) and not headers.get('error'):
            if not headers.get('headers_present', {}).get('Strict-Transport-Security', False):
                actions.append({
                    'priority': 4,
                    'action': 'Implementar Strict-Transport-Security (HSTS)',
                    'reason': 'Previene ataques de downgrade y mejora la seguridad de las comunicaciones.',
                    'estimated_time': '30 minutos'
                })
        
        # Prioridad 5: Directorios sensibles
        dirs = self.context.get('common_directories', {})
        if dirs.get('count', 0) > 0:
            sensitive_dirs = [d for d in dirs.get('found', []) if d.get('path') in ('.git', '.env', 'config')]
            if sensitive_dirs:
                actions.append({
                    'priority': 5,
                    'action': 'Restringir acceso a directorios sensibles',
                    'reason': 'Previene exposición de código fuente y configuraciones.',
                    'estimated_time': '1-2 horas'
                })
        
        return sorted(actions, key=lambda x: x['priority'])[:5]
    
    def _calculate_security_score(self):
        """Calcula un score de seguridad (0-100)."""
        score = 100
        risk_summary = self.context.get('risk_summary', {})
        
        # Penalizaciones
        score -= len(risk_summary.get('high', [])) * 15  # -15 por cada riesgo alto
        score -= len(risk_summary.get('medium', [])) * 8  # -8 por cada riesgo medio
        score -= len(risk_summary.get('low', [])) * 3     # -3 por cada riesgo bajo
        
        # Penalizaciones adicionales
        ssl = self.context.get('ssl_certificate', {})
        if not ssl.get('valid', True):
            score -= 20
        
        sensitive = self.context.get('sensitive_information', {})
        if sensitive.get('total', 0) > 0:
            critical = [f for f in sensitive.get('findings', []) if f.get('type') in ('api_key', 'aws_key', 'private_key', 'password')]
            if critical:
                score -= 25
        
        dast = self.context.get('dast', [])
        if dast and not (len(dast) == 1 and dast[0].get('error')):
            sql_issues = [f for f in dast if isinstance(f, dict) and f.get('issue') == 'sql_error']
            if sql_issues:
                score -= 20
        
        return max(0, min(100, score))
    
    def _detailed_analysis(self):
        """Análisis detallado por categoría."""
        analysis = {
            'ssl_tls': self._analyze_ssl(),
            'headers': self._analyze_headers(),
            'vulnerabilities': self._analyze_vulnerabilities(),
            'configuration': self._analyze_configuration()
        }
        return analysis
    
    def _analyze_ssl(self):
        ssl = self.context.get('ssl_certificate', {})
        if not ssl.get('valid', True):
            return {
                'status': 'CRITICAL',
                'message': 'El certificado SSL no es válido. Esto significa que las comunicaciones no están cifradas.',
                'recommendation': 'Instalar un certificado SSL válido de inmediato. Considera usar Let\'s Encrypt para certificados gratuitos.'
            }
        elif ssl.get('expiring_soon', False):
            return {
                'status': 'WARNING',
                'message': f'El certificado SSL expira en {ssl.get("expires_in_days")} días.',
                'recommendation': 'Renovar el certificado antes de que expire para evitar interrupciones del servicio.'
            }
        else:
            return {
                'status': 'OK',
                'message': 'El certificado SSL es válido y no está próximo a expirar.',
                'recommendation': 'Mantener un proceso de renovación automática del certificado.'
            }
    
    def _analyze_headers(self):
        headers = self.context.get('security_headers', {})
        if not isinstance(headers, dict) or headers.get('error'):
            return {'status': 'UNKNOWN', 'message': 'No se pudieron analizar los headers.'}
        
        headers_present = headers.get('headers_present', {})
        missing = [k for k, v in headers_present.items() if not v]
        
        if len(missing) >= 4:
            return {
                'status': 'POOR',
                'message': f'Faltan {len(missing)} headers de seguridad críticos.',
                'recommendation': 'Implementar todos los headers de seguridad recomendados para mejorar significativamente la postura de seguridad.'
            }
        elif len(missing) >= 2:
            return {
                'status': 'FAIR',
                'message': f'Faltan {len(missing)} headers de seguridad importantes.',
                'recommendation': 'Completar la implementación de headers de seguridad faltantes.'
            }
        else:
            return {
                'status': 'GOOD',
                'message': 'La mayoría de los headers de seguridad están implementados.',
                'recommendation': 'Revisar los headers implementados para asegurar que tienen valores óptimos.'
            }
    
    def _analyze_vulnerabilities(self):
        dast = self.context.get('dast', [])
        if not dast or (len(dast) == 1 and dast[0].get('error')):
            return {
                'status': 'INFO',
                'message': 'No se encontraron vulnerabilidades obvias durante las pruebas dinámicas.',
                'recommendation': 'Realizar pruebas de penetración más exhaustivas para identificar vulnerabilidades más complejas.'
            }
        
        sql_issues = [f for f in dast if isinstance(f, dict) and f.get('issue') == 'sql_error']
        xss_issues = [f for f in dast if isinstance(f, dict) and 'xss' in f.get('issue', '').lower()]
        
        if sql_issues:
            return {
                'status': 'CRITICAL',
                'message': f'Se encontraron {len(sql_issues)} posibles vulnerabilidades SQL Injection.',
                'recommendation': 'Revisar y corregir inmediatamente todas las consultas a base de datos. Usar prepared statements y validación de entrada.'
            }
        elif xss_issues:
            return {
                'status': 'HIGH',
                'message': f'Se encontraron {len(xss_issues)} posibles vulnerabilidades XSS.',
                'recommendation': 'Implementar sanitización de entrada y escape de salida. Considerar implementar Content-Security-Policy.'
            }
        else:
            return {
                'status': 'INFO',
                'message': 'Las pruebas básicas no encontraron vulnerabilidades críticas.',
                'recommendation': 'Continuar con pruebas de seguridad regulares y mantener el código actualizado.'
            }
    
    def _analyze_configuration(self):
        dirs = self.context.get('common_directories', {})
        sensitive = self.context.get('sensitive_information', {})
        
        issues = []
        if dirs.get('count', 0) > 0:
            sensitive_dirs = [d for d in dirs.get('found', []) if d.get('path') in ('.git', '.env', 'config')]
            if sensitive_dirs:
                issues.append(f'{len(sensitive_dirs)} directorios sensibles accesibles')
        
        if sensitive.get('total', 0) > 0:
            issues.append('información sensible expuesta')
        
        if issues:
            return {
                'status': 'HIGH',
                'message': 'Se encontraron problemas de configuración: ' + ', '.join(issues),
                'recommendation': 'Revisar y corregir la configuración del servidor. Restringir acceso a archivos y directorios sensibles.'
            }
        else:
            return {
                'status': 'OK',
                'message': 'La configuración general parece adecuada.',
                'recommendation': 'Mantener buenas prácticas de configuración y realizar auditorías regulares.'
            }
    
    def get_chat_response(self, user_question, scan_results=None):
        """Genera una respuesta conversacional basada en los resultados."""
        if scan_results:
            self.context = scan_results
        
        question_lower = user_question.lower()
        
        # Respuestas contextuales
        if any(word in question_lower for word in ['ssl', 'certificado', 'tls']):
            ssl_analysis = self._analyze_ssl()
            return f"**Análisis SSL/TLS:** {ssl_analysis['message']} {ssl_analysis['recommendation']}"
        
        elif any(word in question_lower for word in ['header', 'cabecera', 'security header']):
            headers_analysis = self._analyze_headers()
            return f"**Análisis de Headers:** {headers_analysis['message']} {headers_analysis['recommendation']}"
        
        elif any(word in question_lower for word in ['vulnerabilidad', 'vulnerability', 'xss', 'sql', 'inyección']):
            vuln_analysis = self._analyze_vulnerabilities()
            return f"**Análisis de Vulnerabilidades:** {vuln_analysis['message']} {vuln_analysis['recommendation']}"
        
        elif any(word in question_lower for word in ['score', 'puntuación', 'calificación']):
            score = self._calculate_security_score()
            if score >= 80:
                interpretation = "Excelente postura de seguridad."
            elif score >= 60:
                interpretation = "Buena postura de seguridad con algunas áreas de mejora."
            elif score >= 40:
                interpretation = "Postura de seguridad moderada, requiere atención."
            else:
                interpretation = "Postura de seguridad débil, requiere acción inmediata."
            return f"**Score de Seguridad:** {score}/100. {interpretation}"
        
        elif any(word in question_lower for word in ['prioridad', 'priority', 'urgente', 'qué hacer']):
            actions = self._get_priority_actions()
            if actions:
                response = "**Acciones Prioritarias:**\n"
                for action in actions:
                    response += f"{action['priority']}. {action['action']} - {action['reason']}\n"
                return response
            else:
                return "No hay acciones críticas pendientes. Continúa con las mejoras de seguridad recomendadas."
        
        else:
            # Respuesta general
            summary = self._generate_summary()
            return f"{summary}\n\n¿Hay algún aspecto específico que te gustaría que analice en más detalle?"

