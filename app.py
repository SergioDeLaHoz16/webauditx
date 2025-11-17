from flask import Flask, render_template_string, request, jsonify, send_file
from scanner import WebScanner
from chatbot import AuditChatbot
import os, json, threading, time
from datetime import datetime
from fpdf import FPDF

app = Flask(__name__)

INDEX_HTML = '''<!doctype html>
<html lang="es">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>WebAuditX - Auditoría Web</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  </head>
  <body class="bg-gray-50 text-gray-800 font-sans">
    <div class="max-w-5xl mx-auto py-8 px-4">
      <h1 class="text-3xl font-bold text-green-700 mb-6 text-center">🌿 WebAuditX - Auditoría Web</h1>
      
      <!-- Formulario principal -->
      <form id="scanForm" class="bg-white shadow p-6 rounded-2xl border border-green-200">
        <label class="block text-sm font-semibold mb-2 text-green-700">URL a auditar:</label>
        <div class="flex flex-col md:flex-row gap-2">
          <input type="url" id="url" required placeholder="https://example.com"
                 class="flex-1 border border-green-300 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-green-400">
          <button type="submit"
                  class="bg-green-600 hover:bg-green-700 text-white font-semibold px-4 py-2 rounded-lg">
            Iniciar Auditoría
          </button>
        </div>

        <div class="flex items-center gap-4 mt-3 text-sm text-green-700">
          <label><input type="checkbox" id="include_subdomains" class="mr-1"> Incluir subdominios</label>
          <label><input type="checkbox" id="include_sast" class="mr-1"> Análisis de código (SAST)</label>
        </div>
      </form>

      <!-- Barra de progreso mejorada -->
      <div id="loading" class="hidden text-center mt-6">
        <div class="bg-white shadow p-6 rounded-2xl border border-green-200">
          <div class="flex items-center justify-center mb-4">
            <div class="animate-spin rounded-full h-12 w-12 border-b-2 border-green-600 mr-4"></div>
            <p class="text-green-700 font-semibold text-lg">🔍 Escaneando, espera...</p>
          </div>
          <p class="text-sm text-gray-600">Realizando análisis de seguridad completo. Esto puede tomar unos momentos.</p>
        </div>
      </div>

      <!-- Resultados -->
      <div id="results" class="mt-8 hidden">
        <h2 class="text-2xl font-bold text-green-700 mb-4">Resultados de la Auditoría</h2>

        <div class="grid md:grid-cols-2 gap-4">
          <div class="bg-white p-4 rounded-xl shadow border border-green-100">
            <h3 class="font-semibold text-green-700 mb-2">Resumen de Riesgos</h3>
            <canvas id="riskChart" height="200"></canvas>
            <div id="riskDetails" class="mt-3 text-sm space-y-1"></div>
          </div>

          <div class="bg-white p-4 rounded-xl shadow border border-green-100">
            <h3 class="font-semibold text-green-700 mb-2">Detalles Rápidos</h3>
            <ul id="quickDetails" class="space-y-2 text-sm"></ul>
          </div>
        </div>

        <div class="bg-white p-4 rounded-xl shadow border border-green-100 mt-6">
          <h3 class="font-semibold text-green-700 mb-2">💡 Recomendaciones</h3>
          <ul id="recommendations" class="list-disc list-inside text-sm text-gray-700 space-y-1"></ul>
        </div>

        <!-- Chatbot / Asistente Inteligente -->
        <div class="bg-gradient-to-r from-blue-50 to-green-50 p-4 rounded-xl shadow border border-blue-200 mt-6">
          <h3 class="font-semibold text-blue-700 mb-3">🤖 Asistente de Seguridad</h3>
          <div id="chatbot-analysis" class="mb-4 p-3 bg-white rounded-lg border border-blue-100"></div>
          <div class="flex gap-2">
            <input type="text" id="chatbot-input" placeholder="Pregunta sobre los resultados..." 
                   class="flex-1 border border-blue-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-400">
            <button id="chatbot-send" class="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg text-sm font-semibold">
              Enviar
            </button>
          </div>
          <div id="chatbot-suggestions" class="mt-2 flex flex-wrap gap-2">
            <button class="suggestion-btn text-xs bg-blue-100 hover:bg-blue-200 text-blue-700 px-3 py-1 rounded-full">¿Qué es lo más crítico?</button>
            <button class="suggestion-btn text-xs bg-blue-100 hover:bg-blue-200 text-blue-700 px-3 py-1 rounded-full">¿Cómo está el SSL?</button>
            <button class="suggestion-btn text-xs bg-blue-100 hover:bg-blue-200 text-blue-700 px-3 py-1 rounded-full">¿Qué debo hacer primero?</button>
            <button class="suggestion-btn text-xs bg-blue-100 hover:bg-blue-200 text-blue-700 px-3 py-1 rounded-full">¿Cuál es el score?</button>
          </div>
        </div>

        <!-- Nuevas secciones de resultados -->
        <div class="grid md:grid-cols-2 gap-4 mt-6">
          <div class="bg-white p-4 rounded-xl shadow border border-green-100">
            <h3 class="font-semibold text-green-700 mb-2">📁 Directorios Encontrados</h3>
            <div id="directories-info" class="text-sm text-gray-700"></div>
          </div>
          <div class="bg-white p-4 rounded-xl shadow border border-green-100">
            <h3 class="font-semibold text-green-700 mb-2">🔐 Información Sensible</h3>
            <div id="sensitive-info" class="text-sm text-gray-700"></div>
          </div>
        </div>

        <div class="flex justify-end gap-2 mt-6">
          <button id="downloadJSON" class="bg-green-500 hover:bg-green-600 text-white px-3 py-2 rounded-lg text-sm">⬇️ Exportar JSON</button>
          <button id="downloadPDF" class="bg-green-700 hover:bg-green-800 text-white px-3 py-2 rounded-lg text-sm">📄 Exportar PDF</button>
        </div>

        <div class="bg-gray-50 mt-6 p-4 rounded-xl border border-green-200">
          <details>
            <summary class="cursor-pointer font-semibold text-green-700">Ver reporte JSON completo</summary>
            <pre id="output" class="text-xs bg-gray-100 p-2 mt-2 overflow-x-auto rounded"></pre>
          </details>
        </div>
      </div>
    </div>

    <script>
      const form = document.getElementById('scanForm');
      const loading = document.getElementById('loading');
      const resultsDiv = document.getElementById('results');
      const output = document.getElementById('output');
      const chatbotAnalysis = document.getElementById('chatbot-analysis');
      const chatbotInput = document.getElementById('chatbot-input');
      const chatbotSend = document.getElementById('chatbot-send');
      const chatbotSuggestions = document.querySelectorAll('.suggestion-btn');
      const quickDetails = document.getElementById('quickDetails');
      const recommendations = document.getElementById('recommendations');
      const riskDetails = document.getElementById('riskDetails');
      let lastReport = null;

      // Función para enviar pregunta al chatbot
      async function askChatbot(question) {
        if (!lastReport) return;
        const res = await fetch('/api/chatbot', {
          method: 'POST',
          headers: {'Content-Type':'application/json'},
          body: JSON.stringify({question, results: lastReport})
        });
        const data = await res.json();
        chatbotAnalysis.innerHTML = `<div class="text-sm text-gray-700 whitespace-pre-wrap">${data.response}</div>`;
      }

      form.addEventListener('submit', async (e)=>{
        e.preventDefault();
        const url = document.getElementById('url').value;
        const include_subdomains = document.getElementById('include_subdomains').checked;
        const include_sast = document.getElementById('include_sast').checked;

        loading.classList.remove('hidden');
        resultsDiv.classList.add('hidden');

        try {
          const res = await fetch('/api/scan', {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify({url, include_subdomains, include_sast})
          });
          const data = await res.json();
          
          lastReport = data;
          loading.classList.add('hidden');
          resultsDiv.classList.remove('hidden');
          output.textContent = JSON.stringify(data, null, 2);

          // === Riesgos y gráfico ===
          const risk = data.risk_summary || {};
          const counts = {
            high: (risk.high || []).length,
            medium: (risk.medium || []).length,
            low: (risk.low || []).length
          };

          new Chart(document.getElementById('riskChart'), {
            type: 'doughnut',
            data: {
              labels: ['Alta', 'Media', 'Baja'],
              datasets: [{
                data: [counts.high, counts.medium, counts.low],
                backgroundColor: ['#dc2626', '#facc15', '#22c55e']
              }]
            },
            options: { plugins: { legend: { position: 'bottom' } } }
          });

          riskDetails.innerHTML = '';
          for (const [level, issues] of Object.entries(risk)) {
            if (level === 'recommendations') continue; // ⛔️ no mostrar recomendaciones aquí
            issues.forEach(issue => {
              const color = level === 'high' ? 'text-red-600' : level === 'medium' ? 'text-yellow-600' : 'text-green-600';
              const emoji = level === 'high' ? '🔴' : level === 'medium' ? '🟠' : '🟢';
              const p = document.createElement('p');
              p.className = color;
              p.innerHTML = `${emoji} <b>Riesgo ${level.toUpperCase()}:</b> ${issue}`;
              riskDetails.appendChild(p);
            });
          }

          // === Detalles rápidos ===
          const rows = [
            ['🌐 URL', data.url],
            ['✅ Disponibilidad', data.availability?.ok ? 'En línea (200)' : 'No disponible'],
            ['⚙️ Tecnología', (data.technologies?.technologies || []).join(', ') || 'N/A'],
            ['🔒 SSL', data.ssl_certificate?.valid ? 'Válido ✅' : 'No válido ❌'],
            ['📊 Tiempo de respuesta', (data.response_time?.response_time_ms || 0) + ' ms'],
            ['📁 Subdominios', (data.subdomains?.length || 0) + ' encontrados']
          ];
          quickDetails.innerHTML = '';
          rows.forEach(([label, val])=>{
            const li = document.createElement('li');
            li.innerHTML = `<b>${label}:</b> ${val}`;
            quickDetails.appendChild(li);
          });

          // === Recomendaciones ===
          recommendations.innerHTML = '';
          (risk.recommendations || []).forEach(rec=>{
            const li = document.createElement('li');
            li.textContent = "💡 " + rec;
            recommendations.appendChild(li);
          });

          // === Directorios encontrados ===
          const dirs = data.common_directories || {};
          const dirsDiv = document.getElementById('directories-info');
          if (dirs.count > 0) {
            dirsDiv.innerHTML = `<p class="text-yellow-600 font-semibold">⚠️ ${dirs.count} directorios encontrados</p>`;
            const foundList = document.createElement('ul');
            foundList.className = 'list-disc list-inside mt-2 text-xs';
            dirs.found.slice(0, 5).forEach(d => {
              const li = document.createElement('li');
              li.textContent = `${d.path} (${d.status_code})`;
              foundList.appendChild(li);
            });
            dirsDiv.appendChild(foundList);
          } else {
            dirsDiv.innerHTML = '<p class="text-green-600">✅ No se encontraron directorios comunes accesibles</p>';
          }

          // === Información sensible ===
          const sensitive = data.sensitive_information || {};
          const sensitiveDiv = document.getElementById('sensitive-info');
          if (sensitive.total > 0) {
            sensitiveDiv.innerHTML = `<p class="text-red-600 font-semibold">🚨 ${sensitive.total} tipos de información sensible detectados</p>`;
            const findingsList = document.createElement('ul');
            findingsList.className = 'list-disc list-inside mt-2 text-xs';
            sensitive.findings.slice(0, 3).forEach(f => {
              const li = document.createElement('li');
              li.textContent = `${f.type} (${f.count} instancias)`;
              findingsList.appendChild(li);
            });
            sensitiveDiv.appendChild(findingsList);
          } else {
            sensitiveDiv.innerHTML = '<p class="text-green-600">✅ No se detectó información sensible expuesta</p>';
          }

          // === Inicializar chatbot ===
          fetch('/api/chatbot/analyze', {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify({results: data})
          }).then(r => r.json()).then(chatData => {
            chatbotAnalysis.innerHTML = `
              <div class="text-sm">
                <p class="font-semibold text-blue-700 mb-2">📊 ${chatData.interpretation.summary}</p>
                <p class="text-gray-600">Score de Seguridad: <span class="font-bold text-lg ${chatData.interpretation.security_score >= 70 ? 'text-green-600' : chatData.interpretation.security_score >= 40 ? 'text-yellow-600' : 'text-red-600'}">${chatData.interpretation.security_score}/100</span></p>
              </div>
            `;
          });

        } catch(err) {
          loading.classList.add('hidden');
          alert('Error al ejecutar auditoría: ' + err);
        }
      });

      // Exportar JSON y PDF
      document.getElementById('downloadJSON').addEventListener('click', ()=>{
        if (!lastReport) return alert('Ejecuta una auditoría primero.');
        const blob = new Blob([JSON.stringify(lastReport, null, 2)], {type:'application/json'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'webauditx_report.json';
        a.click();
      });

      document.getElementById('downloadPDF').addEventListener('click', async ()=>{
        if (!lastReport) return alert('Ejecuta una auditoría primero.');
        const res = await fetch('/api/export_pdf', {
          method: 'POST',
          headers: {'Content-Type':'application/json'},
          body: JSON.stringify(lastReport)
        });
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'webauditx_report.pdf';
        a.click();
      });

      // Chatbot handlers
      chatbotSend.addEventListener('click', () => {
        if (chatbotInput.value.trim() && lastReport) {
          askChatbot(chatbotInput.value);
          chatbotInput.value = '';
        }
      });

      chatbotInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && chatbotInput.value.trim() && lastReport) {
          askChatbot(chatbotInput.value);
          chatbotInput.value = '';
        }
      });

      chatbotSuggestions.forEach(btn => {
        btn.addEventListener('click', () => {
          if (lastReport) {
            askChatbot(btn.textContent);
          }
        });
      });
    </script>
  </body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(INDEX_HTML)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json() or {}
    url = data.get('url')
    include_subdomains = data.get('include_subdomains', False)
    include_sast = data.get('include_sast', False)

    if not url:
        return jsonify({'error': 'Falta parámetro URL'}), 400

    scanner = WebScanner(url, include_subdomains=include_subdomains)
    
    # Ejecutar escaneo directamente (sin simulación de progreso)
    results = scanner.run_all_tests(source_path='./' if include_sast else None)
    
    # Los resultados ya incluyen risk_summary generado por classify_risks basado en resultados reales

    os.makedirs('reports', exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    with open(f'reports/report_{timestamp}.json', 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    return jsonify(results)

@app.route('/api/chatbot/analyze', methods=['POST'])
def chatbot_analyze():
    """Endpoint para análisis inicial del chatbot."""
    data = request.get_json()
    results = data.get('results', {})
    
    chatbot = AuditChatbot()
    interpretation = chatbot.analyze_results(results)
    
    return jsonify({'interpretation': interpretation})

@app.route('/api/chatbot', methods=['POST'])
def chatbot_query():
    """Endpoint para consultas al chatbot."""
    data = request.get_json()
    question = data.get('question', '')
    results = data.get('results', {})
    
    chatbot = AuditChatbot()
    response = chatbot.get_chat_response(question, results)
    
    return jsonify({'response': response})

@app.route('/api/export_pdf', methods=['POST'])
def export_pdf():
    data = request.get_json()
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", "B", 14)
    pdf.cell(0, 10, "WebAuditX - Reporte de Auditoría Web", ln=True, align='C')
    pdf.set_font("Arial", "", 11)
    pdf.multi_cell(0, 8, f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    pdf.ln(4)
    for k, v in data.items():
        pdf.set_font("Arial", "B", 12)
        pdf.cell(0, 8, f"{k}:", ln=True)
        pdf.set_font("Arial", "", 10)
        pdf.multi_cell(0, 6, json.dumps(v, indent=2, ensure_ascii=False))
        pdf.ln(3)
    pdf_path = f'reports/report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
    pdf.output(pdf_path)
    return send_file(pdf_path, as_attachment=True)

if __name__ == '__main__':
    app.run(debug=True, port=int(os.environ.get('PORT', 5000)))
