import socket
import threading
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>Port Vulnerability Scanner</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0d0d0d; color: #00ff88;
      font-family: 'Courier New', monospace;
      display: flex; flex-direction: column; align-items: center;
      min-height: 100vh; padding: 40px 20px;
    }
    h1 { font-size: 2rem; color: #00ffcc; text-shadow: 0 0 10px #00ffcc; margin-bottom: 6px; }
    .subtitle { color: #888; margin-bottom: 28px; font-size: 0.85rem; }
    .card {
      background: #111; border: 1px solid #00ff8844;
      border-radius: 10px; padding: 28px; width: 100%;
      max-width: 700px; box-shadow: 0 0 20px #00ff8822;
    }
    .warning {
      background: #ff990015; border: 1px solid #ff990055;
      color: #ffaa33; border-radius: 6px;
      padding: 10px 14px; font-size: 0.78rem;
      margin-bottom: 20px; text-align: center;
    }
    label { display: block; margin-bottom: 5px; color: #aaa; font-size: 0.83rem; }
    input, select {
      width: 100%; padding: 9px 13px;
      background: #1a1a1a; border: 1px solid #00ff8855;
      border-radius: 6px; color: #00ff88;
      font-family: inherit; font-size: 0.93rem;
      margin-bottom: 14px; outline: none;
    }
    input:focus, select:focus { border-color: #00ffcc; }
    .row { display: flex; gap: 12px; }
    .row > div { flex: 1; }
    button {
      width: 100%; padding: 11px;
      background: #00ff8822; border: 1px solid #00ff88;
      border-radius: 6px; color: #00ff88;
      font-family: inherit; font-size: 1rem;
      cursor: pointer; transition: background 0.2s;
    }
    button:hover { background: #00ff8844; }
    #progress-wrap { margin-top: 18px; display: none; }
    #progress-label { font-size: 0.8rem; color: #888; margin-bottom: 5px; }
    #progress-bar-bg { background: #1a1a1a; border-radius: 4px; height: 8px; overflow: hidden; }
    #progress-bar { height: 100%; background: #00ff88; width: 0%; transition: width 0.15s; }
    #results { margin-top: 20px; max-height: 340px; overflow-y: auto; }
    .result-item {
      display: flex; justify-content: space-between; align-items: center;
      padding: 8px 12px; border-radius: 6px;
      margin-bottom: 5px; font-size: 0.88rem;
      animation: fadeIn 0.25s ease;
    }
    @keyframes fadeIn { from { opacity:0; transform:translateY(4px); } to { opacity:1; } }
    .open   { background: #00ff8815; border: 1px solid #00ff8855; color: #00ff88; }
    .closed { background: #ff003315; border: 1px solid #ff003355; color: #ff4466; }
    .badge { font-size: 0.73rem; padding: 2px 8px; border-radius: 20px; font-weight: bold; }
    .badge-open   { background: #00ff8833; color: #00ff88; }
    .badge-closed { background: #ff003333; color: #ff4466; }
    #summary { margin-top: 12px; font-size: 0.85rem; color: #888; text-align: center; }
    #summary span { color: #00ffcc; font-weight: bold; }
  </style>
</head>
<body>
  <h1>🔍 Port Vulnerability Scanner</h1>
  <p class="subtitle">Python-powered — real TCP socket scanning</p>

  <div class="card">
    <div class="warning">⚠️ For educational & authorized use only. Only scan systems you own or have permission to test.</div>

    <label>Target IP Address</label>
    <input type="text" id="ip" placeholder="e.g. 192.168.1.1" />

    <div class="row">
      <div>
        <label>Start Port</label>
        <input type="number" id="portStart" value="1" min="1" max="65535" />
      </div>
      <div>
        <label>End Port</label>
        <input type="number" id="portEnd" value="1024" min="1" max="65535" />
      </div>
      <div>
        <label>Threads</label>
        <input type="number" id="threads" value="100" min="1" max="500" />
      </div>
    </div>

    <label>Preset Scan</label>
    <select id="preset" onchange="applyPreset()">
      <option value="">-- Custom Range --</option>
      <option value="common">Common Ports</option>
      <option value="top20">Top 20 Ports</option>
      <option value="full">Full Range (1–65535)</option>
    </select>

    <button id="scanBtn" onclick="startScan()">▶ Start Scan</button>

    <div id="progress-wrap">
      <div id="progress-label">Scanning... 0%</div>
      <div id="progress-bar-bg"><div id="progress-bar"></div></div>
    </div>

    <div id="results"></div>
    <div id="summary"></div>
  </div>

  <script>
    const PRESETS = {
      common: [21,22,23,25,53,80,110,143,443,445,3306,3389,5900,8080,8443],
      top20:  [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080]
    };

    function applyPreset() {
      const v = document.getElementById('preset').value;
      if (v === 'full') {
        document.getElementById('portStart').value = 1;
        document.getElementById('portEnd').value = 65535;
      } else if (PRESETS[v]) {
        const p = PRESETS[v];
        document.getElementById('portStart').value = p[0];
        document.getElementById('portEnd').value = p[p.length - 1];
      }
    }

    async function startScan() {
      const ip      = document.getElementById('ip').value.trim();
      const start   = parseInt(document.getElementById('portStart').value);
      const end     = parseInt(document.getElementById('portEnd').value);
      const threads = parseInt(document.getElementById('threads').value);
      const preset  = document.getElementById('preset').value;

      if (!ip) { alert('Enter an IP address.'); return; }

      document.getElementById('results').innerHTML = '';
      document.getElementById('summary').innerHTML = '';
      document.getElementById('progress-wrap').style.display = 'block';
      document.getElementById('scanBtn').disabled = true;
      document.getElementById('scanBtn').textContent = '⏳ Scanning...';

      const ports = PRESETS[preset] || null;

      const res = await fetch('/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, start, end, threads, ports })
      });

      const data = await res.json();

      if (data.error) {
        alert('Error: ' + data.error);
      } else {
        renderResults(data.results);
      }

      document.getElementById('scanBtn').disabled = false;
      document.getElementById('scanBtn').textContent = '▶ Start Scan';
      setProgress(100);
    }

    const services = {
      21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',
      110:'POP3',143:'IMAP',443:'HTTPS',445:'SMB',3306:'MySQL',
      3389:'RDP',5900:'VNC',8080:'HTTP-Alt',8443:'HTTPS-Alt',
      1723:'PPTP',993:'IMAPS',995:'POP3S',111:'RPC',135:'MSRPC',139:'NetBIOS'
    };

    function renderResults(results) {
      const container = document.getElementById('results');
      let open = 0, closed = 0;
      results.forEach(r => {
        r.open ? open++ : closed++;
        const svc = services[r.port] ? ` <span style="color:#888;font-size:0.78rem">— ${services[r.port]}</span>` : '';
        const div = document.createElement('div');
        div.className = `result-item ${r.open ? 'open' : 'closed'}`;
        div.innerHTML = `
          <span>Port <strong>${r.port}</strong>${svc}</span>
          <span class="badge ${r.open ? 'badge-open' : 'badge-closed'}">${r.open ? 'OPEN' : 'CLOSED'}</span>
        `;
        container.appendChild(div);
      });
      document.getElementById('summary').innerHTML =
        `Scanned <span>${results.length}</span> ports — <span style="color:#00ff88">${open} open</span> / <span style="color:#ff4466">${closed} closed</span>`;
    }

    function setProgress(pct) {
      document.getElementById('progress-bar').style.width = pct + '%';
      document.getElementById('progress-label').textContent = `Scanning... ${pct}%`;
    }
  </script>
</body>
</html>
"""

def scan_port(ip, port, timeout=1):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/scan', methods=['POST'])
def scan():
    data    = request.get_json()
    ip      = data.get('ip', '').strip()
    start   = int(data.get('start', 1))
    end     = int(data.get('end', 1024))
    threads = min(int(data.get('threads', 100)), 500)
    ports   = data.get('ports') or list(range(start, end + 1))

    if not ip:
        return jsonify({'error': 'IP address is required'}), 400

    results = []
    lock = threading.Lock()

    def worker(port):
        is_open = scan_port(ip, port)
        with lock:
            results.append({'port': port, 'open': is_open})

    thread_list = []
    for port in ports:
        t = threading.Thread(target=worker, args=(port,))
        thread_list.append(t)
        t.start()
        if len(thread_list) >= threads:
            for t in thread_list:
                t.join()
            thread_list.clear()

    for t in thread_list:
        t.join()

    results.sort(key=lambda x: x['port'])
    return jsonify({'results': results})

if __name__ == '__main__':
    print("🔍 Port Scanner running at http://127.0.0.1:5000")
    app.run(debug=False, host='0.0.0.0', port=5000)
