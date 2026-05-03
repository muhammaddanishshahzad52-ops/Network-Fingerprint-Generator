// ── Tab switching ──
function switchTab(name, clickedBtn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('panel-' + name).classList.add('active');
  clickedBtn.classList.add('active');
}

// ── URL validation ──
function isValidUrl(url) {
  return typeof url === 'string' && /^https?:\/\/.+\..+/.test(url.trim());
}

// ── Error helpers ──
function showError(id, msg) {
  const el = document.getElementById(id + '-error');
  el.textContent = msg;
  el.style.display = 'block';
}

function clearError(id) {
  document.getElementById(id + '-error').style.display = 'none';
}

// ── Chart instances ──
let pieChart, histChart, timelineChart;
let compareBarChart, compareLineChart;

// ── Chart default styles ──
const CHART_DEFAULTS = {
  plugins: {
    legend: {
      labels: {
        color: '#e2e8f0',
        font: { family: 'monospace' }
      }
    }
  },
  scales: {
    x: {
      ticks: { color: '#64748b', font: { family: 'monospace' } },
      grid:  { color: 'rgba(30,45,69,.8)' }
    },
    y: {
      ticks: { color: '#64748b', font: { family: 'monospace' } },
      grid:  { color: 'rgba(30,45,69,.8)' }
    }
  }
};

// ══════════════════════════════════════════
// FINGERPRINT CARD
// ══════════════════════════════════════════
function renderFpCard(fp, containerId) {
  const label     = fp.behavior_label || 'Unknown';
  const uniqueIps = Array.isArray(fp.unique_ips) ? fp.unique_ips.length : 0;
  const dnsCount  = Array.isArray(fp.dns_queries) ? fp.dns_queries.length : 0;

  // Badge color per label
  const badgeColors = {
    'Static Content': { bg: 'rgba(0,245,196,.15)',  color: '#00f5c4', border: '#00f5c4' },
    'Streaming':      { bg: 'rgba(14,165,233,.15)', color: '#0ea5e9', border: '#0ea5e9' },
    'Social Media':   { bg: 'rgba(168,85,247,.15)', color: '#a855f7', border: '#a855f7' },
    'API-Heavy':      { bg: 'rgba(251,191,36,.15)', color: '#fbbf24', border: '#fbbf24' },
    'Unknown':        { bg: 'rgba(100,116,139,.15)',color: '#64748b', border: '#64748b' },
  };
  const badge = badgeColors[label] || badgeColors['Unknown'];

  document.getElementById(containerId).innerHTML = `
    <div style="
      background:#161d2e;
      border:1px solid #1e2d45;
      border-radius:12px;
      padding:1.5rem;
      margin-bottom:1.5rem;
    ">
      <!-- Header -->
      <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:1rem;margin-bottom:1.2rem;padding-bottom:1rem;border-bottom:1px solid #1e2d45">
        <div>
          <div style="font-family:monospace;color:#00f5c4;font-size:1rem;word-break:break-all">${fp.site_url}</div>
          <div style="font-family:monospace;font-size:.75rem;color:#64748b;margin-top:.25rem">${fp.capture_timestamp} UTC</div>
        </div>
        <div style="text-align:right">
          <span style="
            padding:.35rem .9rem;
            border-radius:20px;
            font-family:monospace;
            font-size:.8rem;
            font-weight:700;
            text-transform:uppercase;
            background:${badge.bg};
            color:${badge.color};
            border:1px solid ${badge.border};
          ">${label}</span>
          <div style="font-family:monospace;font-size:.7rem;color:#64748b;margin-top:.3rem">
            confidence: ${fp.confidence}%
          </div>
        </div>
      </div>

      <!-- Stats grid -->
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:1rem">
        ${statBox('Total Packets',   fp.total_packets)}
        ${statBox('Total Bytes',     (fp.total_bytes / 1024).toFixed(1) + ' KB')}
        ${statBox('Mean Pkt Size',   fp.mean_packet_size + ' B')}
        ${statBox('Max Pkt Size',    fp.max_packet_size + ' B')}
        ${statBox('Top Protocol',    fp.top_protocol)}
        ${statBox('Unique IPs',      uniqueIps)}
        ${statBox('DNS Queries',     dnsCount)}
      </div>
    </div>
  `;
}

function statBox(label, value) {
  return `
    <div style="background:#0a0e17;border:1px solid #1e2d45;border-radius:8px;padding:.9rem 1rem">
      <div style="font-family:monospace;font-size:.7rem;color:#64748b;letter-spacing:1px;text-transform:uppercase;margin-bottom:.3rem">${label}</div>
      <div style="font-family:monospace;font-size:1.1rem;color:#00f5c4;font-weight:700">${value}</div>
    </div>
  `;
}

// ══════════════════════════════════════════
// CHART 1 — PIE CHART (Protocol Distribution)
// ══════════════════════════════════════════
function drawPieChart(protocolDistribution) {
  if (pieChart) pieChart.destroy();

  pieChart = new Chart(document.getElementById('chart-pie'), {
    type: 'doughnut',
    data: {
      labels: Object.keys(protocolDistribution),
      datasets: [{
        data: Object.values(protocolDistribution),
        backgroundColor: ['#00f5c4', '#0ea5e9', '#a855f7', '#fbbf24', '#f43f5e', '#22c55e'],
        borderColor: '#161d2e',
        borderWidth: 3,
      }]
    },
    options: {
      plugins: {
        legend: {
          labels: { color: '#e2e8f0', font: { family: 'monospace' } }
        }
      }
    }
  });
}

// ══════════════════════════════════════════
// CHART 2 — HISTOGRAM (Packet Size Buckets)
// ══════════════════════════════════════════
function drawHistChart(sizeBuckets) {
  if (histChart) histChart.destroy();

  histChart = new Chart(document.getElementById('chart-hist'), {
    type: 'bar',
    data: {
      labels: Object.keys(sizeBuckets),
      datasets: [{
        label: 'Packets',
        data: Object.values(sizeBuckets),
        backgroundColor: 'rgba(0,245,196,.3)',
        borderColor: '#00f5c4',
        borderWidth: 1,
        borderRadius: 4,
      }]
    },
    options: {
      ...CHART_DEFAULTS,
      plugins: { legend: { display: false } }
    }
  });
}

// ══════════════════════════════════════════
// CHART 3 — LINE CHART (Traffic Timeline)
// ══════════════════════════════════════════
function drawTimelineChart(bytesPerSecond) {
  if (timelineChart) timelineChart.destroy();

  const labels = Object.keys(bytesPerSecond).map(s => s + 's');
  const values = Object.values(bytesPerSecond);

  timelineChart = new Chart(document.getElementById('chart-timeline'), {
    type: 'line',
    data: {
      labels: labels,
      datasets: [{
        label: 'Bytes/sec',
        data: values,
        borderColor: '#00f5c4',
        backgroundColor: 'rgba(0,245,196,.08)',
        borderWidth: 2,
        pointRadius: 4,
        tension: .3,
        fill: true,
      }]
    },
    options: CHART_DEFAULTS
  });
}

// ══════════════════════════════════════════
// COMPARE CHARTS
// ══════════════════════════════════════════
function drawCompareBarChart(fpA, fpB) {
  if (compareBarChart) compareBarChart.destroy();

  const labels   = Object.keys(fpA.size_buckets);
  const dataA    = Object.values(fpA.size_buckets);
  const dataB    = Object.values(fpB.size_buckets);

  compareBarChart = new Chart(document.getElementById('chart-compare-bar'), {
    type: 'bar',
    data: {
      labels,
      datasets: [
        {
          label: fpA.site_url,
          data: dataA,
          backgroundColor: 'rgba(0,245,196,.4)',
          borderColor: '#00f5c4',
          borderWidth: 1,
          borderRadius: 4,
        },
        {
          label: fpB.site_url,
          data: dataB,
          backgroundColor: 'rgba(14,165,233,.4)',
          borderColor: '#0ea5e9',
          borderWidth: 1,
          borderRadius: 4,
        }
      ]
    },
    options: CHART_DEFAULTS
  });
}

function drawCompareLineChart(fpA, fpB) {
  if (compareLineChart) compareLineChart.destroy();

  const bpsA   = fpA.bytes_per_second || {};
  const bpsB   = fpB.bytes_per_second || {};
  const allSecs = [...new Set([...Object.keys(bpsA), ...Object.keys(bpsB)])].sort((a, b) => +a - +b);

  compareLineChart = new Chart(document.getElementById('chart-compare-line'), {
    type: 'line',
    data: {
      labels: allSecs.map(s => s + 's'),
      datasets: [
        {
          label: fpA.site_url,
          data: allSecs.map(s => bpsA[s] || 0),
          borderColor: '#00f5c4',
          backgroundColor: 'rgba(0,245,196,.08)',
          borderWidth: 2,
          pointRadius: 3,
          tension: .3,
          fill: true,
        },
        {
          label: fpB.site_url,
          data: allSecs.map(s => bpsB[s] || 0),
          borderColor: '#0ea5e9',
          backgroundColor: 'rgba(14,165,233,.08)',
          borderWidth: 2,
          pointRadius: 3,
          tension: .3,
          fill: true,
        }
      ]
    },
    options: CHART_DEFAULTS
  });
}

// ══════════════════════════════════════════
// ANALYZE
// ══════════════════════════════════════════
async function runAnalyze() {
  const url = document.getElementById('analyze-url').value.trim();
  clearError('analyze');

  if (!isValidUrl(url)) {
    showError('analyze', '⚠ Please enter a valid URL starting with http:// or https://');
    return;
  }

  // Hide old results, show loader
  document.getElementById('analyze-results').style.display = 'none';
  document.getElementById('analyze-loader').style.display = 'block';

  try {
    const res  = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    console.log('send ANALYZE REQUEST:', { url }); 
    const data = await res.json();
    console.log('ANALYZE RESPONSE:', JSON.stringify(data, null, 2));  // ← add this

    if (!res.ok || data.error) {
      showError('analyze', '⚠ ' + (data.error || 'Server error.'));
      return;
    }

    const fp = data.fingerprint;

    // Render fingerprint card
    renderFpCard(fp, 'analyze-fp-card');

    // Draw all 3 charts
    drawPieChart(fp.protocol_distribution);
    drawHistChart(fp.size_buckets);
    drawTimelineChart(fp.bytes_per_second);

    // Hide loader, show results
    document.getElementById('analyze-loader').style.display = 'none';
    document.getElementById('analyze-results').style.display = 'block';

  } catch (err) {
    document.getElementById('analyze-loader').style.display = 'none';
    showError('analyze', '⚠ Could not reach server. Is Flask running?');
  }

}

// ══════════════════════════════════════════
// COMPARE
// ══════════════════════════════════════════
async function runCompare() {
  const urlA = document.getElementById('compare-url-a').value.trim();
  const urlB = document.getElementById('compare-url-b').value.trim();
  clearError('compare');

  if (!isValidUrl(urlA) || !isValidUrl(urlB)) {
    showError('compare', '⚠ Please enter valid URLs for both fields.');
    return;
  }

 // Hide old results, show loader
  document.getElementById('compare-results').style.display = 'none';
  document.getElementById('compare-loader').style.display = 'block';

  try {
    const res  = await fetch('/api/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url_a: urlA, url_b: urlB })
    });

    const data = await res.json();

    if (!res.ok || data.error) {
      showError('compare', '⚠ ' + (data.error || 'Server error.'));
      return;
    }

    const fpA = data.fingerprint_a;
    const fpB = data.fingerprint_b;

    // Render both fingerprint cards
    renderFpCard(fpA, 'compare-fp-a');
    renderFpCard(fpB, 'compare-fp-b');

    // Draw combined charts
    drawCompareBarChart(fpA, fpB);
    drawCompareLineChart(fpA, fpB);

    // Hide loader, show results
    document.getElementById('compare-loader').style.display = 'none';
    document.getElementById('compare-results').style.display = 'block';

  } catch (err) {
    showError('compare', '⚠ Could not reach server. Is Flask running?');
  }
}

// ── Enter key support ──
document.getElementById('analyze-url').addEventListener('keydown', e => {
  if (e.key === 'Enter') runAnalyze();
});