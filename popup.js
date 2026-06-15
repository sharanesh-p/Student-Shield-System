// popup.js
// Handles UI logic specific to the Chrome Extension popup

// Shim showToast so analyzer.js doesn't throw if toast isn't in popup.html
window.showToast = function(msg) {
  console.log('Toast:', msg);
};

function switchPopupTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + tabName).classList.add('active');

  document.querySelectorAll('.tab-panel').forEach(p => p.style.display = 'none');
  document.getElementById('panel-' + tabName).style.display = 'block';
}

async function analyzeURLPopup() {
  const input = document.getElementById('urlInput').value.trim();
  if (!input) { alert('Please enter a URL'); return; }
  
  const btn = document.querySelector('#panel-url .analyze-btn');
  const ogText = btn.innerHTML;
  btn.innerHTML = `<span class="btn-text">Connecting to DB...</span>`;
  btn.disabled = true;

  // Simulate API delay
  await new Promise(r => setTimeout(r, 800));
  
  btn.innerHTML = ogText;
  btn.disabled = false;

  try {
    const res = await fetch('/api/analyze/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: input })
    });
    
    if (!res.ok) throw new Error('API failed');
    const result = await res.json();
    
    const finalScore = Math.min(100, Math.round(result.score));
    const { level, levelClass } = getRiskLevel(finalScore);
    const triggered = result.breakdown.map(b => ({
      label: b.label,
      description: result.indicators[0] || 'Suspicious pattern matched',
      icon: b.score > 20 ? '🚨' : '⚠️',
      type: b.score > 20 ? 'danger' : 'warning',
      score: b.score
    }));

    if (triggered.length === 0) {
      triggered.push({ label: 'No major red flags detected', description: 'URL appears relatively clean.', icon: '✅', type: 'success', score: 0 });
    }

    const mappedResult = {
      score: finalScore,
      level,
      levelClass,
      triggered,
      breakdown: result.breakdown,
      dominantScamType: result.score > 40 ? 'Phishing / Malicious Link' : null,
      recommendations: result.recs.length > 0 ? result.recs : (RECOMMENDATIONS[level.toLowerCase()] || RECOMMENDATIONS.low)
    };
    
    btn.innerHTML = ogText;
    btn.disabled = false;
    renderRiskReport('urlResult', mappedResult, 'URL Risk Report');
  } catch (err) {
    btn.innerHTML = ogText;
    btn.disabled = false;
    document.getElementById('urlResult').innerHTML = '<p style="color:#ef4444;">Error connecting to API. Is the Python server running?</p>';
  }
}

async function analyzeMessagePopup() {
  const input = document.getElementById('messageInput').value.trim();
  if (!input) { alert('Please paste a message'); return; }

  const btn = document.getElementById('analyzeMessageBtn');
  const ogText = btn.innerHTML;
  btn.innerHTML = `<span class="btn-text">Analyzing...</span>`;
  btn.disabled = true;

  try {
    const res = await fetch('/api/analyze/message', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: input })
    });
    
    if (!res.ok) throw new Error('API failed');
    const result = await res.json();
    
    btn.innerHTML = ogText;
    btn.disabled = false;
    renderRiskReport('messageResult', result, 'Message Report');
  } catch (err) {
    btn.innerHTML = ogText;
    btn.disabled = false;
    document.getElementById('messageResult').innerHTML = '<p style="color:#ef4444;">Error connecting to API. Is the Python server running?</p>';
  }
}

// Auto-fill URL if current tab has one, and attach event listeners
document.addEventListener('DOMContentLoaded', () => {
  // Attach event listeners
  const tabUrl = document.getElementById('tab-url');
  const tabMessage = document.getElementById('tab-message');
  const btnAnalyzeUrl = document.getElementById('analyzeUrlBtnPopup');
  const btnAnalyzeMsg = document.getElementById('analyzeMessageBtn');

  if (tabUrl) tabUrl.addEventListener('click', () => switchPopupTab('url'));
  if (tabMessage) tabMessage.addEventListener('click', () => switchPopupTab('message'));
  if (btnAnalyzeUrl) btnAnalyzeUrl.addEventListener('click', analyzeURLPopup);
  if (btnAnalyzeMsg) btnAnalyzeMsg.addEventListener('click', analyzeMessagePopup);

  // Auto-fill URL and Auto-Scan (FIX 7: Real-Time Threat Intelligence in Browser)
  if (typeof chrome !== 'undefined' && chrome.tabs) {
    chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
      if (tabs[0] && tabs[0].url) {
        if (!tabs[0].url.startsWith('chrome://')) {
          document.getElementById('urlInput').value = tabs[0].url;
          // Auto-trigger analysis for real-time page scanning
          setTimeout(() => { analyzeURLPopup(); }, 300);
        }
      }
    });
  }
});
