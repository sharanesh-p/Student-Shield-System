/* ============================================================
   StudentShield AI – app.js
   Main Application: Navigation, Tabs, Animations, UI Events
   ============================================================ */

'use strict';

// ============================================================
// NAVBAR SCROLL BEHAVIOR
// ============================================================

const navbar = document.getElementById('navbar');
const navLinks = document.querySelectorAll('.nav-link');

window.addEventListener('scroll', () => {
  if (window.scrollY > 30) {
    navbar.classList.add('scrolled');
  } else {
    navbar.classList.remove('scrolled');
  }
  updateActiveNavLink();
});

function updateActiveNavLink() {
  const sections = ['hero', 'analyzer', 'dashboard', 'report-scam'];
  let current = '';

  sections.forEach(id => {
    const section = document.getElementById(id);
    if (section) {
      const rect = section.getBoundingClientRect();
      if (rect.top <= 120) current = id;
    }
  });

  navLinks.forEach(link => {
    link.classList.remove('active');
    const href = link.getAttribute('href');
    if (href === '#' + current) link.classList.add('active');
  });
}

// ============================================================
// MOBILE HAMBURGER MENU
// ============================================================

const hamburger = document.getElementById('hamburger');
const navLinksContainer = document.querySelector('.nav-links');

hamburger.addEventListener('click', () => {
  navLinksContainer.classList.toggle('open');
  const spans = hamburger.querySelectorAll('span');
  if (navLinksContainer.classList.contains('open')) {
    spans[0].style.transform = 'rotate(45deg) translate(5px, 5px)';
    spans[1].style.opacity = '0';
    spans[2].style.transform = 'rotate(-45deg) translate(5px, -5px)';
  } else {
    spans.forEach(s => { s.style.transform = ''; s.style.opacity = ''; });
  }
});

// Close menu when link clicked; also reveal analyzer if needed
document.querySelectorAll('.nav-link').forEach(link => {
  link.addEventListener('click', (e) => {
    navLinksContainer.classList.remove('open');
    hamburger.querySelectorAll('span').forEach(s => { s.style.transform = ''; s.style.opacity = ''; });
    // If clicking Analyzer nav link, reveal the section first
    if (link.getAttribute('href') === '#analyzer') {
      const analyzerSection = document.getElementById('analyzer');
      if (analyzerSection && analyzerSection.style.display === 'none') {
        e.preventDefault();
        analyzerSection.style.display = 'block';
        analyzerSection.style.opacity = '0';
        analyzerSection.style.transform = 'translateY(30px)';
        analyzerSection.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
        requestAnimationFrame(() => {
          requestAnimationFrame(() => {
            analyzerSection.style.opacity = '1';
            analyzerSection.style.transform = 'translateY(0)';
          });
        });
        setTimeout(() => analyzerSection.scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
      }
    }
  });
});

// ============================================================
// TAB SWITCHING
// ============================================================

function switchTab(tabName) {
  // Update buttons
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.remove('active');
    btn.setAttribute('aria-selected', 'false');
  });
  const activeBtn = document.getElementById('tab-' + tabName);
  if (activeBtn) {
    activeBtn.classList.add('active');
    activeBtn.setAttribute('aria-selected', 'true');
  }

  // Update panels
  document.querySelectorAll('.tab-panel').forEach(panel => panel.classList.remove('active'));
  const activePanel = document.getElementById('panel-' + tabName);
  if (activePanel) activePanel.classList.add('active');

  // Scroll to analyzer section
  document.getElementById('analyzer').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ============================================================
// HERO STAT COUNTER ANIMATION
// ============================================================

function animateHeroStats() {
  const statNums = document.querySelectorAll('.stat-num');
  statNums.forEach(el => {
    const target = parseInt(el.getAttribute('data-target'));
    const unit = el.nextElementSibling ? el.nextElementSibling.textContent : '';
    animateStatCounter(el, 0, target, 1800);
  });
}

function animateStatCounter(el, start, end, duration) {
  const startTime = performance.now();
  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 4);
    const current = Math.round(start + (end - start) * eased);
    el.textContent = current;
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

// ============================================================
// SCROLL ANIMATIONS (Intersection Observer)
// ============================================================

function initScrollAnimations() {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('in-view');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.1, rootMargin: '0px 0px -50px 0px' });

  document.querySelectorAll('.step-card, .trend-card, .flag-item, .report-reason').forEach(el => {
    el.classList.add('animate-on-scroll');
    observer.observe(el);
  });
}

// ============================================================
// TREND BAR ANIMATION
// ============================================================

function initTrendBars() {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.querySelectorAll('.trend-bar').forEach(bar => {
          const target = bar.style.width;
          bar.style.width = '0%';
          setTimeout(() => { bar.style.width = target; }, 200);
        });
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.3 });

  document.querySelectorAll('.dashboard-grid').forEach(el => observer.observe(el));
}

// ============================================================
// MESSAGE CHARACTER COUNTER
// ============================================================

const messageInput = document.getElementById('messageInput');
if (messageInput) {
  messageInput.addEventListener('input', updateCharCount);
}

// ============================================================
// QR DRAG & DROP
// ============================================================

const qrUploadArea = document.getElementById('qrUploadArea');
if (qrUploadArea) {
  qrUploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    qrUploadArea.classList.add('drag-over');
  });

  qrUploadArea.addEventListener('dragleave', () => {
    qrUploadArea.classList.remove('drag-over');
  });

  qrUploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    qrUploadArea.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file && file.type.startsWith('image/')) {
      const input = document.getElementById('qrFileInput');
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      handleQRUpload({ target: input });
    } else {
      showToast('⚠️ Please drop an image file.');
    }
  });
}

// ============================================================
// TOAST NOTIFICATION
// ============================================================

function showToast(message, duration = 3000) {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), duration);
}

// ============================================================
// REPORT FORM SUBMISSION
// ============================================================

function submitReport() {
  if (!localStorage.getItem('student_jwt')) {
    showToast('🔒 You must be logged in to submit a report.');
    setTimeout(() => { if (typeof openAuthModal === 'function') openAuthModal(); }, 1500);
    return;
  }

  const scamType = document.getElementById('reportScamType').value;
  const platform = document.getElementById('reportPlatform').value;
  const desc = document.getElementById('reportDesc').value.trim();

  if (!scamType || !platform || !desc) {
    showToast('⚠️ Please fill in all required fields.');
    return;
  }

  // AI VALIDATION STEP (Uses Python Backend API now)
  const successEl = document.getElementById('reportSuccess');
  
  fetch('/api/analyze/message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: desc })
  })
  .then(res => res.json())
  .then(aiCheck => {
    // If score is 0, reject
    if (aiCheck.score === 0) {
      showToast('🤖 AI Rejected: Your description does not contain recognizable scam patterns. Please be more detailed.');
      return;
    }
    
    // Save to Database via API
    return fetch('/api/reports', {
      method: 'POST',
      headers: { 
        'Content-Type': 'application/json',
        ...(typeof getAuthHeaders === 'function' ? getAuthHeaders() : {})
      },
      body: JSON.stringify({ type: scamType, platform: platform, desc: desc })
    });
  })
  .then(async res => {
    if (!res) return;

    // FIX 2: Handle Rate Limiting (429 Too Many Requests)
    if (res.status === 429) {
      const errData = await res.json();
      showToast('🚫 ' + (errData.error || 'Rate limit exceeded. Please wait 10 minutes before submitting again.'));
      return;
    }

    if (res.status === 401) {
      showToast('🔒 Please login to submit a scam report to the community feed.');
      if (typeof openAuthModal === 'function') openAuthModal();
      return;
    }

    const data = await res.json();

    // Show contextual feedback
    if (data.duplicate) {
      showToast('🔄 Duplicate detected! Report count incremented instead of adding a new entry.');
    } else {
      showToast('✅ Scam report submitted! AI Status: ' + (data.status || 'Community Report'));
    }

    successEl.style.display = 'flex';
    document.getElementById('reportScamType').value = '';
    document.getElementById('reportPlatform').value = '';
    document.getElementById('reportSenderName').value = '';
    document.getElementById('reportDesc').value = '';

    setTimeout(() => { successEl.style.display = 'none'; }, 6000);

    if (document.getElementById('communityReportsGrid')) {
      loadCommunityReports();
    }
  })
  .catch(err => {
    console.error(err);
    showToast('⚠️ Error connecting to server.');
  });
}

// ============================================================
// LOAD COMMUNITY REPORTS
// ============================================================

function loadCommunityReports() {
  const grid = document.getElementById('communityReportsGrid');
  if (!grid) return;

  fetch('/api/reports')
    .then(res => res.json())
    .then(reports => {
      // Store in window for the modal to access later
      window._cachedReports = reports;
      
      if (reports.length === 0) {
        grid.innerHTML = '<p style="color:#64748b;grid-column:1/-1;text-align:center;">No scams reported yet. Be the first to report and protect others!</p>';
        return;
      }

      grid.innerHTML = reports.map(r => {
        let statusBadge = '';
        if (r.status === 'Verified Scam') {
          statusBadge = `<span class="tag" style="background:rgba(239, 68, 68, 0.1);color:#ef4444; border: 1px solid rgba(239, 68, 68, 0.3);">🔴 Verified Scam</span>`;
        } else if (r.status === 'Under Review') {
          statusBadge = `<span class="tag" style="background:rgba(245, 158, 11, 0.1);color:#f59e0b; border: 1px solid rgba(245, 158, 11, 0.3);">🟡 Under Review</span>`;
        } else {
          statusBadge = `<span class="tag" style="background:rgba(99, 102, 241, 0.1);color:#6366f1; border: 1px solid rgba(99, 102, 241, 0.3);">ℹ️ Community Report</span>`;
        }

        const countBadge = r.report_count > 1
          ? `<div style="font-size:0.75rem; color:#f59e0b; margin-top:4px;">🔥 Reported ${r.report_count} times</div>`
          : '';

        const aiRiskBadge = r.ai_risk_score > 0
          ? `<div style="font-size:0.72rem; color:${r.ai_risk_score > 60 ? '#ef4444' : r.ai_risk_score > 30 ? '#f59e0b' : '#10b981'}; margin-top:4px;">🧠 AI Risk: ${r.ai_risk_score}%</div>`
          : '';

        const trustBadge = r.trust_score
          ? `<div style="font-size:0.72rem; color:#6366f1; margin-top:2px;">🛡️ Reporter Trust: ${r.trust_score}/100</div>`
          : '';

        return `
    <div class="trend-card trend-medium" style="background: rgba(30, 30, 45, 0.5); cursor: pointer; transition: transform 0.2s, box-shadow 0.2s;" onclick="showReportDetails(${r.id})" onmouseover="this.style.transform='translateY(-5px)';this.style.boxShadow='0 10px 20px rgba(0,0,0,0.3)';" onmouseout="this.style.transform='translateY(0)';this.style.boxShadow='none';">
      <div style="display:flex;justify-content:space-between;margin-bottom:8px; align-items: flex-start;">
        <div style="display:flex; flex-direction:column; gap:4px;">
          <span style="color:#94a3b8;font-size:0.75rem;">${r.date}</span>
          ${statusBadge}
        </div>
        <span class="tag" style="background:rgba(255, 255, 255, 0.05);color:#cbd5e1;">${r.platform}</span>
      </div>
      <h3 class="trend-name" style="font-size:1.1rem;margin-bottom:8px;">${r.type}</h3>
      <p class="trend-desc" style="font-style:italic;">&ldquo;${r.desc.substring(0, 80)}${r.desc.length > 80 ? '...' : ''}&rdquo;</p>
      ${countBadge}${aiRiskBadge}${trustBadge}
      <div style="margin-top:12px; color:#6366f1; font-size:0.85rem; font-weight:600;">View Details &rarr;</div>
    </div>
  `}).join('');
    })
    .catch(err => {
      grid.innerHTML = '<p style="color:#ef4444;grid-column:1/-1;text-align:center;">Error loading live feed from backend.</p>';
    });
}

// ============================================================
// DASHBOARD STATS (FEATURE 2)
// ============================================================
let pieChartInstance = null;
let barChartInstance = null;

function loadDashboardStats() {
  const pieCanvas = document.getElementById('scamTrendPieChart');
  if (!pieCanvas) return;

  fetch('/api/stats')
    .then(res => res.json())
    .then(stats => {
      document.getElementById('totalReportsCount').innerText = stats.total_reports;

      if (!stats.top_scam_types || stats.top_scam_types.length === 0) return;

      const labels = stats.top_scam_types.map(s => s.type);
      const data = stats.top_scam_types.map(s => s.count);
      const colors = ['#ef4444', '#f59e0b', '#10b981', '#3b82f6', '#8b5cf6'];

      // Destroy old charts if reloading
      if (pieChartInstance) pieChartInstance.destroy();
      if (barChartInstance) barChartInstance.destroy();

      Chart.defaults.color = '#94a3b8';
      Chart.defaults.font.family = "'Inter', sans-serif";

      pieChartInstance = new Chart(pieCanvas, {
        type: 'doughnut',
        data: {
          labels: labels,
          datasets: [{
            data: data,
            backgroundColor: colors,
            borderWidth: 0,
            hoverOffset: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { position: 'right' },
            title: { display: true, text: 'Scam Categories (Overall)', color: '#e2e8f0' }
          }
        }
      });

      const barCanvas = document.getElementById('scamTrendBarChart');
      barChartInstance = new Chart(barCanvas, {
        type: 'bar',
        data: {
          labels: labels,
          datasets: [{
            label: 'Number of Reports',
            data: data,
            backgroundColor: colors,
            borderRadius: 6
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
            title: { display: true, text: 'Top 5 Reported Scams', color: '#e2e8f0' }
          },
          scales: {
            y: { grid: { color: 'rgba(255,255,255,0.05)' }, beginAtZero: true, ticks: { precision: 0 } },
            x: { grid: { display: false } }
          }
        }
      });
    })
    .catch(console.error);
}

// ============================================================
// MODAL FOR REPORT DETAILS
// ============================================================

function showReportDetails(id) {
  const reports = window._cachedReports || [];
  const report = reports.find(r => r.id === id);
  if (!report) return;

  let modalOverlay = document.getElementById('reportModal');
  if (!modalOverlay) {
    modalOverlay = document.createElement('div');
    modalOverlay.id = 'reportModal';
    modalOverlay.className = 'modal-overlay';
    document.body.appendChild(modalOverlay);
    
    modalOverlay.addEventListener('click', (e) => {
      if (e.target === modalOverlay) closeModal();
    });
  }

  // Fetch AI Analysis from backend for the modal
  fetch('/api/analyze/message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: report.desc })
  })
  .then(res => res.json())
  .then(aiCheck => {
    const riskLevel = aiCheck.score > 25 ? 'High Risk' : aiCheck.score > 10 ? 'Medium Risk' : 'Low Risk';
    const riskColor = aiCheck.score > 25 ? '#ef4444' : aiCheck.score > 10 ? '#f59e0b' : '#10b981';
    
    const analysisHtml = `
      <div style="margin-top: 16px; padding: 12px; background: rgba(30, 30, 45, 0.8); border-radius: 8px; border-left: 4px solid ${riskColor};">
        <h4 style="margin-bottom: 8px; font-size: 0.9rem; color: #cbd5e1;">🤖 AI Analysis (Python Engine)</h4>
        <div style="display:flex; justify-content:space-between; margin-bottom: 8px;">
          <span style="font-size:0.85rem; color:#94a3b8;">Detected Risk:</span>
          <span style="font-size:0.85rem; font-weight:bold; color:${riskColor};">${riskLevel} (${aiCheck.score} pts)</span>
        </div>
        <ul style="font-size:0.85rem; color:#94a3b8; padding-left: 16px; margin:0;">
          ${aiCheck.breakdown.slice(0,3).map(b => `<li style="margin-bottom:4px;">${b.label}</li>`).join('')}
          ${aiCheck.breakdown.length === 0 ? '<li>No specific keywords matched.</li>' : ''}
        </ul>
      </div>
    `;

    modalOverlay.innerHTML = `
      <div class="modal-content">
        <div class="modal-header">
          <div class="modal-title">🚨 ${report.type}</div>
          <button class="modal-close" onclick="closeModal()">&times;</button>
        </div>
        
        <div style="margin-bottom:12px;">
          ${report.status === 'Verified Scam' ? '<span class="tag" style="background:rgba(239, 68, 68, 0.1);color:#ef4444; border: 1px solid rgba(239, 68, 68, 0.3);">🔴 Verified Scam</span>' : ''}
          ${report.status === 'Under Review' ? '<span class="tag" style="background:rgba(245, 158, 11, 0.1);color:#f59e0b; border: 1px solid rgba(245, 158, 11, 0.3);">🟡 Under Review</span>' : ''}
          ${report.status === 'Community Report' ? '<span class="tag" style="background:rgba(99, 102, 241, 0.1);color:#6366f1; border: 1px solid rgba(99, 102, 241, 0.3);">ℹ️ Unverified Community Report</span>' : ''}
        </div>

        <div style="display:flex;gap:8px;margin-bottom:16px;">
          <span class="tag" style="background:rgba(255, 255, 255, 0.05);color:#cbd5e1;">Platform: ${report.platform}</span>
          <span class="tag" style="background:rgba(255, 255, 255, 0.05);color:#cbd5e1;">Date: ${report.date}</span>
          ${report.report_count > 1 ? `<span class="tag" style="background:rgba(245, 158, 11, 0.1);color:#f59e0b;">🔥 Reported ${report.report_count}x</span>` : ''}
        </div>
        <div style="background: rgba(255,255,255,0.03); padding: 16px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.07); font-style: italic; color: #cbd5e1; line-height: 1.5; word-wrap: break-word;">
          "${report.desc}"
        </div>
        ${analysisHtml}
      </div>
    `;

    setTimeout(() => modalOverlay.classList.add('active'), 10);
  });
}

function closeModal() {
  const modalOverlay = document.getElementById('reportModal');
  if (modalOverlay) {
    modalOverlay.classList.remove('active');
    setTimeout(() => modalOverlay.remove(), 300);
  }
}

// ============================================================
// SMOOTH SCROLL FOR ANCHOR LINKS
// ============================================================

document.querySelectorAll('a[href^="#"]').forEach(link => {
  link.addEventListener('click', function(e) {
    const target = document.querySelector(this.getAttribute('href'));
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });
});

// ============================================================
// HERO CTA — navigates to analyzer.html (plain link, no JS needed)
// ============================================================

// ============================================================
// KEYBOARD SHORTCUTS
// ============================================================

document.addEventListener('keydown', (e) => {
  // Enter key in URL input
  if (e.key === 'Enter' && document.activeElement === document.getElementById('urlInput')) {
    analyzeURL();
  }
  // Ctrl+Enter in message textarea
  if (e.key === 'Enter' && e.ctrlKey && document.activeElement === document.getElementById('messageInput')) {
    analyzeMessage();
  }
});

// ============================================================
// INITIALIZE
// ============================================================

document.addEventListener('DOMContentLoaded', () => {
  // Hero stat animation with Intersection Observer
  const heroSection = document.getElementById('hero');
  const heroObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        animateHeroStats();
        heroObserver.unobserve(entry.target);
      }
    });
  }, { threshold: 0.5 });
  if (heroSection) heroObserver.observe(heroSection);

  // Scroll animations
  initScrollAnimations();

  // Trend bars
  initTrendBars();

  // Initial navbar state
  updateActiveNavLink();

  // Load Community Feed if on index page
  loadCommunityReports();
  loadDashboardStats();

  console.log('%c🛡️ StudentShield AI Loaded', 'color:#6366f1;font-size:16px;font-weight:bold;');
  console.log('%cAI-Powered Student Scam Risk Analyzer', 'color:#94a3b8;font-size:12px;');
});
