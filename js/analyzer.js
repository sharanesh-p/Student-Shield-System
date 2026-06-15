/* ============================================================
   StudentShield AI – analyzer.js
   Core Risk Analysis Engine: Message | URL | QR | Company
   ============================================================ */

'use strict';

// ============================================================
// DATA: Scam Indicators & Keywords
// ============================================================

const SCAM_KEYWORDS = {
  paymentRequest: {
    score: 30,
    label: 'Payment / Fee Request',
    words: ['registration fee','pay ₹','pay rs','payment required','fee required','processing fee',
            'refundable deposit','training fee','security deposit','pay now','pay immediately',
            'transfer money','send money','upi payment','gpay','phonepay','paytm','bank transfer',
            'advance payment','subscription fee','joining fee','activation fee','wallet recharge',
            'courier charges','handling charges'],
    description: 'Legitimate companies NEVER ask students to pay fees for internships or jobs.',
    icon: '💰',
    type: 'danger'
  },
  urgencyLanguage: {
    score: 20,
    label: 'Urgency / Pressure Tactics',
    words: ['limited seats','limited time','hurry','respond immediately','act now','last chance',
            'within 24 hours','within 2 hours','today only','expires','deadline','don\'t miss',
            'offer expires','time sensitive','urgent','asap','immediately','right away',
            'before it\'s too late','running out','few slots left','only 5 seats'],
    description: 'Scammers create artificial urgency to prevent you from thinking carefully.',
    icon: '⏰',
    type: 'danger'
  },
  jobScamPhrases: {
    score: 25,
    label: 'Classic Internship / Job Scam Phrases',
    words: ['you have been selected','congratulations you','work from home','earn per day',
            'earn from home','part time job','data entry','copy paste job','simple task',
            'no experience required','no qualification','freshers only','guaranteed job',
            'placement guaranteed','100% job assurance','confirmed internship',
            'stipend of','earning ₹','earn up to','daily earning'],
    description: 'These phrases are extremely common in fake job and internship scams.',
    icon: '💼',
    type: 'danger'
  },
  suspiciousContacts: {
    score: 15,
    label: 'Non-Professional Contact Method',
    words: ['whatsapp only','contact on whatsapp','telegram only','call on whatsapp',
            'gmail.com','yahoo.com','hotmail.com','outlook.com','our recruiter will contact',
            'no official email','our hr will whatsapp you'],
    description: 'Legitimate companies use official company email domains, not Gmail or Yahoo.',
    icon: '📧',
    type: 'warning'
  },
  personalInfoRequest: {
    score: 15,
    label: 'Sensitive Information Request',
    words: ['aadhar card','pan card','bank account','ifsc code','account number','otp',
            'password','date of birth','mother name','father name','bank details',
            'passport copy','send your details','your personal details'],
    description: 'Sharing personal or banking details with unknown sources is dangerous.',
    icon: '🔒',
    type: 'warning'
  },
  highRewardPromise: {
    score: 15,
    label: 'Unrealistic Reward Promise',
    words: ['earn 50000','earn 1 lakh','earn lakhs','work 2 hours earn','high salary',
            'free laptop','free iphone','win prize','reward of','gift card','amazon voucher',
            'scholarship of 1 lakh','free certification','free training','free course'],
    description: 'If an offer seems too good to be true, it almost certainly is.',
    icon: '🤑',
    type: 'warning'
  },
  grammarIssues: {
    score: 10,
    label: 'Grammar / Spelling Issues',
    words: ['kindly revert','do the needful','we are here to inform you that','we wishes',
            'respected sir/madam','this is to inform you','your profile has been shortlisted',
            'as per your profile','your cv has been selected','we are looking forward for your',
            'kindly contact us','kindly deposit'],
    description: 'Suspicious grammar patterns often indicate unprofessional or automated messages.',
    icon: '📝',
    type: 'warning'
  }
};

const SCAM_TYPE_MAP = {
  paymentRequest:     'Fake Internship / Job Scam',
  jobScamPhrases:     'Fake Job Offer Scam',
  urgencyLanguage:    'High-Pressure Scam',
  suspiciousContacts: 'Phishing / Contact Scam',
  personalInfoRequest:'Identity / Credential Theft Scam',
  highRewardPromise:  'Too-Good-To-Be-True Scam',
};

const SAFE_TLDS = ['com','org','net','edu','gov','in','co.in','ac.in','io','tech','app','dev'];
const DANGEROUS_TLDS = ['xyz','tk','ml','ga','cf','gq','info','biz','click','link','online','site','website','win','top','pw','cc'];
const SUSPICIOUS_WORDS_IN_URL = ['free','win','prize','claim','verify','secure','login','signin','account','update','confirm',
                                  'internship-free','scholarship-free','job-offer','career-portal','apply-now','get-job',
                                  'placement-offer','recruitment-fake'];
const TRUSTED_DOMAINS = ['google.com','linkedin.com','naukri.com','internshala.com','indeed.com','glassdoor.com',
                          'infosys.com','wipro.com','tcs.com','hcl.com','cognizant.com','accenture.com',
                          'amazon.com','microsoft.com','ibm.com','oracle.com','govt.in','gov.in','nic.in'];

const RECOMMENDATIONS = {
  high: [
    '🚫 Do NOT pay any registration or processing fee — it is almost certainly a scam.',
    '📞 Report this to your college placement cell immediately.',
    '🌐 Verify the company on MCA (mca.gov.in) or LinkedIn before responding.',
    '🚨 Report to Cyber Crime: cybercrime.gov.in or call 1930.',
    '🗑️ Delete the message and block the sender.',
  ],
  medium: [
    '🔍 Verify the company name on LinkedIn and their official website.',
    '📧 Check if the email uses an official company domain (not Gmail/Yahoo).',
    '📞 Call the company\'s official HR number to confirm the offer.',
    '💳 Never pay any fee — legitimate internships are free to apply.',
    '👥 Ask seniors or your placement cell to review the offer.',
  ],
  low: [
    '✅ This message appears relatively safe, but stay cautious.',
    '🔍 Always verify any job/internship through the company\'s official website.',
    '📋 Never share sensitive documents before a formal offer letter.',
    '📣 When in doubt, consult your college placement cell.',
  ]
};

// ============================================================
// MESSAGE ANALYZER
// ============================================================

async function analyzeMessage() {
  if (!localStorage.getItem('student_jwt')) {
    showToast('🔒 You must be logged in to use this feature.');
    setTimeout(() => { if (typeof openAuthModal === 'function') openAuthModal(); }, 1500);
    return;
  }

  const input = document.getElementById('messageInput').value.trim();
  if (!input) { showToast('⚠️ Please enter a message to analyze.'); return; }

  const btn = document.getElementById('analyzeMessageBtn');
  const ogText = btn.innerHTML;
  
  // Simulated Loading State
  btn.innerHTML = `<span class="btn-text" style="display:flex;align-items:center;justify-content:center;gap:8px;">
                     <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="spin-anim"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>
                     Analyzing with AI...
                   </span>`;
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

    // FIX 6: Map rich 'triggers' with why/example into UI-friendly format
    const uiTriggered = (result.triggers || result.breakdown || []).map(t => ({
      label: t.label,
      score: t.score,
      icon: t.score >= 25 ? '🚨' : '⚠️',
      type: t.score >= 25 ? 'danger' : 'warning',
      description: t.why || '',
      example: t.example || ''
    }));

    const mappedResult = {
      score: result.score,
      level: result.score >= 70 ? 'High' : result.score >= 40 ? 'Medium' : 'Low',
      levelClass: result.score >= 70 ? 'high' : result.score >= 40 ? 'medium' : 'low',
      triggered: uiTriggered,
      breakdown: result.breakdown,
      ml_confidence: result.ml_confidence,
      dominantScamType: result.detected_category !== "Safe / Normal Text" ? result.detected_category : null,
      recommendations: RECOMMENDATIONS[result.score >= 70 ? 'high' : result.score >= 40 ? 'medium' : 'low']
    };

    renderRiskReport('messageResult', mappedResult, 'Message Risk Report');
  } catch (err) {
    console.error(err);
    showToast('⚠️ Error connecting to AI Backend.');
    btn.innerHTML = ogText;
    btn.disabled = false;
  }
}

// ============================================================
// URL ANALYZER
// ============================================================

async function analyzeURL() {
  if (!localStorage.getItem('student_jwt')) {
    showToast('🔒 You must be logged in to use this feature.');
    setTimeout(() => { if (typeof openAuthModal === 'function') openAuthModal(); }, 1500);
    return;
  }

  const input = document.getElementById('urlInput').value.trim();
  if (!input) { showToast('⚠️ Please enter a URL or domain to check.'); return; }
  
  // Basic URL validation: must not contain spaces and must have at least one dot
  if (input.includes(' ') || !input.includes('.')) {
    showToast('⚠️ Invalid URL format. Please enter a valid link or domain.');
    return;
  }
  
  const btn = document.querySelector('#panel-url .analyze-btn');
  const ogText = btn.innerHTML;
  
  // Simulated Loading State
  btn.innerHTML = `<span class="btn-text" style="display:flex;align-items:center;justify-content:center;gap:8px;">
                     <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="spin-anim"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>
                     Connecting to Threat DB API...
                   </span>`;
  btn.disabled = true;

  try {
    const res = await fetch('/api/analyze/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: input })
    });
    
    if (!res.ok) throw new Error('API failed');
    const result = await res.json();
    
    // We need to map the Python response back to what the frontend expects
    const finalScore = Math.min(100, Math.round(result.score));
    const { level, levelClass } = getRiskLevel(finalScore);
    
    // Convert backend 'breakdown' to 'triggered' format for the UI
    const triggered = result.breakdown.map(b => ({
      label: b.label,
      description: result.indicators.find(i => true) || 'Suspicious pattern matched',
      icon: b.score > 20 ? '🚨' : '⚠️',
      type: b.score > 20 ? 'danger' : 'warning',
      score: b.score
    }));

    if (triggered.length === 0) {
      triggered.push({ label: 'No major red flags detected', description: 'URL appears relatively clean, but always verify independently.', icon: '✅', type: 'success', score: 0 });
    }

    const mappedResult = {
      score: finalScore,
      level,
      levelClass,
      triggered,
      breakdown: result.breakdown,
      ml_confidence: result.ml_confidence,
      dominantScamType: result.score > 40 ? 'Phishing / Malicious Link' : null,
      recommendations: result.recs.length > 0 ? result.recs : (RECOMMENDATIONS[level.toLowerCase()] || RECOMMENDATIONS.low)
    };
    
    btn.innerHTML = ogText;
    btn.disabled = false;
    
    renderRiskReport('urlResult', mappedResult, 'URL Threat Analysis Report');
  } catch (err) {
    console.error(err);
    showToast('⚠️ Error connecting to Threat DB API.');
    btn.innerHTML = ogText;
    btn.disabled = false;
  }
}

// ============================================================
// QR ANALYZER
// ============================================================

let qrDecodedURL = '';

function handleQRUpload(event) {
  const file = event.target.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = function(e) {
    const img = document.getElementById('qrPreviewImg');
    img.src = e.target.result;

    const canvas = document.getElementById('qrCanvas');
    const ctx = canvas.getContext('2d');
    const image = new Image();
    image.onload = function() {
      canvas.width = image.width;
      canvas.height = image.height;
      ctx.drawImage(image, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: 'dontInvert' });

      const previewArea = document.getElementById('qrPreviewArea');
      const analyzeBtn = document.getElementById('analyzeQRBtn');
      const decodedDiv = document.getElementById('qrDecodedUrl');
      const uploadArea = document.getElementById('qrUploadArea');

      uploadArea.style.display = 'none';
      previewArea.style.display = 'block';
      analyzeBtn.style.display = 'block';

      if (code) {
        qrDecodedURL = code.data;
        decodedDiv.innerHTML = `<strong style="color:#94a3b8;font-size:0.78rem;display:block;margin-bottom:4px;">Decoded URL:</strong>${code.data}`;
        decodedDiv.style.borderLeft = '3px solid #6366f1';
      } else {
        qrDecodedURL = '';
        decodedDiv.innerHTML = `<span style="color:#ef4444;">⚠️ Could not decode QR code. Try a clearer image.</span>`;
        analyzeBtn.style.display = 'none';
      }
    };
    image.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

async function fetchURLAnalysisAPI(url) {
  try {
    const res = await fetch('/api/analyze/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url })
    });
    if (!res.ok) throw new Error('API failed');
    return await res.json();
  } catch (err) {
    console.error(err);
    return { score: 10, breakdown: [], indicators: [], recs: [] };
  }
}

async function analyzeQR() {
  if (!localStorage.getItem('student_jwt')) {
    showToast('🔒 You must be logged in to use this feature.');
    setTimeout(() => { if (typeof openAuthModal === 'function') openAuthModal(); }, 1500);
    return;
  }

  if (!qrDecodedURL) { showToast('⚠️ No QR code decoded yet.'); return; }
  
  const btn = document.getElementById('analyzeQRBtn');
  const ogText = btn.innerHTML;
  btn.innerHTML = `<span class="btn-text">Analyzing with Threat DB...</span>`;
  btn.disabled = true;

  const result = await fetchURLAnalysisAPI(qrDecodedURL);
  
  const finalScore = Math.min(100, Math.round(result.score));
  const { level, levelClass } = getRiskLevel(finalScore);
  const triggered = result.breakdown.map(b => ({
    label: b.label,
    description: result.indicators[0] || 'Pattern matched',
    icon: b.score > 20 ? '🚨' : '⚠️',
    type: b.score > 20 ? 'danger' : 'warning',
    score: b.score
  }));
  if (triggered.length === 0) {
    triggered.push({ label: 'Clean URL', description: 'No red flags detected.', icon: '✅', type: 'success', score: 0 });
  }

  const mappedResult = {
    score: finalScore,
    level,
    levelClass,
    triggered,
    breakdown: result.breakdown,
    dominantScamType: null,
    recommendations: result.recs.length > 0 ? result.recs : RECOMMENDATIONS.low
  };
  
  mappedResult.title = 'QR Code Risk Report';
  mappedResult.qrUrl = qrDecodedURL;

  btn.innerHTML = ogText;
  btn.disabled = false;

  renderRiskReport('qrResult', mappedResult, 'QR Code Risk Report');
}

// ============================================================
// COMPANY VERIFIER
// ============================================================

async function verifyCompany() {
  if (!localStorage.getItem('student_jwt')) {
    showToast('🔒 You must be logged in to use this feature.');
    setTimeout(() => { if (typeof openAuthModal === 'function') openAuthModal(); }, 1500);
    return;
  }

  const name = document.getElementById('companyName').value.trim();
  const website = document.getElementById('companyWebsite').value.trim();
  const email = document.getElementById('companyEmail').value.trim();
  const jobType = document.getElementById('jobType').value;

  if (!name) { showToast('⚠️ Please enter a company name.'); return; }

  const btn = document.querySelector('#panel-company .analyze-btn');
  const ogText = btn.innerHTML;
  if (btn) {
    btn.innerHTML = `<span class="btn-text">Verifying Company via DB...</span>`;
    btn.disabled = true;
  }

  let totalScore = 0;
  let triggered = [];
  let apiBreakdown = [];

  // Checked boxes score
  let checkboxScore = 0;
  document.querySelectorAll('.check-item input[type=checkbox]:checked').forEach(cb => {
    checkboxScore += parseInt(cb.value);
  });
  totalScore += checkboxScore;

  if (document.getElementById('ck-fee').checked) {
    triggered.push({ label: 'Registration Fee Requested', description: 'No legitimate company charges students to apply or join.', icon: '💰', type: 'danger', score: 30 });
  }
  if (document.getElementById('ck-urgency').checked) {
    triggered.push({ label: 'Immediate Response Required', description: 'Urgency is a pressure tactic used by scammers.', icon: '⏰', type: 'danger', score: 20 });
  }
  if (document.getElementById('ck-whatsapp').checked) {
    triggered.push({ label: 'WhatsApp-Only Contact', description: 'Legitimate companies provide official contact information.', icon: '📱', type: 'warning', score: 15 });
  }
  if (document.getElementById('ck-nointerv').checked) {
    triggered.push({ label: 'No Interview Conducted', description: 'Real companies always interview candidates before selection.', icon: '🎤', type: 'warning', score: 10 });
  }
  if (document.getElementById('ck-docs').checked) {
    triggered.push({ label: 'Documents Requested Upfront', description: 'Sharing documents before a formal offer letter is risky.', icon: '📄', type: 'warning', score: 10 });
  }
  if (document.getElementById('ck-highpay').checked) {
    triggered.push({ label: 'Unrealistically High Salary', description: 'Too-good-to-be-true pay is a classic scam tactic.', icon: '🤑', type: 'warning', score: 20 });
  }

  let companyTrustData = null;

  try {
    // Check with backend Job Verification DB
    const res = await fetch('/api/analyze/company', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ companyName: name, website, email })
    });
    
    if (res.ok) {
      const apiResult = await res.json();
      totalScore += apiResult.score || 0;
      apiBreakdown = apiResult.breakdown || [];
      companyTrustData = apiResult;
      
      if (apiResult.breakdown) {
        const apiTriggers = apiResult.breakdown.map(b => ({
          label: b.label,
          description: apiResult.indicators.find(i => i.includes(b.label) || i.includes('not match') || i.includes('never use')) || 'Verification failed.',
          icon: b.score > 20 ? '🚨' : '⚠️',
          type: b.score > 20 ? 'danger' : 'warning',
          score: b.score
        }));
        triggered = triggered.concat(apiTriggers);
      }

      if (apiResult.indicators && !apiResult.error) {
        apiResult.indicators.filter(i => i.includes('✅')).forEach(goodInd => {
          triggered.push({ label: 'Verification Passed', description: goodInd, icon: '✅', type: 'success', score: 0 });
        });
      }
    }
  } catch(e) {
    console.error("API Error", e);
  }

  // Company name suspicion
  const suspCompanyWords = ['tech solutions','it services','global','international','consultancy','pvt','enterprises'];
  const compLower = name.toLowerCase();
  const matchedSusp = suspCompanyWords.filter(w => compLower.includes(w));
  if (matchedSusp.length >= 2) {
    triggered.push({ label: 'Generic Company Name Pattern', description: 'Scam companies often use generic-sounding names with multiple buzzwords.', icon: '🏢', type: 'warning', score: 8 });
    totalScore += 8;
  }

  const finalScore = Math.min(100, Math.round(totalScore));
  const { level, levelClass } = getRiskLevel(finalScore);

  if (triggered.length === 0) {
    triggered.push({ label: 'No Red Flags Identified', description: 'Based on the information provided, no major warning signs were found.', icon: '✅', type: 'success', score: 0 });
  }

  const companyRecs = [...(RECOMMENDATIONS[level.toLowerCase()] || RECOMMENDATIONS.low)];
  companyRecs.push('🔗 Search the company on MCA India: mca.gov.in/content/mca/global/en/mca/fo-llp-efiling.html');
  companyRecs.push('💼 Verify on LinkedIn: linkedin.com/company/' + encodeURIComponent(name.toLowerCase().replace(/\s+/g,'-')));

  const mappedResult = {
    score: finalScore, level, levelClass, triggered,
    breakdown: apiBreakdown,
    dominantScamType: finalScore > 60 ? 'Fraudulent Company / Fake Recruiter' : null,
    recommendations: companyRecs,
    trustData: companyTrustData
  };

  renderCompanyTrustReport('companyResult', mappedResult);

  if (btn) {
    btn.innerHTML = ogText;
    btn.disabled = false;
  }
}

// Special render function for the Company Trust Verification Engine
function renderCompanyTrustReport(containerId, data) {
  const container = document.getElementById(containerId);
  if (!container) return;
  
  // Create a temporary container to use the existing renderRiskReport
  const tempDiv = document.createElement('div');
  tempDiv.id = 'tempCompanyResult';
  container.innerHTML = '';
  container.appendChild(tempDiv);
  
  // Call the main render function
  renderRiskReport('tempCompanyResult', data, 'Recruitment Authenticity Analyzer');
  
  // Prepend the Trust Verification Box if we have API data
  if (data.trustData && data.trustData.official_company) {
    const td = data.trustData;
    const knownScamsList = (td.known_scams && td.known_scams.length > 0) 
      ? td.known_scams.map(s => `<li style="margin-bottom:4px;">⚠️ ${s}</li>`).join('') 
      : '<li>No specific patterns recorded</li>';

    const trustHtml = `
      <div style="background:rgba(99,102,241,0.05); border:1px solid rgba(99,102,241,0.2); border-radius:12px; padding:20px; margin-bottom:24px;">
        <h4 style="margin:0 0 16px 0; color:#818cf8; font-size:1.1rem; border-bottom:1px solid rgba(99,102,241,0.1); padding-bottom:8px; display:flex; align-items:center; gap:8px;">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          Company Trust Report
        </h4>
        <div style="display:grid; grid-template-columns: 1fr 1fr; gap:16px; font-size:0.9rem;">
          <div>
            <div style="color:#94a3b8; font-size:0.8rem; margin-bottom:2px;">Target Company</div>
            <div style="color:#e2e8f0; font-weight:600;">${td.official_company}</div>
          </div>
          <div>
            <div style="color:#94a3b8; font-size:0.8rem; margin-bottom:2px;">Official Careers Domain</div>
            <div style="color:#10b981; font-weight:600;">${td.official_domains.join(', ')}</div>
          </div>
          <div>
            <div style="color:#94a3b8; font-size:0.8rem; margin-bottom:2px;">Domain Match</div>
            <div style="color:${td.domain_match.includes('Yes') ? '#10b981' : (td.domain_match.includes('No') ? '#ef4444' : '#cbd5e1')}; font-weight:600;">${td.domain_match}</div>
          </div>
          <div>
            <div style="color:#94a3b8; font-size:0.8rem; margin-bottom:2px;">Email Match</div>
            <div style="color:${td.email_match.includes('Yes') ? '#10b981' : (td.email_match.includes('No') ? '#ef4444' : '#cbd5e1')}; font-weight:600;">${td.email_match}</div>
          </div>
        </div>
        <div style="margin-top:20px; padding-top:16px; border-top:1px dashed rgba(255,255,255,0.1);">
          <div style="color:#94a3b8; font-size:0.85rem; margin-bottom:8px;">Known Scam Indicators for ${td.official_company}:</div>
          <ul style="margin:0; padding-left:16px; color:#cbd5e1; font-size:0.85rem; list-style-type:none; padding:0;">
            ${knownScamsList}
          </ul>
        </div>
      </div>
    `;
    
    container.insertAdjacentHTML('afterbegin', trustHtml);
  }
}

// ============================================================
// RENDER RISK REPORT
// ============================================================

function renderRiskReport(containerId, data, title) {
  const container = document.getElementById(containerId);
  const { score, level, levelClass, triggered, breakdown, ml_confidence, dominantScamType, recommendations } = data;

  const now = new Date().toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });

  // Gauge rotation: -90deg (0%) to +90deg (100%)
  const needleAngle = -90 + (score / 100) * 180;
  const gaugeColor = levelClass === 'low'
    ? `conic-gradient(rgba(16,185,129,0.15) 0deg ${score * 1.8}deg, rgba(255,255,255,0.05) ${score * 1.8}deg 180deg, transparent 180deg)`
    : levelClass === 'medium'
    ? `conic-gradient(rgba(245,158,11,0.15) 0deg ${score * 1.8}deg, rgba(255,255,255,0.05) ${score * 1.8}deg 180deg, transparent 180deg)`
    : `conic-gradient(rgba(239,68,68,0.15) 0deg ${score * 1.8}deg, rgba(255,255,255,0.05) ${score * 1.8}deg 180deg, transparent 180deg)`;

  const scoreColor = levelClass === 'low' ? '#10b981' : levelClass === 'medium' ? '#f59e0b' : '#ef4444';

  const scamBadge = dominantScamType
    ? `<div class="scam-type-badge ${levelClass === 'low' ? 'safe' : levelClass === 'medium' ? 'warning' : 'danger'}">
        🎯 Detected Pattern: ${dominantScamType}
       </div>`
    : '';

  const mlBadge = ml_confidence !== undefined
    ? `<div style="margin-bottom: 16px; padding: 12px; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.3); border-radius: 8px; display: flex; align-items: center; gap: 8px;">
         <span style="font-size: 1.2rem;">🧠</span>
         <div>
           <strong style="color: #cbd5e1; display: block; font-size: 0.9rem;">Machine Learning Engine (Naive Bayes)</strong>
           <span style="color: ${ml_confidence > 50 ? '#ef4444' : '#10b981'}; font-weight: 600; font-size: 1.1rem;">
             ${ml_confidence}% Scam Probability
           </span>
         </div>
       </div>`
    : '';

  // FIX 6: Render deep explainability — show 'why' and 'example' for each trigger
  const indicatorsHTML = triggered.map(t => `
    <div class="indicator-item flag-${t.type}">
      <span class="indicator-icon">${t.icon}</span>
      <div class="indicator-text">
        <strong>${t.label}${t.score > 0 ? ` <span style="color:${t.type==='danger'?'#ef4444':t.type==='warning'?'#f59e0b':'#10b981'};font-size:0.78rem;">(+${t.score} risk pts)</span>` : ''}</strong>
        ${t.description ? `<span style="color:#94a3b8;display:block;margin-top:3px;">${t.description}</span>` : ''}
        ${t.example ? `<span style="color:#64748b;display:block;margin-top:4px;font-style:italic;font-size:0.8rem;background:rgba(255,255,255,0.03);padding:6px 8px;border-radius:4px;border-left:2px solid #6366f1;">📌 Example: ${t.example}</span>` : ''}
      </div>
    </div>
  `).join('');

  const breakdownHTML = breakdown.filter(b => b.max > 0).map(b => {
    const pct = Math.round((b.score / b.max) * 100);
    const barColor = pct > 60 ? '#ef4444' : pct > 30 ? '#f59e0b' : '#10b981';
    return `
      <div class="breakdown-item">
        <div class="breakdown-label">
          <span>${b.label}</span>
          <span style="color:${barColor}">${b.score}/${b.max}</span>
        </div>
        <div class="breakdown-bar-bg">
          <div class="breakdown-bar" style="width:${pct}%; background:${barColor};"></div>
        </div>
      </div>
    `;
  }).join('');

  const recsHTML = recommendations.map(r => `
    <div class="rec-item"><span>→</span><span>${r}</span></div>
  `).join('');

  container.innerHTML = `
    <div class="risk-report">
      <div class="report-header">
        <h3>${title}</h3>
        <span class="report-timestamp">${now}</span>
      </div>

      <div class="score-gauge-wrap">
        <div class="gauge-container">
          <div class="gauge-bg"></div>
          <div class="gauge-fill" id="gaugeFill_${containerId}" style="background:${gaugeColor};"></div>
          <div class="gauge-inner"></div>
          <div class="gauge-needle" id="gaugeNeedle_${containerId}" style="transform:translateX(-50%) rotate(-90deg);"></div>
        </div>
        <div class="gauge-score" style="color:${scoreColor};" id="gaugeScore_${containerId}">0%</div>
        <span class="gauge-label label-${levelClass}">${level} Risk</span>
        ${scamBadge}
      </div>

      ${breakdown.length > 0 ? `
      <div class="score-breakdown">
        <h4>📊 Analysis Breakdown</h4>
        ${mlBadge}
        <div style="max-width: 200px; margin: 0 auto 24px;">
          <canvas id="chart_${containerId}"></canvas>
        </div>
        ${breakdownHTML}
      </div>` : ''}

      <div class="indicators-section">
        <h4>🔍 Detected Indicators</h4>
        <div class="indicator-list">${indicatorsHTML}</div>
      </div>

      <div class="recommendations">
        <h4>🛡️ Safety Recommendations</h4>
        <div class="rec-list">${recsHTML}</div>
      </div>
      
      ${(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id) ? '' : `
      <div style="margin-top: 30px; text-align: center;">
        <button class="btn-primary" onclick="downloadPDF('${containerId}')" style="display: inline-flex; align-items: center; justify-content: center; width: auto; padding: 12px 24px;">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:8px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          Download PDF Report
        </button>
      </div>`}
    </div>
  `;

  // Animate score and gauge
  setTimeout(() => {
    // Needle
    const needle = document.getElementById(`gaugeNeedle_${containerId}`);
    if (needle) needle.style.transform = `translateX(-50%) rotate(${needleAngle}deg)`;

    // Score counter
    animateCounter(`gaugeScore_${containerId}`, 0, score, 1000, '%');

    // Breakdown bars
    container.querySelectorAll('.breakdown-bar').forEach(bar => {
      const target = bar.style.width;
      bar.style.width = '0%';
      setTimeout(() => { bar.style.width = target; }, 100);
    });

    // Chart.js render
    if (breakdown.length > 0) {
      renderRiskChart(`chart_${containerId}`, breakdown);
    }
  }, 100);

  // Scroll to result
  container.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ============================================================
// PDF GENERATION & CHART RENDERING
// ============================================================

function downloadPDF(containerId) {
  const container = document.getElementById(containerId);
  
  // Show toast
  showToast('📄 Generating PDF Report...');

  // Hide the download button from the PDF output temporarily
  const btn = container.querySelector('button.btn-primary');
  if (btn) btn.style.display = 'none';

  // Expand any scrollable areas for printing
  const scrollables = container.querySelectorAll('[style*="overflow-y:auto"]');
  scrollables.forEach(el => {
    el.dataset.oldMaxHeight = el.style.maxHeight;
    el.style.maxHeight = 'none';
    el.style.overflow = 'visible';
  });

  // Force explicit colors for html2canvas
  const originalBg = container.style.background;
  const originalColor = container.style.color;
  container.style.background = '#0a0a0f';
  container.style.color = '#e2e8f0';
  container.style.padding = '20px';

  const opt = {
    margin:       10,
    filename:     'StudentShield_Risk_Report.pdf',
    image:        { type: 'jpeg', quality: 0.98 },
    html2canvas:  { scale: 2, useCORS: true, backgroundColor: '#0a0a0f' },
    jsPDF:        { unit: 'mm', format: 'a4', orientation: 'portrait' }
  };
  
  html2pdf().set(opt).from(container).save().then(() => {
    // Restore elements
    if (btn) btn.style.display = 'inline-flex';
    container.style.background = originalBg;
    container.style.color = originalColor;
    container.style.padding = '';
    scrollables.forEach(el => {
      el.style.maxHeight = el.dataset.oldMaxHeight;
      el.style.overflow = 'auto';
    });
    showToast('✅ PDF Downloaded Successfully');
  });
}

let activeCharts = {};
function renderRiskChart(canvasId, breakdown) {
  if (typeof Chart === 'undefined') return;

  const ctx = document.getElementById(canvasId);
  if (!ctx) return;
  
  if (activeCharts[canvasId]) {
    activeCharts[canvasId].destroy();
  }

  const labels = breakdown.map(b => b.label);
  const data = breakdown.map(b => b.score);
  const colors = breakdown.map(b => {
    const pct = b.max > 0 ? b.score / b.max : 0;
    return pct > 0.6 ? '#ef4444' : pct > 0.3 ? '#f59e0b' : '#10b981';
  });

  activeCharts[canvasId] = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: labels,
      datasets: [{
        data: data,
        backgroundColor: colors,
        borderWidth: 0,
        hoverOffset: 6
      }]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: 'rgba(15, 15, 24, 0.9)',
          titleColor: '#f8fafc',
          bodyColor: '#cbd5e1',
          borderColor: '#1e1e2d',
          borderWidth: 1,
          callbacks: {
            label: function(context) {
              return ' ' + context.label + ': ' + context.raw + ' pts risk';
            }
          }
        }
      },
      cutout: '75%'
    }
  });
}

// ============================================================
// HELPER FUNCTIONS
// ============================================================

function getRiskLevel(score) {
  if (score <= 30) return { level: 'Low', levelClass: 'low' };
  if (score <= 60) return { level: 'Medium', levelClass: 'medium' };
  return { level: 'High', levelClass: 'high' };
}

function animateCounter(elementId, start, end, duration, suffix = '') {
  const el = document.getElementById(elementId);
  if (!el) return;
  const startTime = performance.now();
  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    const current = Math.round(start + (end - start) * eased);
    el.textContent = current + suffix;
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => Array.from({ length: n + 1 }, (_, j) => i === 0 ? j : j === 0 ? i : 0));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i-1] === b[j-1] ? dp[i-1][j-1] : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
    }
  }
  return dp[m][n];
}

function setButtonLoading(btn, loading) {
  if (!btn) return;
  const text = btn.querySelector('.btn-text');
  const loader = btn.querySelector('.btn-loader');
  if (text) text.style.display = loading ? 'none' : 'flex';
  if (loader) loader.style.display = loading ? 'flex' : 'none';
  btn.disabled = loading;
}

// ============================================================
// SAMPLE DATA LOADERS
// ============================================================

const SAMPLES = {
  scam1: `Congratulations!

You have been selected for a Summer Internship 2024 at Infosys Technologies.

Your profile has been shortlisted from naukri.com. This is a WORK FROM HOME internship with a stipend of ₹25,000 per month.

To confirm your slot, kindly pay ₹999 registration fee immediately via UPI/GPay to 9876543210@paytm.

Limited seats available! Only 5 seats left. Respond within 2 hours to confirm.

Contact HR on WhatsApp only: +91 9876543210
hr.infosys2024@gmail.com`,

  scam2: `Dear Student,

Congratulations! You have been awarded the National Merit Scholarship 2024 worth ₹50,000.

Your application has been selected by the Ministry of Education. To process your scholarship, you need to pay a refundable processing fee of ₹750 via UPI.

Send your Aadhar Card and bank account number to confirm eligibility.

Offer expires TODAY. Hurry! Act now before it's too late.

Call/WhatsApp: +91 8765432109`,

  legit: `Dear Rahul,

Thank you for attending the interview for the Software Engineering Intern position at Infosys Limited.

We are pleased to inform you that you have been shortlisted for the next round. The final interview will be conducted on 15 June 2024 at 10:00 AM via Microsoft Teams.

Please bring your college ID and resume.

For queries, contact: hr.recruitment@infosys.com
HR Department | Infosys Limited | Bengaluru - 560100`
};

function loadSample(key) {
  document.getElementById('messageInput').value = SAMPLES[key] || '';
  updateCharCount();
}

function updateCharCount() {
  const ta = document.getElementById('messageInput');
  if (ta) {
    const counter = document.getElementById('msgCharCount');
    if (counter) counter.textContent = ta.value.length;
  }
}

const URL_SAMPLES = {
  fake1: 'http://google-internship-apply-free.xyz/register?slot=student',
  fake2: 'http://infosys-careers-jobs.tk/apply-now-internship',
  real:  'https://internshala.com/internships/computer-science-internship'
};

function loadURLSample(key) {
  document.getElementById('urlInput').value = URL_SAMPLES[key] || '';
}

// ============================================================
// FEATURE 5: SCREENSHOT ANALYZER (Client-side OCR)
// ============================================================
let currentImageFile = null;

function handleImageUpload(event) {
  const file = event.target.files[0];
  if (!file) return;

  // Max 5MB
  if (file.size > 5 * 1024 * 1024) {
    showToast('⚠️ Image too large (Max 5MB).');
    return;
  }

  currentImageFile = file;

  const reader = new FileReader();
  reader.onload = function(e) {
    document.getElementById('imageUploadBox').style.display = 'none';
    document.getElementById('imagePreviewContainer').style.display = 'block';
    document.getElementById('imagePreview').src = e.target.result;
    
    document.getElementById('analyzeImageBtn').style.display = 'flex';
    document.getElementById('analyzeImageBtn').disabled = false;
    
    // Reset previous results
    document.getElementById('imageResult').innerHTML = `
      <div class="result-placeholder">
        <div class="placeholder-icon">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
        </div>
        <p>Ready to extract text. Click the analyze button.</p>
      </div>`;
    document.getElementById('ocrProgress').style.display = 'none';
  };
  reader.readAsDataURL(file);
}

async function extractAndAnalyzeImage() {
  if (!currentImageFile) return;

  const btn = document.getElementById('analyzeImageBtn');
  const progressDiv = document.getElementById('ocrProgress');
  
  btn.disabled = true;
  btn.innerHTML = `<span class="btn-text"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="animation:spin 1s linear infinite"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Extracting Text...</span>`;
  progressDiv.style.display = 'block';
  progressDiv.innerText = 'Initializing OCR Engine...';

  try {
    // Run Client-Side OCR
    const worker = await Tesseract.createWorker({
      logger: m => {
        if (m.status === 'recognizing text') {
          progressDiv.innerText = `Extracting Text: ${Math.round(m.progress * 100)}%`;
        }
      }
    });
    
    await worker.loadLanguage('eng');
    await worker.initialize('eng');
    const { data: { text } } = await worker.recognize(currentImageFile);
    await worker.terminate();

    if (!text || text.trim().length < 5) {
      showToast('⚠️ Could not extract readable text from this image.');
      btn.innerHTML = `<span class="btn-text">Extract Text & Analyze</span>`;
      btn.disabled = false;
      progressDiv.style.display = 'none';
      return;
    }

    progressDiv.innerText = 'Text Extracted! Running Threat Analysis...';

    // Pipe the extracted text to our existing NLP backend
    const res = await fetch('http://localhost:5000/api/analyze/message', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: text.trim() })
    });

    if (!res.ok) throw new Error('API failed');
    const result = await res.json();

    const uiTriggered = (result.triggers || result.breakdown || []).map(t => ({
      label: t.label,
      score: t.score,
      icon: t.score >= 25 ? '🚨' : '⚠️',
      type: t.score >= 25 ? 'danger' : 'warning',
      description: t.why || '',
      example: t.example || ''
    }));

    const mappedResult = {
      score: result.score,
      level: result.score >= 70 ? 'High' : result.score >= 40 ? 'Medium' : 'Low',
      levelClass: result.score >= 70 ? 'high' : result.score >= 40 ? 'medium' : 'low',
      triggered: uiTriggered,
      breakdown: result.breakdown,
      ml_confidence: result.ml_confidence,
      dominantScamType: result.detected_category !== "Safe / Normal Text" ? result.detected_category : null,
      recommendations: RECOMMENDATIONS[result.score >= 70 ? 'high' : result.score >= 40 ? 'medium' : 'low'],
      extractedText: text.trim() // pass this to renderRiskReport to show what we found
    };

    btn.innerHTML = `<span class="btn-text">Extract Text & Analyze</span>`;
    btn.disabled = false;
    progressDiv.style.display = 'none';
    
    // We modify renderRiskReport behavior slightly to handle extracted text
    renderImageRiskReport('imageResult', mappedResult);

  } catch (err) {
    console.error(err);
    showToast('⚠️ Error processing image.');
    btn.innerHTML = `<span class="btn-text">Extract Text & Analyze</span>`;
    btn.disabled = false;
    progressDiv.style.display = 'none';
  }
}

// Special render function for image so we can show the extracted text
function renderImageRiskReport(containerId, result) {
  const container = document.getElementById(containerId);
  if (!container) return;
  
  // Create a temporary container to use the existing renderRiskReport
  const tempDiv = document.createElement('div');
  tempDiv.id = 'tempImageResult';
  container.innerHTML = '';
  container.appendChild(tempDiv);
  
  // Call the main render function
  renderRiskReport('tempImageResult', result, 'Screenshot Analysis Report');
  
  // Prepend the extracted text box
  const extractedHtml = `
    <div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.1); border-radius:12px; padding:16px; margin-bottom:24px;">
      <h4 style="margin:0 0 8px 0; color:#a5b4fc; font-size:0.85rem; text-transform:uppercase; letter-spacing:0.05em;">Extracted Text (OCR)</h4>
      <p style="margin:0; font-family:monospace; color:#cbd5e1; font-size:0.85rem; max-height:100px; overflow-y:auto; white-space:pre-wrap;">${result.extractedText || 'No text extracted'}</p>
    </div>
  `;
  
  container.insertAdjacentHTML('afterbegin', extractedHtml);
}
