import sqlite3
import re
import json
import html
import time
import hashlib
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import numpy as np
from transformers import pipeline
from urllib.parse import urlparse
import jwt
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/<path:path>')
def serve_static(path):
    # This automatically serves login.html, css/style.css, js/app.js etc.
    return app.send_static_file(path)

app.config['SECRET_KEY'] = 'student_shield_super_secret_key_2026'


DB_FILE = 'scams.db'

# ============================================================
# FIX 2: IP-BASED RATE LIMITING (Anti-Spam)
# ============================================================
# Stores: { "ip_hash": [timestamp1, timestamp2, ...] }
RATE_LIMIT_STORE = {}
RATE_LIMIT_MAX = 3       # max reports
RATE_LIMIT_WINDOW = 600  # per 10 minutes (seconds)

def is_rate_limited(ip):
    now = time.time()
    ip_hash = hashlib.md5(ip.encode()).hexdigest()
    if ip_hash not in RATE_LIMIT_STORE:
        RATE_LIMIT_STORE[ip_hash] = []
    # Remove old timestamps outside the window
    RATE_LIMIT_STORE[ip_hash] = [t for t in RATE_LIMIT_STORE[ip_hash] if now - t < RATE_LIMIT_WINDOW]
    if len(RATE_LIMIT_STORE[ip_hash]) >= RATE_LIMIT_MAX:
        return True
    RATE_LIMIT_STORE[ip_hash].append(now)
    return False

def get_trust_score(ip):
    """Generate a session-based trust score from IP hash (simulated user identity)."""
    ip_hash = hashlib.md5(ip.encode()).hexdigest()
    # Use the hash to generate a deterministic but varied score for demo purposes
    base = int(ip_hash[:4], 16) % 40  # 0-39
    return 60 + base  # Score between 60-99

# ============================================================
# DATABASE INITIALIZATION
# ============================================================
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Reports Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            platform TEXT NOT NULL,
            desc TEXT NOT NULL,
            date TEXT NOT NULL,
            status TEXT DEFAULT 'Community Report',
            report_count INTEGER DEFAULT 1,
            trust_score INTEGER DEFAULT 70,
            ai_risk_score REAL DEFAULT 0,
            user_id INTEGER DEFAULT NULL
        )
    ''')
    
    # Users Table for JWT Auth
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'student',
            created_at TEXT NOT NULL
        )
    ''')
    
    conn.commit()
    conn.close()

# ============================================================
# JWT AUTHENTICATION MIDDLEWARE
# ============================================================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        # Check Authorization header
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            if auth_header.startswith('Bearer '):
                token = auth_header.split(' ')[1]
        
        if not token:
            return jsonify({'message': 'Authentication Token is missing! Please login to report scams.'}), 401
            
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user_id = data['user_id']
        except Exception as e:
            return jsonify({'message': 'Token is invalid or expired!'}), 401
            
        return f(current_user_id, *args, **kwargs)
    return decorated

# ============================================================
# MACHINE LEARNING PIPELINE (Hugging Face BERT - Lightweight)
# ============================================================
print("Loading Hugging Face BERT Model (mrm8488/bert-tiny-finetuned-sms-spam-detection)...")
try:
    scam_detector = pipeline("text-classification", model="mrm8488/bert-tiny-finetuned-sms-spam-detection")
    print("BERT Model loaded successfully!")
except Exception as e:
    print(f"Failed to load BERT Model: {e}")
    scam_detector = None

init_db()

# ============================================================
# HELPER: PRIVACY MASKING (DLP Engine)
# ============================================================
def mask_pii(text):
    """Automatically redacts emails and phone numbers from user submissions."""
    def mask_email(match):
        local_part = match.group(1)
        domain_part = match.group(2)
        masked_local = ".".join([p[0] + "***" for p in local_part.split(".")]) if "." in local_part else local_part[0] + "***"
        return f"{masked_local}@{domain_part}"

    text = re.sub(r'([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', mask_email, text)
    text = re.sub(r'(\+?\d{1,3}[\s-]?)?(\d{2})\d{4,5}(\d{3})', r'\1\2*****\3', text)
    return text

# ============================================================
# HELPER: DUPLICATE DETECTION (Jaccard Similarity)
# ============================================================
def calculate_similarity(text1, text2):
    words1 = set(text1.lower().split())
    words2 = set(text2.lower().split())
    intersection = words1.intersection(words2)
    return len(intersection) / float(max(len(words1), len(words2), 1))

# ============================================================
# FIX 4: TYPOSQUATTING DETECTION (Levenshtein Distance)
# ============================================================
TRUSTED_DOMAINS = [
    'google.com', 'linkedin.com', 'naukri.com', 'internshala.com',
    'indeed.com', 'glassdoor.com', 'infosys.com', 'wipro.com',
    'tcs.com', 'hcl.com', 'cognizant.com', 'accenture.com',
    'amazon.com', 'microsoft.com', 'ibm.com', 'oracle.com',
    'youtube.com', 'facebook.com', 'instagram.com', 'twitter.com'
]

def levenshtein_distance(s1, s2):
    """Calculates edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def detect_typosquatting(url):
    """Checks if a URL is suspiciously similar to a known trusted domain."""
    try:
        parsed = urlparse(url if '://' in url else 'https://' + url)
        domain = parsed.netloc.lower().replace('www.', '')
        # Remove subdomains - get base domain
        domain_parts = domain.split('.')
        if len(domain_parts) >= 2:
            base_domain = '.'.join(domain_parts[-2:])
        else:
            base_domain = domain

        for trusted in TRUSTED_DOMAINS:
            # Exact match = legitimate, skip
            if base_domain == trusted:
                return None
            dist = levenshtein_distance(base_domain, trusted)
            # If very similar but NOT exact - flag it
            if dist <= 3:
                return {
                    'similar_to': trusted,
                    'distance': dist,
                    'submitted': base_domain
                }
    except:
        pass
    return None

# ============================================================
# FIX 8: REAL-TIME THREAT INTELLIGENCE (PhishTank API)
# ============================================================
def check_phishtank(url):
    """Check URL against PhishTank's public database (free, no API key needed for basic check)."""
    try:
        import urllib.request
        import urllib.parse
        # PhishTank's checkurl endpoint (free tier, no API key)
        data = urllib.parse.urlencode({'url': url, 'format': 'json'}).encode()
        req = urllib.request.Request(
            'https://checkurl.phishtank.com/checkurl/',
            data=data,
            headers={'User-Agent': 'StudentShieldAI/1.0'}
        )
        with urllib.request.urlopen(req, timeout=3) as response:
            result = json.loads(response.read())
            return result.get('results', {}).get('in_database', False) and \
                   result.get('results', {}).get('verified', False)
    except:
        # If PhishTank is unavailable, silently skip (graceful degradation)
        return False

# ============================================================
# API: AUTHENTICATION
# ============================================================
@app.route('/api/auth/register', methods=['POST'])
def register_user():
    data = request.json
    student_id = data.get('student_id')
    password = data.get('password')
    
    if not student_id or not password:
        return jsonify({'message': 'Student ID and password are required'}), 400
        
    hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
    created_at = datetime.now().isoformat()
    
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    try:
        c.execute('INSERT INTO users (student_id, password_hash, created_at) VALUES (?, ?, ?)',
                  (student_id, hashed_password, created_at))
        conn.commit()
        return jsonify({'message': 'User registered successfully!'}), 201
    except sqlite3.IntegrityError:
        return jsonify({'message': 'Student ID already exists.'}), 409
    finally:
        conn.close()

@app.route('/api/auth/login', methods=['POST'])
def login_user():
    data = request.json
    student_id = data.get('student_id')
    password = data.get('password')
    
    if not student_id or not password:
        return jsonify({'message': 'Student ID and password are required'}), 400
        
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('SELECT id, student_id, password_hash, role FROM users WHERE student_id = ?', (student_id,))
    user = c.fetchone()
    conn.close()
    
    if not user or not check_password_hash(user[2], password):
        return jsonify({'message': 'Invalid Student ID or password'}), 401
        
    # Generate JWT Token (valid for 24 hours)
    token = jwt.encode({
        'user_id': user[0],
        'student_id': user[1],
        'role': user[3],
        'exp': datetime.utcnow() + timedelta(hours=24)
    }, app.config['SECRET_KEY'], algorithm="HS256")
    
    return jsonify({
        'token': token,
        'student_id': user[1]
    }), 200

# ============================================================
# API: GET ALL REPORTS (COMMUNITY FEED)
# ============================================================
@app.route('/api/reports', methods=['GET'])
def get_reports():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''SELECT id, type, platform, desc, date, status, report_count, trust_score, ai_risk_score 
                 FROM reports ORDER BY report_count DESC, id DESC LIMIT 20''')
    rows = c.fetchall()
    conn.close()

    reports = []
    for r in rows:
        reports.append({
            'id': r[0], 'type': r[1], 'platform': r[2],
            'desc': r[3], 'date': r[4], 'status': r[5],
            'report_count': r[6], 'trust_score': r[7],
            'ai_risk_score': r[8]
        })
    return jsonify(reports)

@app.route('/api/reports', methods=['POST'])
@token_required
def add_report(current_user_id):
    # FIX 2: Rate Limiting Check
    ip = request.remote_addr or '127.0.0.1'
    if is_rate_limited(ip):
        return jsonify({
            'error': 'Rate limit exceeded. You can submit max 3 reports per 10 minutes.',
            'rate_limited': True
        }), 429

    data = request.json
    raw_type = data.get('type')
    raw_platform = data.get('platform')
    raw_desc = data.get('desc')

    if not all([raw_type, raw_platform, raw_desc]):
        return jsonify({'error': 'Missing fields'}), 400

    # Anti-XSS Sanitization
    scam_type = html.escape(raw_type)
    platform = html.escape(raw_platform)
    desc = html.escape(raw_desc)

    # Privacy Masking (DLP)
    desc = mask_pii(desc)

    # Run AI analysis on the submitted report
    ai_result = analyze_message_text(desc)
    ai_score = round(ai_result['score'], 1)

    # FIX 1: Replace "Verified Scam" with smarter multi-factor status
    # Must have BOTH high ML confidence AND multiple Regex triggers to escalate
    ml_conf = ai_result.get('ml_confidence', 0)
    regex_triggers = len(ai_result.get('breakdown', []))

    if ml_conf >= 80 and regex_triggers >= 2:
        status = '⚠️ High Confidence Risk'
    elif ml_conf >= 60 or ai_score >= 50:
        status = '🔍 Under Review'
    else:
        status = 'ℹ️ Community Report'

    # Trust score for this "user"
    trust = get_trust_score(ip)

    date_str = datetime.now().strftime('%d/%m/%Y')

    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()

    # Duplicate Prevention (Jaccard Similarity)
    c.execute('SELECT id, desc, report_count FROM reports WHERE type = ?', (scam_type,))
    existing = c.fetchall()

    duplicate_found = False
    for r in existing:
        r_id, r_desc, r_count = r
        if calculate_similarity(desc, r_desc) > 0.75:
            c.execute('UPDATE reports SET report_count = ?, date = ? WHERE id = ?',
                      (r_count + 1, date_str, r_id))
            duplicate_found = True
            break

    if not duplicate_found:
        c.execute('''INSERT INTO reports (type, platform, desc, date, status, report_count, trust_score, ai_risk_score, user_id) 
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                  (scam_type, platform, desc, date_str, status, 1, trust, ai_score, current_user_id))

    conn.commit()
    conn.close()

    return jsonify({
        'success': True,
        'status': status,
        'ai_score': ai_score,
        'duplicate': duplicate_found
    }), 201

# ============================================================
# API: STATS ENDPOINT (SQLite Scalability Defence)
# ============================================================
@app.route('/api/stats', methods=['GET'])
def get_stats():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM reports')
    total = c.fetchone()[0]
    c.execute('SELECT type, COUNT(*) as cnt FROM reports GROUP BY type ORDER BY cnt DESC LIMIT 5')
    top_types = [{'type': r[0], 'count': r[1]} for r in c.fetchall()]
    conn.close()
    return jsonify({
        'total_reports': total,
        'top_scam_types': top_types,
        'db_engine': 'SQLite 3 (Migration path: PostgreSQL via SQLAlchemy)'
    })

# ============================================================
# API: MESSAGE ANALYZER (Hybrid ML + Regex)
# ============================================================
def analyze_message_text(text):
    text_lower = text.lower()
    total_regex_score = 0
    triggers = []

    # FIX 6: Deep Explainability — each trigger has 'why' and 'example'
    if re.search(r'\b(urg[e3]nt|imm[e3]diat[e3]ly|act now|expir[e3]s|hurry|asap|last chance)\b', text_lower):
        total_regex_score += 25
        triggers.append({
            'label': 'Artificial Urgency',
            'score': 25,
            'why': 'Scammers create time pressure to prevent victims from thinking rationally or consulting others.',
            'example': 'Words like "URGENT", "ACT NOW", "Expires in 2 hours" are classic Social Engineering tactics (SE-T1).'
        })

    if re.search(r'\b(fee|payment|pay|rupees|rs\.?|dollar|\$|deposit|fine|tax|cost|transfer|charge)\b', text_lower):
        total_regex_score += 30
        triggers.append({
            'label': 'Financial Demand',
            'score': 30,
            'why': 'Legitimate internships, jobs, and scholarships are NEVER paid. Any upfront payment request is a major red flag.',
            'example': '"Pay Rs 500 registration fee" — No legitimate employer charges students to join.'
        })

    if re.search(r'\b(password|otp|pin|bank|account number|aadhar|pan|ssn|credit card|cvv|ifsc)\b', text_lower):
        total_regex_score += 30
        triggers.append({
            'label': 'Sensitive Data Harvesting',
            'score': 30,
            'why': 'Requesting OTPs, passwords, or banking details is a Phishing attack. Legitimate organizations NEVER ask for these via message.',
            'example': '"Share your OTP to activate your account" — Banks never ask for OTPs over text. This is identity theft.'
        })

    if re.search(r'\b(guaranteed|100%|free|win|won|prize|lottery|selected without interview|shortlisted automatically)\b', text_lower):
        total_regex_score += 20
        triggers.append({
            'label': '"Too Good To Be True" Bait',
            'score': 20,
            'why': 'Unrealistic promises exploit greed bias. If an offer seems too good to be true, it almost certainly is.',
            'example': '"Guaranteed 10 LPA, no interview needed" — Real companies always have a selection process.'
        })

    if re.search(r'\b(whatsapp only|message on whatsapp|no official email|personal number)\b', text_lower):
        total_regex_score += 20
        triggers.append({
            'label': 'Unofficial Communication Channel',
            'score': 20,
            'why': 'Legitimate companies communicate through official corporate email addresses. WhatsApp-only contact hides the recruiter\'s identity.',
            'example': '"Contact HR on WhatsApp: +91 98765…" — Real HRs use company email domains.'
        })

    # ML PREDICTION (Hugging Face BERT)
    try:
        if scam_detector:
            # Model returns e.g. [{'label': 'LABEL_1', 'score': 0.99}]
            # LABEL_1 is Spam, LABEL_0 is Safe
            res = scam_detector(text[:512])[0]
            label = res['label']
            score = res['score']
            
            if label == 'LABEL_1':
                ml_confidence = round(score * 100)
            else:
                ml_confidence = round((1 - score) * 100)
        else:
            ml_confidence = 50
    except Exception as e:
        print(f"ML Error: {e}")
        ml_confidence = 50

    # Hybrid Score: 60% ML Context + 40% Rule-Based
    hybrid_score = min((total_regex_score * 0.4) + (ml_confidence * 0.6), 100)

    breakdown = [{'label': t['label'], 'score': t['score']} for t in triggers]

    # FEATURE 1: Scam Type Classification
    detected_category = "Unknown"
    if hybrid_score < 40:
        detected_category = "Safe / Normal Text"
    elif "otp" in text_lower or "password" in text_lower or "bank" in text_lower or "cvv" in text_lower:
        detected_category = "Phishing / OTP Theft"
    elif "job" in text_lower or "internship" in text_lower or "hiring" in text_lower or "salary" in text_lower:
        detected_category = "Fake Internship / Job Scam"
    elif "scholarship" in text_lower or "grant" in text_lower or "university" in text_lower:
        detected_category = "Scholarship Fraud"
    elif "fee" in text_lower or "pay" in text_lower or "rs" in text_lower or "transfer" in text_lower:
        detected_category = "Advance Fee Fraud"
    elif hybrid_score >= 40:
        detected_category = "Generic Social Engineering"

    return {
        'score': hybrid_score,
        'ml_confidence': ml_confidence,
        'regex_score': total_regex_score,
        'breakdown': breakdown,
        'triggers': triggers,   # Rich data with 'why' and 'example'
        'indicators': [t['label'] for t in triggers],
        'detected_category': detected_category,
        'recs': []
    }

@app.route('/api/analyze/message', methods=['POST'])
def api_analyze_message():
    data = request.json
    text = data.get('text', '')
    result = analyze_message_text(text)
    return jsonify(result)

# ============================================================
# COMPANY TRUST VERIFICATION DATABASE
# ============================================================
TRUSTED_COMPANY_DB = {
    "google": {
        "official_domains": ["careers.google.com", "google.com/about/careers"],
        "official_emails": ["@google.com"],
        "known_scam_indicators": ["Registration Fee", "Telegram Interview", "Instant Selection"]
    },
    "amazon": {
        "official_domains": ["amazon.jobs", "amazon.com/jobs"],
        "official_emails": ["@amazon.com"],
        "known_scam_indicators": ["Equipment Purchase Required", "WhatsApp Recruitment"]
    },
    "microsoft": {
        "official_domains": ["careers.microsoft.com", "jobs.careers.microsoft.com"],
        "official_emails": ["@microsoft.com"],
        "known_scam_indicators": ["Paid Training Required", "Unsolicited Offer Letters"]
    },
    "tcs": {
        "official_domains": ["tcs.com/careers", "ibegin.tcs.com"],
        "official_emails": ["@tcs.com"],
        "known_scam_indicators": ["Direct Walk-in Guarantee", "Third-party Agent Fees"]
    },
    "infosys": {
        "official_domains": ["infosys.com/careers"],
        "official_emails": ["@infosys.com"],
        "known_scam_indicators": ["Fake Offer Letters via Gmail", "Laptop Fee Deposit"]
    }
}

# ============================================================
# API: URL ANALYZER (Upgraded with Job Verification)
# ============================================================
def analyze_url_text(url):
    url_lower = url.lower()
    score = 0
    breakdown = []
    indicators = []
    recs = []

    # Basic checks
    if re.search(r'\b(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd|rb\.gy)\b', url_lower):
        score += 30
        breakdown.append({'label': 'URL Shortener Detected', 'score': 30, 'max': 30})
        indicators.append('Hides true destination. Expand URL before clicking.')
        recs.append('Use checkshorturl.com to reveal the real destination of shortened links.')

    if url_lower.startswith('http://'):
        score += 20
        breakdown.append({'label': 'No HTTPS Encryption', 'score': 20, 'max': 20})
        indicators.append('Unencrypted HTTP connection — data can be intercepted.')
        recs.append('Never enter any personal data on HTTP websites.')

    if re.search(r'\b(free|win|login|update|verify|secure|account|bank|claim|prize|reward)\b', url_lower):
        score += 15
        breakdown.append({'label': 'Suspicious Keywords in URL', 'score': 15, 'max': 15})
        indicators.append('Phishing keywords found in the URL path or domain.')

    if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', url_lower):
        score += 40
        breakdown.append({'label': 'Direct IP Address Used', 'score': 40, 'max': 40})
        indicators.append('Legitimate websites use domain names, not raw IP addresses.')
        recs.append('Do NOT visit websites that use raw IP addresses instead of domain names.')

    # FIX 4: TYPOSQUATTING DETECTION
    typo_result = detect_typosquatting(url)
    if typo_result:
        score += 45
        breakdown.append({'label': 'Typosquatting Attack Detected', 'score': 45, 'max': 45})
        indicators.append(
            f"Domain '{typo_result['submitted']}' is suspiciously similar to '{typo_result['similar_to']}' "
            f"(edit distance: {typo_result['distance']}). This is a likely impersonation attempt."
        )
        recs.append(f"The real website is: https://{typo_result['similar_to']}")

    # COMPANY TRUST VERIFICATION
    parsed_domain = urlparse(url_lower if url_lower.startswith('http') else 'http://' + url_lower).netloc
    for company, data in TRUSTED_COMPANY_DB.items():
        if company in url_lower:
            # Check if it matches any official domains
            is_official = any(official.replace('www.','') in url_lower for official in data["official_domains"])
            if not is_official:
                score += 55
                breakdown.append({'label': f'🚨 Impersonation Detected ({company.title()})', 'score': 55, 'max': 55})
                indicators.append(f"The URL contains '{company}' but does not match any official career domains ({', '.join(data['official_domains'])}).")
                recs.append(f"Always verify jobs directly at the official portal: https://{data['official_domains'][0]}")
                break

    # FIX 8: PHISHTANK REAL-TIME THREAT INTELLIGENCE
    is_phishing = check_phishtank(url)
    if is_phishing:
        score += 60
        breakdown.append({'label': '🚨 Confirmed Phishing (PhishTank DB)', 'score': 60, 'max': 60})
        indicators.append('This URL is confirmed in PhishTank\'s global phishing database.')
        recs.append('This URL is a KNOWN phishing site. Do NOT visit it under any circumstances.')

    return {
        'score': min(score, 100),
        'breakdown': breakdown,
        'indicators': indicators,
        'recs': recs,
        'typosquatting': typo_result,
        'phishtank_confirmed': is_phishing
    }

@app.route('/api/analyze/url', methods=['POST'])
def api_analyze_url():
    data = request.json
    url = data.get('url', '')
    result = analyze_url_text(url)
    return jsonify(result)

# ============================================================
# API: COMPANY TRUST VERIFICATION ENGINE
# ============================================================
@app.route('/api/analyze/company', methods=['POST'])
def api_analyze_company():
    data = request.json
    company_name = data.get('companyName', '').lower().strip()
    website = data.get('website', '').lower().strip()
    email = data.get('email', '').lower().strip()

    score = 0
    breakdown = []
    indicators = []
    recs = []
    
    domain_match = "N/A"
    email_match = "N/A"

    if not company_name:
        return jsonify({'error': 'Company name is required'}), 400

    # Search for company in DB
    found_key = None
    for key in TRUSTED_COMPANY_DB.keys():
        if key in company_name:
            found_key = key
            break

    if not found_key:
        return jsonify({
            'score': 15,
            'breakdown': [{'label': 'Unknown Company', 'score': 15, 'max': 15}],
            'indicators': [f"Company '{company_name.title()}' is not in our reference database. Authenticity could not be verified automatically."],
            'recs': ['Manually search for the official career page on Google and cross-check the details.']
        })

    company_data = TRUSTED_COMPANY_DB[found_key]

    # Domain Verification
    if website:
        clean_website = website.replace('http://','').replace('https://','').replace('www.','')
        is_official = any(official.replace('www.','') in clean_website for official in company_data['official_domains'])
        if not is_official:
            domain_match = "No ❌"
            score += 50
            breakdown.append({'label': '🚨 Domain Mismatch', 'score': 50, 'max': 50})
            indicators.append(f"The provided website ({website}) does NOT match official domains ({', '.join(company_data['official_domains'])}).")
        else:
            domain_match = "Yes ✅"
            indicators.append(f"✅ Website matches official domain.")

    # Email Verification
    if email:
        is_official_email = any(official in email for official in company_data['official_emails'])
        if not is_official_email:
            email_match = "No ❌"
            if 'gmail.com' in email or 'yahoo.com' in email:
                score += 50
                breakdown.append({'label': '🚨 Free Email Provider Used', 'score': 50, 'max': 50})
                indicators.append(f"Legitimate recruiters from {found_key.title()} never use free emails like Gmail.")
            else:
                score += 30
                breakdown.append({'label': 'Email Domain Mismatch', 'score': 30, 'max': 30})
                indicators.append(f"The email ({email}) does not end in official domains ({', '.join(company_data['official_emails'])}).")
        else:
            email_match = "Yes ✅"
            indicators.append(f"✅ Email matches official domain.")

    if score == 0:
        indicators.append("No immediate red flags found, but always remain vigilant.")

    return jsonify({
        'score': min(score, 100),
        'breakdown': breakdown,
        'indicators': indicators,
        'recs': recs,
        'official_company': found_key.title(),
        'official_domains': company_data['official_domains'],
        'known_scams': company_data['known_scam_indicators'],
        'domain_match': domain_match,
        'email_match': email_match
    })

if __name__ == '__main__':
    print("StudentShield AI Backend starting...")
    app.run(port=5000, debug=True)
