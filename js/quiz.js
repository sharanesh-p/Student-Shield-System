/* ============================================================
   StudentShield AI – quiz.js
   Awareness Quiz Module – 5 Questions
   ============================================================ */

'use strict';

const QUIZ_QUESTIONS = [
  {
    question: 'A company offers you an internship but asks for a ₹999 "registration fee." What should you do?',
    scenario: '"Congratulations! You have been selected for an internship at XYZ Corp. Pay ₹999 to confirm your slot. Limited seats!"',
    options: [
      'Pay the fee because the internship sounds genuine.',
      'Pay the fee after verifying the company\'s LinkedIn page.',
      'Refuse to pay — legitimate internships NEVER charge a registration fee.',
      'Ask for a 50% discount and then pay.'
    ],
    correct: 2,
    explanation: '✅ Correct! Legitimate internships and jobs NEVER require you to pay any fee. A "registration fee" is the #1 red flag of internship scams. Report it immediately.'
  },
  {
    question: 'You receive a scholarship notification with the domain: "national-scholarship-free.xyz". What is your first action?',
    scenario: '"You have won a scholarship of ₹50,000! Visit national-scholarship-free.xyz to claim now!"',
    options: [
      'Click the link immediately to claim the scholarship.',
      'Check the URL — ".xyz" + "free" in domain name = high scam risk. Do NOT click.',
      'Share with friends so they can also claim the scholarship.',
      'Reply to the message with your bank details to receive the money.'
    ],
    correct: 1,
    explanation: '✅ Correct! ".xyz" is a dangerous TLD frequently used by scammers, and the word "free" in a scholarship URL is a major red flag. Always verify scholarships through official government portals only.'
  },
  {
    question: 'An HR recruiter contacts you ONLY via WhatsApp from a Gmail account. They offer a high salary with no interview. This is...',
    scenario: 'Sender: "hr.techsolutions@gmail.com" | Message: "You are selected! No interview needed. Salary: ₹45,000/month. Respond on WhatsApp only."',
    options: [
      'A genuine opportunity — they trust your profile.',
      'Suspicious — no interview + Gmail + WhatsApp-only = red flags.',
      'Normal for startups — they work informally.',
      'A premium offer, so you should act fast to secure it.'
    ],
    correct: 1,
    explanation: '✅ Correct! Three red flags: (1) No interview, (2) Gmail instead of company email, (3) WhatsApp-only contact. Legitimate companies always conduct interviews and use official company email domains.'
  },
  {
    question: 'You find a QR code in your hostel notice board: "Scan to get free internship certificate." What should you do?',
    scenario: 'A poster on the hostel notice board: "Free AICTE-recognized Certificate! Scan QR code to register. Hurry!"',
    options: [
      'Scan it immediately — free certificates are always useful.',
      'Scan it to check if it looks legit, then decide.',
      'Use StudentShield AI or a QR scanner to analyze the URL before opening it.',
      'Ignore it — you don\'t need certificates.'
    ],
    correct: 2,
    explanation: '✅ Correct! Always analyze a QR code before opening it. Use tools like StudentShield AI to extract and check the hidden URL. Malicious QR codes on notice boards are a growing threat in college campuses.'
  },
  {
    question: 'A message says: "Your profile has been SHORTLISTED. Reply IMMEDIATELY. Offer expires in 2 hours!" What type of scam tactic is this?',
    scenario: '"URGENT! Only 3 seats left for Google Internship 2024. You have been shortlisted. Confirm NOW before the offer expires!"',
    options: [
      'This is normal recruitment — companies have tight deadlines.',
      'This is a "urgency tactic" — scammers create fake deadlines to stop you from thinking carefully.',
      'This is a genuine exclusive opportunity — respond fast.',
      'This is marketing language — harmless.'
    ],
    correct: 1,
    explanation: '✅ Correct! Creating extreme urgency ("2 hours!", "Only 3 seats!") is a classic psychological manipulation tactic. Legitimate companies give you reasonable time to consider an offer and never pressure you to decide immediately.'
  }
];

let currentQuestion = 0;
let score = 0;
let answered = false;

function initQuiz() {
  currentQuestion = 0;
  score = 0;
  answered = false;
  document.getElementById('quizResult').style.display = 'none';
  document.getElementById('quizCard').style.display = 'block';
  renderQuestion();
}

function renderQuestion() {
  const q = QUIZ_QUESTIONS[currentQuestion];
  const card = document.getElementById('quizCard');
  answered = false;

  // Update progress
  const fill = document.getElementById('quizProgressFill');
  const text = document.getElementById('quizProgressText');
  const pct = ((currentQuestion) / QUIZ_QUESTIONS.length) * 100;
  fill.style.width = pct + '%';
  text.textContent = `Question ${currentQuestion + 1} of ${QUIZ_QUESTIONS.length}`;

  card.innerHTML = `
    <div class="quiz-question">${q.question}</div>
    <div class="quiz-scenario">${q.scenario}</div>
    <div class="quiz-options">
      ${q.options.map((opt, i) => `
        <button class="quiz-option" id="qopt_${i}" onclick="selectAnswer(${i})">
          <span style="color:var(--clr-primary-light);font-weight:700;margin-right:8px;">${String.fromCharCode(65+i)}.</span>
          ${opt}
        </button>
      `).join('')}
    </div>
    <div id="quizFeedback"></div>
  `;
}

function selectAnswer(selected) {
  if (answered) return;
  answered = true;

  const q = QUIZ_QUESTIONS[currentQuestion];
  const isCorrect = selected === q.correct;
  if (isCorrect) score++;

  // Style options
  q.options.forEach((_, i) => {
    const btn = document.getElementById(`qopt_${i}`);
    btn.disabled = true;
    if (i === q.correct) {
      btn.classList.add('correct');
    } else if (i === selected && !isCorrect) {
      btn.classList.add('wrong');
    }
  });

  // Show feedback
  const feedback = document.getElementById('quizFeedback');
  feedback.className = `quiz-feedback ${isCorrect ? 'correct' : 'wrong'}`;
  feedback.innerHTML = isCorrect
    ? `<strong>🎉 Excellent!</strong><br>${q.explanation}`
    : `<strong>❌ Not quite right.</strong><br>${q.explanation}`;

  // Next button
  const isLast = currentQuestion === QUIZ_QUESTIONS.length - 1;
  const nextBtn = document.createElement('button');
  nextBtn.className = 'quiz-next-btn';
  nextBtn.textContent = isLast ? '🏁 See Results' : 'Next Question →';
  nextBtn.onclick = isLast ? showQuizResult : nextQuestion;
  const card = document.getElementById('quizCard');
  card.appendChild(nextBtn);
}

function nextQuestion() {
  currentQuestion++;
  renderQuestion();
}

function showQuizResult() {
  const total = QUIZ_QUESTIONS.length;
  const pct = Math.round((score / total) * 100);

  // Update progress to 100%
  document.getElementById('quizProgressFill').style.width = '100%';
  document.getElementById('quizProgressText').textContent = `Quiz Complete!`;

  document.getElementById('quizCard').style.display = 'none';
  const result = document.getElementById('quizResult');
  result.style.display = 'block';

  let emoji, title, msg;

  if (pct === 100) {
    emoji = '🏆'; title = 'Perfect Score!';
    msg = 'Outstanding! You are fully aware of student scam tactics. Share StudentShield AI with your classmates to protect them too!';
  } else if (pct >= 80) {
    emoji = '🥈'; title = 'Excellent Awareness!';
    msg = 'Great job! You caught most scam tactics. Review the ones you missed and stay vigilant online.';
  } else if (pct >= 60) {
    emoji = '🎯'; title = 'Good Effort!';
    msg = 'You have decent scam awareness, but there\'s room to improve. Read about the indicators you missed.';
  } else if (pct >= 40) {
    emoji = '📚'; title = 'Keep Learning!';
    msg = 'Scammers are becoming smarter. Please review the Scam Trends dashboard and try the quiz again.';
  } else {
    emoji = '⚠️'; title = 'Be Careful!';
    msg = 'You may be at risk. Read our Scam Trends guide and practice identifying red flags before you receive any job/internship offer.';
  }

  const scoreColor = pct >= 80 ? '#10b981' : pct >= 60 ? '#f59e0b' : '#ef4444';

  result.innerHTML = `
    <div class="quiz-result-emoji">${emoji}</div>
    <div class="quiz-result-title" style="color:${scoreColor};">${title}</div>
    <div class="quiz-result-score">You scored <strong style="color:${scoreColor};">${score} out of ${total}</strong> (${pct}%)</div>
    <div class="quiz-result-msg">${msg}</div>
    <div style="display:flex;gap:12px;justify-content:center;flex-wrap:wrap;">
      <button class="quiz-restart-btn" onclick="initQuiz()">🔄 Try Again</button>
      <a href="#dashboard" class="quiz-restart-btn" style="text-decoration:none;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.15);">📊 View Scam Trends</a>
    </div>
  `;
}
