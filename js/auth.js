/**
 * auth.js
 * Handles UI State and redirection to Login
 */

// Global App Lock: If not logged in, immediately redirect to Login Page
if (!localStorage.getItem('student_jwt') && !window.location.pathname.includes('login.html')) {
    const currentPath = window.location.pathname.split('/').pop() || 'index.html';
    window.location.replace(`login.html?redirect_to=${encodeURIComponent(currentPath)}`);
}

document.addEventListener('DOMContentLoaded', () => {
    updateNavbarUI();
});

function openAuthModal() {
    // Instead of opening a modal, we redirect to login.html
    // passing the current page so we can come back
    const currentPath = window.location.pathname.split('/').pop() || 'index.html';
    window.location.href = `login.html?redirect_to=${encodeURIComponent(currentPath)}`;
}

function handleLogout() {
    const isConfirmed = confirm("Are you sure you want to log out of StudentShield AI?");
    if (!isConfirmed) return; // User clicked "Cancel", so we stop here.
    
    localStorage.removeItem('student_jwt');
    localStorage.removeItem('student_id');
    window.location.replace('login.html');
}

function updateNavbarUI() {
    const token = localStorage.getItem('student_jwt');
    const studentId = localStorage.getItem('student_id');
    
    const navLinks = document.querySelector('.nav-links');
    if (!navLinks) return;
    
    // Remove existing auth links
    const existingAuth = navLinks.querySelectorAll('.auth-nav-item');
    existingAuth.forEach(el => el.remove());
    
    if (token && studentId) {
        // Logged In
        navLinks.insertAdjacentHTML('beforeend', `
            <li class="auth-nav-item" style="margin-left: 16px; display: flex; align-items: center; gap: 12px; background: rgba(15,23,42,0.5); padding: 4px 12px; border-radius: 20px; border: 1px solid rgba(255,255,255,0.05);">
                <span style="color:#a5b4fc; font-weight:500; font-size:0.85rem;">
                    🎓 ${studentId}
                </span>
                <a href="#" onclick="handleLogout()" style="color:#ef4444; font-size:0.8rem; font-weight:600; text-decoration:none; padding: 4px 8px; background: rgba(239,68,68,0.1); border-radius: 12px; transition:all 0.3s;" onmouseover="this.style.background='rgba(239,68,68,0.2)'" onmouseout="this.style.background='rgba(239,68,68,0.1)'">Logout</a>
            </li>
        `);
    } else {
        // Not Logged In
        navLinks.insertAdjacentHTML('beforeend', `
            <li class="auth-nav-item" style="margin-left: 16px;">
                <a href="#" onclick="openAuthModal()" class="nav-link" style="background:rgba(99,102,241,0.1); color:#818cf8; padding:6px 12px; border-radius:6px; border:1px solid rgba(99,102,241,0.3);">Login / Sign Up</a>
            </li>
        `);
    }
}

// Helper to get Auth Headers for fetch
function getAuthHeaders() {
    const token = localStorage.getItem('student_jwt');
    return token ? { 'Authorization': `Bearer ${token}` } : {};
}

// Helper to enforce auth on specific actions
function requireAuth(actionFunction) {
    return function(...args) {
        const token = localStorage.getItem('student_jwt');
        if (!token) {
            // Check if there is a toast function available, else standard alert
            if (typeof showToast === 'function') {
                showToast('🔒 You must be logged in to use this feature.');
            } else {
                alert('You must be logged in to use this feature.');
            }
            
            setTimeout(() => {
                openAuthModal();
            }, 1500);
            return;
        }
        // User is logged in, proceed with original action
        return actionFunction.apply(this, args);
    }
}
