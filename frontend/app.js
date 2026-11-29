const API_BASE = "http://127.0.0.1:8000/api";
let token = localStorage.getItem("token") || null;
let currentLogsPage = 1;

// DOM Elements
const pages = {
    login: document.getElementById('loginPage'),
    dashboard: document.getElementById('dashboardPage')
};
const views = {
    dashboard: document.getElementById('viewDashboard'),
    blacklist: document.getElementById('viewBlacklist'),
    admins: document.getElementById('viewAdmins'),
    settings: document.getElementById('viewSettings')
};
const tabs = {
    dashboard: document.getElementById('tabDashboard'),
    blacklist: document.getElementById('tabBlacklist'),
    admins: document.getElementById('tabAdmins'),
    settings: document.getElementById('tabSettings')
};

// Toast Notification System
function showToast(msg) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.className = "show";
    setTimeout(() => { toast.className = toast.className.replace("show", ""); }, 3000);
}

// Table builders. Everything from the API is set as text, never parsed as HTML or script:
// usernames reach these tables from unauthenticated login attempts.
function addCell(row, content, style = '') {
    const td = document.createElement('td');
    if (style) td.style.cssText = style;
    if (content instanceof Node) td.appendChild(content);
    else td.textContent = content;
    row.appendChild(td);
}

function makeElement(tag, className, text) {
    const element = document.createElement(tag);
    element.className = className;
    element.textContent = text;
    return element;
}

// Authentication Check
function checkAuth() {
    if (token) {
        pages.login.classList.add('hidden');
        pages.dashboard.classList.remove('hidden');
        fetchDashboardData();
    } else {
        pages.login.classList.remove('hidden');
        pages.dashboard.classList.add('hidden');
    }
}
checkAuth();

// Login Submit
document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;
    
    try {
        const res = await fetch(`${API_BASE}/login`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({username, password})
        });
        const data = await res.json();
        if (res.ok) {
            token = data.access_token;
            localStorage.setItem("token", token);
            showToast("Tizimga muvaffaqiyatli kirildi");
            document.getElementById('password').value = "";
            checkAuth();
        } else {
            showToast(data.detail || "Xato: Kirish amalga oshmadi");
        }
    } catch(err) {
        showToast("Tarmoq xatosi!");
    }
});

// Logout
document.getElementById('btnLogout').addEventListener('click', () => {
    token = null;
    localStorage.removeItem('token');
    checkAuth();
});

// Navigation logic
function switchTab(tabId) {
    Object.keys(tabs).forEach(k => tabs[k].classList.remove('active'));
    Object.keys(views).forEach(k => views[k].classList.add('hidden'));
    
    tabs[tabId].classList.add('active');
    views[tabId].classList.remove('hidden');
}

tabs.dashboard.addEventListener('click', () => { switchTab('dashboard'); fetchDashboardData(); });
tabs.blacklist.addEventListener('click', () => { switchTab('blacklist'); fetchBlacklist(); });
tabs.admins.addEventListener('click', () => { switchTab('admins'); fetchAdmins(); });
tabs.settings.addEventListener('click', () => { switchTab('settings'); fetchSettings(); });

document.getElementById('btnRefreshLogs').addEventListener('click', fetchDashboardData);

// Pagination handlers
document.getElementById('btnPrevPage').addEventListener('click', () => {
    if(currentLogsPage > 1) {
        currentLogsPage--;
        fetchDashboardData();
    }
});
document.getElementById('btnNextPage').addEventListener('click', () => {
    currentLogsPage++;
    fetchDashboardData();
});

// Fetch Wrapper with Token
async function fetchWithAuth(url, options={}) {
    if(!token) return {ok: false};
    if(!options.headers) options.headers = {};
    options.headers['Authorization'] = `Bearer ${token}`;
    
    const res = await fetch(`${API_BASE}/admin/${url}`, options);
    if(res.status === 401) {
        document.getElementById('btnLogout').click();
        return {ok: false};
    }
    return res;
}

// Data Fetchers
async function fetchDashboardData() {
    const statsRes = await fetchWithAuth('stats');
    if(statsRes.ok) {
        const stats = await statsRes.json();
        document.getElementById('statFailed').textContent = stats.today_failed_logs;
        document.getElementById('statTotal').textContent = stats.today_total_logs;
        document.getElementById('statBlocked').textContent = stats.total_blocked_ips;
    }

    const logsRes = await fetchWithAuth(`logs?page=${currentLogsPage}&limit=15`);
    if(logsRes.ok) {
        const logsData = await logsRes.json();
        const tbody = document.getElementById('logsTableBody');
        tbody.replaceChildren();
        logsData.data.forEach(log => {
            const tr = document.createElement('tr');
            const d = new Date(log.timestamp).toLocaleString();
            const isSuccess = log.status === 'success';
            const badgeClass = isSuccess ? 'success' : 'failed';
            const badgeText = isSuccess ? 'Muvaffaqiyatli' : 'Rad etildi';
            addCell(tr, d, 'color: var(--text-secondary)');
            addCell(tr, log.ip_address, `font-family: monospace; font-size:13px; color: ${isSuccess ? 'var(--text-primary)' : 'var(--danger)'}`);
            addCell(tr, log.username || 'N/A', 'font-weight: 500');
            addCell(tr, makeElement('span', `badge ${badgeClass}`, badgeText));
            tbody.appendChild(tr);
        });
        document.getElementById('pageIndicator').textContent = `Sahifa: ${logsData.page} / ${logsData.pages || 1}`;
    }
}

async function fetchBlacklist() {
    const res = await fetchWithAuth('blacklist');
    if(res.ok) {
        const bl = await res.json();
        const tbody = document.getElementById('blacklistTableBody');
        tbody.replaceChildren();
        bl.forEach(b => {
            const tr = document.createElement('tr');
            const d = new Date(b.created_at).toLocaleString();
            addCell(tr, b.ip_address, 'font-family: monospace; font-size: 13px; color: var(--danger)');
            addCell(tr, b.reason);
            addCell(tr, d, 'color: var(--text-secondary)');
            const unblock = makeElement('button', 'outline danger', 'Blokdan Olish');
            unblock.style.cssText = 'padding: 4px 8px; font-size:12px;';
            unblock.addEventListener('click', () => unblockIp(b.ip_address));
            addCell(tr, unblock);
            tbody.appendChild(tr);
        });
    }
}

// Settings Handlers
async function fetchSettings() {
    const res = await fetchWithAuth('settings');
    if(res.ok) {
        const data = await res.json();
        document.getElementById('setThreshold').value = data.threshold || 5;
        document.getElementById('setBotToken').value = data.telegram_bot_token || '';
        document.getElementById('setChatId').value = data.telegram_chat_id || '';
    }
}

document.getElementById('settingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
        threshold: parseInt(document.getElementById('setThreshold').value),
        telegram_bot_token: document.getElementById('setBotToken').value,
        telegram_chat_id: document.getElementById('setChatId').value
    };
    const res = await fetchWithAuth('settings', {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
    });
    if(res.ok) {
        showToast("Tizim sozlamalari muvaffaqiyatli yangilandi!");
    } else {
        showToast("Xato yuz berdi");
    }
});

// Admin Handlers
async function fetchAdmins() {
    const res = await fetchWithAuth('users');
    if(res.ok) {
        const data = await res.json();
        const tbody = document.getElementById('adminsTableBody');
        tbody.replaceChildren();
        data.forEach(user => {
            const tr = document.createElement('tr');
            addCell(tr, user.id);
            addCell(tr, user.username, 'font-weight:bold');
            tbody.appendChild(tr);
        });
    }
}

document.getElementById('addAdminForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
        username: document.getElementById('newAdminUser').value,
        password: document.getElementById('newAdminPass').value
    };
    const res = await fetchWithAuth('users', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
    });
    if(res.ok) {
        showToast("Yangi admin muvaffaqiyatli qo'shildi!");
        document.getElementById('addAdminForm').reset();
        fetchAdmins();
    } else {
        const err = await res.json();
        showToast("Xato: " + (err.detail || "Qo'shib bo'lmadi"));
    }
});

// Global actions
async function unblockIp(ip) {
    if(!confirm(`${ip} ni blokdan chiqarasizmi? (Bunda uning eski xatolari ham kechiriladi)`)) return;
    const res = await fetchWithAuth(`blacklist/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    if(res.ok) {
        showToast("IP Blokdan chiqarildi!");
        fetchBlacklist();
        fetchDashboardData();
    }
}

document.getElementById('btnBlockNew').addEventListener('click', async () => {
    const ip = prompt("Qora ro'yxatga olib kelinadigan IP manzilni kiriting:");
    if(ip) {
        const res = await fetchWithAuth(`blacklist/${encodeURIComponent(ip)}?reason=Manual+Block`, { method: 'POST' });
        if(res.ok) {
            showToast("IP muvaffaqiyatli bloklandi!");
            fetchBlacklist();
        } else {
            const data = await res.json();
            showToast("Xato: " + (data.detail || "IP ni bloklash imkonsiz"));
        }
    }
});
