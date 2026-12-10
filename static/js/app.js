// LogLens UI: Alpine stores and the main `analyzer` component.
document.addEventListener('alpine:init', () => {
  Alpine.store('auth', {
    token: null,
    loggedIn: false,
    keyName: '',         // name of the login key this session belongs to
    expiresAt: 0,        // ms epoch when the session token stops working
    secondsLeft: null,   // updated every second while signed in
    expiredNotice: '',   // shown on the sign-in screen after a session runs out
    _timer: null,
    _startClock(expiresIn) {
      this.expiresAt = Date.now() + (expiresIn || 0) * 1000;
      clearInterval(this._timer);
      const tick = () => {
        this.secondsLeft = Math.max(0, Math.round((this.expiresAt - Date.now()) / 1000));
        if (this.loggedIn && this.secondsLeft === 0) {
          this.expiredNotice = 'Your session expired. Sign in again to continue.';
          this.logout();
        }
      };
      tick();
      this._timer = setInterval(tick, 1000);
    },
    get expiringSoon() { return this.loggedIn && this.secondsLeft != null && this.secondsLeft > 0 && this.secondsLeft <= 300; },
    get countdown() {
      const s = this.secondsLeft || 0;
      return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    },
    async refresh() {
      try {
        const res = await fetch('/api/refresh', { method: 'POST', headers: this.token ? {'Authorization': 'Bearer ' + this.token} : {} });
        if (!res.ok) throw new Error();
        const data = await res.json();
        this.token = data.token;
        this._startClock(data.expires_in);
        return true;
      } catch (e) { return false; }
    },
    signedInAs: '',      // set for a moment between a successful sign-in and showing the app
    async login(apiKey, { pauseMs = 0 } = {}) {
      let res;
      try {
        res = await fetch('/api/auth', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({api_key: (apiKey || '').trim()})
        });
      } catch (e) {
        const err = new Error("Can't reach LogLens. Check your connection and try again.");
        err.network = true;
        throw err;
      }
      if (!res.ok) {
        let msg = 'Invalid access key';
        try { const d = await res.json(); msg = d.detail || msg; } catch(_) {}
        const err = new Error(msg);
        err.status = res.status;
        const left = res.headers.get('X-Auth-Attempts-Left');
        err.attemptsLeft = left == null ? null : parseInt(left, 10);
        const retry = parseInt(res.headers.get('Retry-After') || '', 10);
        err.retryAfter = Number.isFinite(retry) ? retry : null;
        throw err;
      }
      const data = await res.json();
      this.token = data.token;
      this.keyName = data.key_name || '';
      this.expiredNotice = '';
      try { localStorage.setItem('loglens_last_key_name', this.keyName); } catch (_) {}
      if (pauseMs > 0) {
        this.signedInAs = this.keyName || 'you';
        await new Promise(r => setTimeout(r, pauseMs));
        this.signedInAs = '';
      }
      this.loggedIn = true;
      this._startClock(data.expires_in);
    },
    async checkSession() {
      try {
        const res = await fetch('/api/session');
        if (res.ok) {
          const data = await res.json();
          this.token = data.token || null;
          this.keyName = data.key_name || '';
          this.loggedIn = true;
          this._startClock(data.expires_in);
          return true;
        }
      } catch(e) {}
      this.loggedIn = false;
      return false;
    },
    expire() {
      this.expiredNotice = 'Your session expired. Sign in again to continue.';
      return this.logout();
    },
    async logout() {
      try { await fetch('/api/logout', {method:'POST', headers:{'Authorization':'Bearer '+this.token}}); } catch(e) {}
      this.token = null; this.loggedIn = false; this.keyName = '';
      clearInterval(this._timer); this.secondsLeft = null;
    },
  });

  // Sign-in screen: form state, lockout countdown, greeting, server status and the live preview.
  Alpine.data('loginPage', () => ({
    apiKey: '', loginError: '', loading: false, showKey: false, capsOn: false,
    attemptsLeft: null, lockUntil: 0, lockLeft: 0, lastName: '', server: 'checking', serverVersion: '',
    previewLines: [], previewBars: [], previewStats: { req: 0, err: 0, slow: 0 },
    _timers: [],
    get reducedMotion() { return window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches; },
    get locked() { return this.lockLeft > 0; },
    get lockText() { const s = this.lockLeft; return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); },
    get greeting() {
      const h = new Date().getHours();
      return h < 5 ? 'Working late' : h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
    },
    get canSubmit() { return !this.loading && !this.locked && this.apiKey.trim().length > 0; },
    init() {
      try { this.lastName = localStorage.getItem('loglens_last_key_name') || ''; } catch (_) {}
      try { this.lockUntil = parseInt(localStorage.getItem('loglens_lock_until') || '0', 10) || 0; } catch (_) {}
      this._tickLock();
      this._timers.push(setInterval(() => this._tickLock(), 1000));
      this.checkServer();
      this._seedPreview();
      if (!this.reducedMotion) this._timers.push(setInterval(() => this._stepPreview(), 1400));
      // Mouse-following highlight on the card.
      this.$el.addEventListener('pointermove', (e) => {
        const card = this.$refs.card; if (!card) return;
        const r = card.getBoundingClientRect();
        card.style.setProperty('--mx', (e.clientX - r.left) + 'px');
        card.style.setProperty('--my', (e.clientY - r.top) + 'px');
      });
      this.$watch('$store.auth.loggedIn', (v) => { if (!v) { this.$nextTick(() => this.$refs.keyInput && this.$refs.keyInput.focus()); } });
    },
    destroy() { this._timers.forEach(clearInterval); },
    async checkServer() {
      try {
        const r = await fetch('/api/health', { cache: 'no-store' });
        const d = await r.json();
        this.server = r.ok ? 'online' : 'offline';
        this.serverVersion = d.version || '';
      } catch (_) { this.server = 'offline'; }
    },
    _tickLock() {
      this.lockLeft = Math.max(0, Math.ceil((this.lockUntil - Date.now()) / 1000));
      if (!this.lockLeft && this.lockUntil) {
        this.lockUntil = 0; this.attemptsLeft = null; this.loginError = ''; this.apiKey = '';
        try { localStorage.removeItem('loglens_lock_until'); } catch (_) {}
        // The field was disabled during the pause, so it lost focus: give it back.
        this.$nextTick(() => this.$refs.keyInput && this.$refs.keyInput.focus());
      }
    },
    forgetName() {
      this.lastName = '';
      try { localStorage.removeItem('loglens_last_key_name'); } catch (_) {}
      this.$refs.keyInput && this.$refs.keyInput.focus();
    },
    onPaste() {
      // Keys copied from chat or a terminal often carry spaces or a newline.
      this.$nextTick(() => { this.apiKey = this.apiKey.trim(); });
    },
    trackCaps(e) { this.capsOn = !!(e.getModifierState && e.getModifierState('CapsLock')); },
    async submit() {
      if (!this.canSubmit) return;
      this.loginError = ''; this.loading = true;
      try {
        await this.$store.auth.login(this.apiKey, { pauseMs: this.reducedMotion ? 0 : 700 });
        this.apiKey = ''; this.capsOn = false; this.attemptsLeft = null; this.showKey = false;
        this.lastName = this.$store.auth.keyName;
        if (this.server !== 'online') this.server = 'online';
      } catch (e) {
        this.loginError = e.message;
        this.attemptsLeft = e.attemptsLeft;
        if (e.network) this.server = 'offline';
        if (e.retryAfter && (e.status === 429 || e.attemptsLeft === 0)) {
          this.lockUntil = Date.now() + e.retryAfter * 1000;
          try { localStorage.setItem('loglens_lock_until', String(this.lockUntil)); } catch (_) {}
          this._tickLock();
        }
        this.$nextTick(() => { const i = this.$refs.keyInput; if (i && !this.locked) { i.focus(); i.select(); } });
      } finally {
        this.loading = false;
      }
    },
    // --- decorative live preview (sample data, not real logs) ---
    _sample() {
      const paths = ['/api/orders', '/api/users/42', '/login', '/static/app.js', '/api/search?q=log', '/health', '/api/reports', '/checkout'];
      const methods = ['GET', 'GET', 'GET', 'POST', 'GET', 'PUT'];
      const roll = Math.random();
      const status = roll < 0.07 ? 500 : roll < 0.14 ? 404 : roll < 0.18 ? 429 : roll < 0.3 ? 304 : 200;
      const ms = status >= 500 ? 2000 + Math.round(Math.random() * 9000) : Math.round(20 + Math.random() * (Math.random() < 0.1 ? 4000 : 400));
      const now = new Date();
      return {
        id: Math.random().toString(36).slice(2),
        time: now.toTimeString().slice(0, 8),
        method: methods[Math.floor(Math.random() * methods.length)],
        path: paths[Math.floor(Math.random() * paths.length)],
        status, ms,
        level: status >= 500 ? 'err' : status >= 400 ? 'warn' : ms > 1500 ? 'slow' : 'ok',
      };
    },
    _seedPreview() {
      this.previewLines = Array.from({ length: 6 }, () => this._sample());
      this.previewBars = Array.from({ length: 24 }, (_, i) => 25 + Math.round(Math.abs(Math.sin(i / 3.2)) * 55 + Math.random() * 20));
      this.previewStats = { req: 12480, err: 37, slow: 9 };
    },
    _stepPreview() {
      if (document.hidden || this.$store.auth.loggedIn) return;
      const line = this._sample();
      this.previewLines = [...this.previewLines.slice(-5), line];
      this.previewBars = [...this.previewBars.slice(1), 25 + Math.round(Math.random() * 70)];
      this.previewStats = {
        req: this.previewStats.req + 40 + Math.round(Math.random() * 60),
        err: this.previewStats.err + (line.level === 'err' ? 1 : 0),
        slow: this.previewStats.slow + (line.level === 'slow' ? 1 : 0),
      };
    },
  }));

  Alpine.store('theme', {
    dark: localStorage.getItem('theme') !== 'light',
    toggle() { this.dark = !this.dark; localStorage.setItem('theme', this.dark ? 'dark' : 'light'); document.documentElement.setAttribute(this.dark ? 'data-theme' : 'data-theme', this.dark ? 'dark' : ''); if (!this.dark) document.documentElement.removeAttribute('data-theme'); window.dispatchEvent(new Event('loglens-theme')); }
  });

  Alpine.data('analyzer', () => ({
    view: 'upload',
    inputMode: 'file',
    logType: 'auto',
    excludeIps: '',
    slowThreshold: '',
    criticalThreshold: '',
    report: {},
    error: null,
    file: null,
    pasteContent: '',
    dragOver: false,
    pdfExporting: false,
    htmlExporting: false,
    toastMessage: null,
    toastType: 'info',
    uploadProgress: -1,
    serverProcessing: false,
    _draftSaveTimer: null,
    historyReports: [],
    historyQuery: '',
    historyFilterType: 'all',
    reportLabel: '',
    searchQuery: '',
    tableFilters: {},
    sortKey: {},
    sortDir: {},
    expandedRow: {},
    collapsedSections: {},
    tableRowLimits: {},
    batchMode: 'single',
    batchFiles: [],
    batchReports: [],
    batchLabel: '',
    batchLoading: false,
    batchError: null,
    correlationData: null,
    correlationLoading: false,
    correlationError: null,
    contextPanel: null,
    contextLoading: false,
    contextError: null,
    chartsRendered: false,
    renderPhase: 0,
    _hashUpdating: false,
    maxUploadMb: (window.LOGLENS && window.LOGLENS.maxUploadMb) || 500,
    timeFrom: '',
    timeTo: '',
    timeFiltering: false,
    timeFilterError: null,
    previousRun: null,      // {rec, diff} for the most recent earlier report of the same log type
    reportSavedAt: null,    // when the open report was saved (history), to find the run before it
    batchProgress: -1,
    init() {
      // Chart label/grid colours are read from CSS variables at draw time, so redraw on theme switch.
      window.addEventListener('loglens-theme', () => this.$nextTick(() => {
        document.querySelectorAll('canvas[data-chart]').forEach(c => { const ex = Chart.getChart(c); if (ex) ex.destroy(); });
        if (this.view === 'report' && this.report && this.report.parsed) renderCharts(this.report);
        if (this.inputMode === 'batch' && this.batchReports && this.batchReports.length) renderBatchCharts(this.batchReports);
      }));
      this.restoreDraft();
      if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission();
      }
      const hash = location.hash.slice(1);
      if (hash === 'history') this.showHistory();
      else if (hash.startsWith('report=')) {
        const id = hash.split('=')[1];
        if (id) LogLensDB.getReport(id).then(full => {
          if (full && full.full_report) {
            this.report = full.full_report;
            this.reportLabel = full.label || '';
            this.reportSavedAt = full.timestamp || null;
            this.searchQuery = ''; this.tableFilters = {}; this.sortKey = {}; this.sortDir = {}; this.expandedRow = {};
            this.view = 'report';
            this._renderPhased();
          }
        }).catch(() => {});
      }
      else if (hash === 'batch' || hash === 'correlate') { this.inputMode = 'batch'; }
      window.addEventListener('hashchange', () => {
        if (this._hashUpdating) return;
        const h = location.hash.slice(1);
        if (h === 'history') this.showHistory();
        else if (h.startsWith('report=')) {
          const id = h.split('=')[1];
          if (id) LogLensDB.getReport(id).then(full => {
            if (full && full.full_report) { this.openHistoryReport(full); }
          }).catch(() => {});
        }
        else if (h === 'batch') { this.inputMode = 'batch'; this.view = 'upload'; }
        else if (h === 'correlate') { this.inputMode = 'batch'; this.view = 'upload'; }
        else if (this.view !== 'upload') this.reset();
      });
    },
    _showToast(msg, type, duration) { this.toastMessage = msg; this.toastType = type || 'info'; setTimeout(() => { if (this.toastMessage === msg) this.toastMessage = null; }, duration || 4000); },

    async analyze() {
      this.view = 'processing';
      this.error = null;
      try {
        if (this.file && this.file.size > this.maxUploadMb * 1024 * 1024) {
          throw new Error(`${this.file.name} is ${this.formatBytes(this.file.size)} — the limit is ${this.maxUploadMb} MB. Compress it (.gz) or split it.`);
        }
        if (this.file) {
          await this._uploadFile();
          return;
        } else if (this.pasteContent.trim()) {
          const res = await fetch('/api/analyze', {
            method: 'POST',
            headers: {'Authorization': 'Bearer ' + Alpine.store('auth').token, 'Content-Type': 'application/json'},
            body: JSON.stringify({content: this.pasteContent, log_type: this.logType, exclude_ips: this.excludeIps, slow_threshold: this.slowThreshold, critical_threshold: this.criticalThreshold})
          });
          await this._handleResponse(res);
        } else {
          throw new Error('No content provided');
        }
      } catch(e) {
        if (e.message === 'SESSION_EXPIRED') { this.error = 'Session expired — please sign in again.'; }
        else if (e.message === 'Failed to fetch') { this.error = 'Could not reach the server — check that LogLens is running.'; }
        else { this.error = e.message; }
        this.view = 'upload';
      }
    },
    _uploadFile() {
      return new Promise((resolve, reject) => {
        this.uploadProgress = 0;
        this.serverProcessing = false;
        const fd = new FormData();
        fd.append('file', this.file);
        fd.append('log_type', this.logType);
        fd.append('exclude_ips', this.excludeIps);
        fd.append('slow_threshold', this.slowThreshold);
        fd.append('critical_threshold', this.criticalThreshold);
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/analyze');
        xhr.timeout = 0;
        xhr.setRequestHeader('Authorization', 'Bearer ' + Alpine.store('auth').token);
        xhr.upload.addEventListener('progress', (e) => { if (e.lengthComputable) this.uploadProgress = Math.round(e.loaded / e.total * 100); });
        xhr.upload.addEventListener('load', () => { this.uploadProgress = 100; this.serverProcessing = true; });
        xhr.addEventListener('load', () => {
          this.uploadProgress = -1;
          this.serverProcessing = false;
          if (xhr.status === 401) { Alpine.store('auth').expire(); reject(new Error('SESSION_EXPIRED')); return; }
          try { const data = JSON.parse(xhr.responseText); if (xhr.status >= 200 && xhr.status < 300) { this.report = data; this.reportSavedAt = null; if (data.error) { reject(new Error(data.error)); return; } this.view = 'report'; this.updateHash(); this.chartsRendered = false; this._renderPhased(); this.saveToHistory(); LogLensDB.clearDraft(); this._notifyComplete(); resolve(); } else { reject(new Error(data.detail || 'Analysis failed')); } } catch(_) { reject(new Error('Analysis failed')); }
        });
        xhr.addEventListener('error', () => { this.uploadProgress = -1; this.serverProcessing = false; reject(new Error('Network error')); });
        xhr.addEventListener('timeout', () => { this.uploadProgress = -1; this.serverProcessing = false; reject(new Error('Upload timed out')); });
        xhr.send(fd);
      });
    },
    _renderPhased() {
      this._onReportLoaded();
      this.renderPhase = 0;
      document.querySelectorAll('canvas[data-chart]').forEach(c => {
        const ex = Chart.getChart(c);
        if (ex) ex.destroy();
      });
      this.renderPhase = 2;
      this.$nextTick(() => {
        renderCharts(this.report, 'doughnut');
        setTimeout(() => {
          this.renderPhase = 3;
          this.$nextTick(() => {
            renderCharts(this.report, 'bar');
            setTimeout(() => {
              this.renderPhase = 4;
              this.$nextTick(() => {
                renderCharts(this.report, 'scatter');
                this.renderPhase = 5;
                this.chartsRendered = true;
              });
            }, 300);
          });
        }, 400);
      });
    },
    async _handleResponse(res) {
      if (!res.ok) {
        if (res.status === 401) { Alpine.store('auth').expire(); throw new Error('SESSION_EXPIRED'); }
        let msg = 'Analysis failed';
        try { const e = await res.json(); msg = e.detail || msg; } catch(_) {}
        throw new Error(msg);
      }
      this.report = await res.json();
      this.reportSavedAt = null;
      if (this.report.error) throw new Error(this.report.error);
      this.view = 'report';
      this.updateHash();
      this.chartsRendered = false;
      this._renderPhased();
      this.saveToHistory();
      LogLensDB.clearDraft();
      this._notifyComplete();
    },
    reset() { this.view = 'upload'; this.report = {}; this.error = null; this.file = null; this.pasteContent = ''; this.logType = 'auto'; this.excludeIps = ''; this.slowThreshold = ''; this.criticalThreshold = ''; this.reportLabel = ''; this.searchQuery = ''; this.tableFilters = {}; this.sortKey = {}; this.sortDir = {}; this.expandedRow = {}; this.collapsedSections = {}; this.tableRowLimits = {}; this.chartsRendered = false; this.previousRun = null; this.reportSavedAt = null; this.timeFrom = ''; this.timeTo = ''; this.timeFilterError = null; this.updateHash(); this.$nextTick(() => { const el = document.getElementById('main-content'); if (el) el.focus(); }); },

    async saveToHistory() {
      if (!this.report.parsed || this.report.time_filter) return;  // filtered views are not separate runs
      try {
        const id = await LogLensDB.saveReport(this.report, this.reportLabel);
        this._showToast('Report saved to history', 'success');
        LogLensDB.clearDraft();
      } catch(e) { console.error('save history:', e); }
    },

    async showHistory() {
      this.view = 'history';
      this.updateHash();
      await this.loadHistory();
    },

    async loadHistory() {
      try {
        this.historyReports = await LogLensDB.listReports(this.historyQuery, this.historyFilterType);
      } catch(e) { console.error('load history:', e); this.historyReports = []; }
    },

    async openHistoryReport(rec) {
      try {
        const full = await LogLensDB.getReport(rec.id);
        if (full && full.full_report) {
          this.report = full.full_report;
          this.reportLabel = full.label || '';
          this.reportSavedAt = full.timestamp || null;
          this.searchQuery = '';
          this.tableFilters = {};
          this.sortKey = {};
          this.sortDir = {};
          this.expandedRow = {};
          this.view = 'report';
          this._renderPhased();
        }
      } catch(e) { console.error('open history:', e); }
    },

    async deleteHistoryReport(id) {
      if (!confirm('Delete this report from history?')) return;
      try {
        await LogLensDB.deleteReport(id);
        await this.loadHistory();
        this._showToast('Report deleted', 'success');
      } catch(e) { console.error('delete history:', e); }
    },

    async updateHistoryLabel(id, label) {
      try { await LogLensDB.updateReportLabel(id, label); } catch(e) { console.error(e); }
    },

    _autoSaveDraft() {
      clearTimeout(this._draftSaveTimer);
      this._draftSaveTimer = setTimeout(() => {
        if (this.pasteContent.trim()) {
          LogLensDB.saveDraft({ content: this.pasteContent, logType: this.logType, excludeIps: this.excludeIps });
        }
      }, 1500);
    },

    async restoreDraft() {
      try {
        const draft = await LogLensDB.getDraft();
        if (draft) {
          this.pasteContent = draft.content || '';
          this.logType = draft.logType || 'auto';
          this.excludeIps = draft.excludeIps || '';
          if (this.pasteContent.trim()) this._showToast('Draft restored', 'info', 3000);
        }
      } catch(e) {}
    },

    filterTable(table, rows) {
      if (!rows || !rows.length) return rows;
      const filters = this.tableFilters[table] || {};
      const q = this.searchQuery.toLowerCase();
      let result = rows;
      Object.keys(filters).forEach(col => {
        const f = (filters[col] || '').toLowerCase();
        if (!f) return;
        result = result.filter(r => String(r[col] || '').toLowerCase().includes(f));
      });
      if (q) {
        result = result.filter(r => Object.values(r).some(v => String(v || '').toLowerCase().includes(q)));
      }
      return result;
    },

    sortTable(table, rows, col) {
      if (!rows || !rows.length) return rows;
      if (this.sortKey[table] === col) {
        this.sortDir[table] = this.sortDir[table] === 'asc' ? 'desc' : 'asc';
      } else {
        this.sortKey[table] = col;
        this.sortDir[table] = 'desc';
      }
      const dir = this.sortDir[table] === 'asc' ? 1 : -1;
      return [...rows].sort((a, b) => {
        let va = a[col], vb = b[col];
        if (va == null) va = '';
        if (vb == null) vb = '';
        const na = parseFloat(va), nb = parseFloat(vb);
        if (!isNaN(na) && !isNaN(nb)) return (na - nb) * dir;
        return String(va).localeCompare(String(vb)) * dir;
      });
    },

    toggleSort(table, col) {
      if (!this.sortKey[table]) { this.sortKey[table] = col; this.sortDir[table] = 'desc'; }
      else if (this.sortKey[table] === col) { this.sortDir[table] = this.sortDir[table] === 'asc' ? 'desc' : 'asc'; }
      else { this.sortKey[table] = col; this.sortDir[table] = 'desc'; }
    },

    sortIcon(table, col) {
      if (this.sortKey[table] !== col) return '';
      return this.sortDir[table] === 'asc' ? ' \u25B2' : ' \u25BC';
    },

    toggleExpand(table, idx) {
      const key = table + '_' + idx;
      this.expandedRow[key] = !this.expandedRow[key];
    },

    isExpanded(table, idx) {
      return !!this.expandedRow[table + '_' + idx];
    },

    filterByValue(col, val) {
      this.searchQuery = String(val);
      this._showToast(`Filtered by ${col}: ${val}`, 'info', 2000);
    },
    _pageSize(table) {
      const sizes = {
        hourly_timeline: 500, hourly_performance: 500, endpoint_performance: 500,
        daily_timeline: 500, daily_performance: 500, message_summary: 500,
        status_codes: 500, ip_details: 500, top_endpoints: 500, endpoint_details: 500,
        levels: 500, processes: 500, top_clients: 500, incidents: 500, normalized_queries: 500,
        slow_queries: 500, lock_events: 500, autovacuum_events: 500, replication_events: 500,
        top_messages: 500, error_samples: 500, auth_failures_detail: 500, top_source_ips: 500,
        correlation_timeline: 500, all_rows: 500, statement_types: 500, top_tables: 500,
        warning_samples: 500, anomaly_samples: 500, anomaly_fingerprints: 500,
      };
      return sizes[table] || 500;
    },
    rowLimit(table) {
      return this.tableRowLimits[table] || this._pageSize(table);
    },
    showMoreRows(table) {
      this.tableRowLimits[table] = (this.tableRowLimits[table] || this._pageSize(table)) + this._pageSize(table);
    },
    showAllRows(table) {
      this.tableRowLimits[table] = Infinity;
    },
    resetRowLimit(table) {
      delete this.tableRowLimits[table];
    },
    updateHash() {
      this._hashUpdating = true;
      if (this.view === 'history') history.replaceState(null, '', '#history');
      else if (this.view === 'report' && this._reportLinkId())
        history.replaceState(null, '', '#report=' + this._reportLinkId());
      else if (this.view === 'comparison') history.replaceState(null, '', '#batch');
      else if (this.view === 'correlation') history.replaceState(null, '', '#correlate');
      else history.replaceState(null, '', window.location.pathname);
      this._hashUpdating = false;
    },
    // ---- report helpers: what to fix first, time window, previous run, links -------------------
    _reportLinkId() { return this.report && (this.report.root_analysis_id || this.report.analysis_id); },
    _onReportLoaded() {
      const r = this.report || {};
      const tf = r.time_filter || {};
      this.timeFrom = this._toInputTime(tf.from || (r.time_range && r.time_range.start));
      this.timeTo = this._toInputTime(tf.to || (r.time_range && r.time_range.end));
      this.timeFilterError = null;
      this.previousRun = null;
      if (r.parsed && !r.time_filter) this._loadPreviousRun();
    },
    // 'YYYY-MM-DDTHH:MM' for <input type=datetime-local>; syslog-style 'Oct 10 13:55:37' gets this year.
    _toInputTime(ts) {
      if (!ts) return '';
      const s = String(ts).trim();
      let m = s.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})/);
      if (m) return m[1] + 'T' + m[2];
      m = s.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2})/);
      const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
      if (m && months.includes(m[1])) {
        return `${new Date().getFullYear()}-${String(months.indexOf(m[1]) + 1).padStart(2, '0')}-${m[2].padStart(2, '0')}T${m[3]}`;
      }
      return '';
    },
    canFilterByTime() { return !!(this.report && this.report.analysis_id && this.report.time_range && this.report.time_range.start && this._toInputTime(this.report.time_range.start)); },
    async applyTimeFilter(clear) {
      if (!this.report.analysis_id) return;
      this.timeFilterError = null;
      if (!clear && this.timeFrom && this.timeTo && this.timeFrom > this.timeTo) { this.timeFilterError = "'From' must be before 'To'."; return; }
      this.timeFiltering = true;
      const prev = this.report;
      try {
        const res = await fetch(`/api/reanalyze/${prev.analysis_id}`, {
          method: 'POST',
          headers: {'Authorization': 'Bearer ' + Alpine.store('auth').token, 'Content-Type': 'application/json'},
          body: JSON.stringify(clear ? {} : { time_from: this.timeFrom, time_to: this.timeTo }),
        });
        if (res.status === 401) { Alpine.store('auth').expire(); throw new Error('Session expired'); }
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Filtering failed');
        if (data.error) throw new Error(data.error);
        data.root_analysis_id = prev.root_analysis_id || prev.analysis_id;
        data.filename = data.filename || prev.filename;
        if (clear) delete data.time_filter;
        this.report = data;
        this.searchQuery = ''; this.tableFilters = {}; this.expandedRow = {}; this.tableRowLimits = {};
        this.chartsRendered = false;
        this._renderPhased();
        this._showToast(clear ? 'Showing the full time range' : `Showing ${data.parsed.toLocaleString()} entries in the selected window`, 'success', 3000);
      } catch (e) {
        this.timeFilterError = e.message;
      } finally {
        this.timeFiltering = false;
      }
    },
    fixFirst(r) {
      const rank = { critical: 0, warning: 1 };
      return (r && r.findings || []).filter(f => f.severity in rank)
        .sort((a, b) => rank[a.severity] - rank[b.severity]).slice(0, 3);
    },
    peakHour(r) { return r && r.tables && r.tables.peak_hours && r.tables.peak_hours[0] || null; },
    scrollToFindings() {
      this.collapsedSections['findings'] = false;
      this.$nextTick(() => { const el = document.getElementById('findings'); if (el) { el.scrollIntoView({behavior: 'smooth', block: 'start'}); el.focus({preventScroll: true}); } });
    },
    _metrics(r) {
      const s = (r && r.summary) || {};
      const pick = (...vals) => vals.find(v => typeof v === 'number');
      return {
        entries: pick(s.total_requests, s.total_entries, r && r.parsed),
        errors: pick(s.error_count, s.total_errors, s.errors),
        errorRate: pick(s.error_rate),
        p95: pick(s.p95),
        health: s.health || null,
      };
    },
    _findingKey(f) { return String(f.title || '').replace(/[\d,.]+/g, '#').trim().toLowerCase(); },
    async _loadPreviousRun() {
      const cur = this.report;
      try {
        const recs = await LogLensDB.listReports('', cur.log_type);
        const before = this.reportSavedAt || Date.now() + 1;
        const prev = recs.find(rec => rec.id !== cur.analysis_id && rec.full_report
          && rec.full_report.analysis_id !== cur.analysis_id && !rec.full_report.time_filter && rec.timestamp < before);
        if (!prev || this.report !== cur) return;
        const a = this._metrics(prev.full_report), b = this._metrics(cur);
        const prevKeys = new Set((prev.full_report.findings || []).map(f => this._findingKey(f)));
        const curKeys = new Set((cur.findings || []).map(f => this._findingKey(f)));
        const rows = [
          { label: 'Entries', prev: a.entries, cur: b.entries, worseIfUp: null },
          { label: 'Errors', prev: a.errors, cur: b.errors, worseIfUp: true },
          { label: 'Error rate', prev: a.errorRate, cur: b.errorRate, worseIfUp: true, unit: '%' },
          { label: 'P95 response', prev: a.p95, cur: b.p95, worseIfUp: true, unit: 's' },
        ].filter(row => row.prev != null && row.cur != null);
        this.previousRun = {
          rec: prev,
          rows,
          health: { prev: a.health, cur: b.health },
          newFindings: (cur.findings || []).filter(f => f.severity !== 'info' && !prevKeys.has(this._findingKey(f))),
          resolved: (prev.full_report.findings || []).filter(f => f.severity !== 'info' && !curKeys.has(this._findingKey(f))),
        };
      } catch (e) { console.warn('previous run lookup failed', e); }
    },
    deltaText(row) {
      const d = Math.round((row.cur - row.prev) * 100) / 100;
      if (d === 0) return 'no change';
      const pct = row.prev ? ` (${d > 0 ? '+' : ''}${Math.round(d / row.prev * 100)}%)` : '';
      if (row.unit === '%') return `${d > 0 ? '+' : ''}${d.toLocaleString()} pts`;
      return `${d > 0 ? '+' : ''}${d.toLocaleString()}${row.unit || ''}${pct}`;
    },
    deltaClass(row) {
      if (row.worseIfUp == null || row.cur === row.prev) return 'text-gray-400';
      return (row.cur > row.prev) === row.worseIfUp ? 'text-danger' : 'text-success';
    },
    async _copy(text) {
      try { await navigator.clipboard.writeText(text); return true; }
      catch (e) {
        const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        let ok = false; try { ok = document.execCommand('copy'); } catch (_) {}
        ta.remove(); return ok;
      }
    },
    async copyLocalLink() {
      const url = location.origin + location.pathname + '#report=' + this._reportLinkId();
      const ok = await this._copy(url);
      this._showToast(ok ? 'Link copied — it opens this report only in this browser, from its saved history.' : 'Could not copy the link.', ok ? 'success' : 'error', 5000);
    },
    async copySummary() {
      const r = this.report;
      if (!r || !r.parsed) return;
      const text = this._reportToText(r, null).join('\n') + '\nGenerated by LogLens on ' + new Date().toLocaleString();
      const ok = await this._copy(text);
      this._showToast(ok ? 'Summary copied to the clipboard' : 'Clipboard unavailable — downloading the summary instead', ok ? 'success' : 'warning', 3000);
      if (!ok) this.exportText();
    },
    exportJson() {
      if (!this.report.parsed) return;
      const blob = new Blob([JSON.stringify(this.report, null, 2)], {type: 'application/json'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = `loglens-report-${this.report.log_type}-${Date.now()}.json`;
      a.click(); URL.revokeObjectURL(url);
    },
    breakdownTables(r) {
      // Type-agnostic tables added by the parsers. Columns are declared here so each table reads well.
      const T = (r && r.tables) || {};
      const defs = [
        { key: 'error_categories', title: 'Error Categories', cols: [['category', 'Category'], ['count', 'Count'], ['pct', '%']] },
        { key: 'upstreams', title: 'Upstreams / Backends', cols: [['upstream', 'Upstream'], ['count', 'Errors'], ['breakdown', 'Breakdown']] },
        { key: 'endpoint_details', title: 'Endpoints', when: r && r.log_type !== 'csv',
          cols: [['endpoint', 'Endpoint'], ['total', 'Requests'], ['error_count', 'Errors'], ['error_rate', 'Error %'],
                 ['client_errors', '4xx'], ['server_errors', '5xx'], ['avg_duration', 'Avg ms'], ['p95_duration', 'P95 ms'],
                 ['max_duration', 'Max ms'], ['status_codes', 'Status Codes']] },
        { key: 'exceptions', title: 'Exceptions', cols: [['exception', 'Exception'], ['count', 'Count'], ['last_seen', 'Last Seen'], ['sample', 'Sample']] },
        { key: 'loggers', title: 'Loggers / Components', cols: [['logger', 'Logger'], ['count', 'Entries'], ['pct', '%'], ['errors', 'Errors'], ['warnings', 'Warnings']] },
      ];
      return defs.filter(d => Array.isArray(T[d.key]) && T[d.key].length && d.when !== false).map(d => {
        const first = T[d.key][0];
        return { key: d.key, title: d.title, rows: T[d.key],
                 cols: d.cols.filter(([k]) => first[k] !== undefined).map(([k, label]) => ({ key: k, label })) };
      });
    },
    cellText(v) {
      if (v == null || v === '') return '—';
      if (typeof v === 'object') return Object.entries(v).map(([k, n]) => k + ':' + n).join(' · ');
      if (typeof v === 'number') return v.toLocaleString();
      return String(v);
    },
    _reportToText(r, idx) {
      const lines = [];
      if (idx != null) lines.push(`--- File ${idx + 1}${r.filename ? ': ' + r.filename : ''} ---`);
      lines.push('LogLens Analysis Report');
      lines.push('='.repeat(50));
      lines.push(`Type: ${r.log_type_label || r.log_type || 'unknown'}`);
      if (r.time_range && r.time_range.start) lines.push(`Time Range: ${r.time_range.start} — ${r.time_range.end}`);
      if (r.time_filter) lines.push(`Time Window (filtered): ${r.time_filter.from || 'start'} — ${r.time_filter.to || 'end'}`);
      if (r.parsed != null) lines.push(`Entries: ${r.parsed} of ${r.total_lines}`);
      if (r.processing_ms != null) lines.push(`Parsed in: ${r.processing_ms}ms`);
      lines.push('');

      if (r.summary) {
        lines.push('Summary');
        lines.push('-'.repeat(50));
        const s = r.summary;
        if (s.total_entries != null) lines.push(`  Total Entries: ${s.total_entries.toLocaleString()}`);
        if (s.total_requests != null) lines.push(`  Total Requests: ${s.total_requests.toLocaleString()}`);
        if (s.success_count != null) lines.push(`  Success: ${s.success_count.toLocaleString()}`);
        if (s.error_count != null) lines.push(`  Errors: ${s.error_count.toLocaleString()} (${s.error_rate || 0}%)`);
        if (s.matches_found != null) lines.push(`  Matches Found: ${s.matches_found.toLocaleString()}`);
        if (s.no_match_count != null) lines.push(`  No Match: ${s.no_match_count.toLocaleString()}`);
        if (s.unique_ips) lines.push(`  Unique IPs: ${s.unique_ips}`);
        if (s.unique_endpoints) lines.push(`  Unique Endpoints: ${s.unique_endpoints}`);
        if (s.unique_processes) lines.push(`  Unique Processes: ${s.unique_processes}`);
        if (s.unique_clients) lines.push(`  Unique Clients: ${s.unique_clients}`);
        lines.push('');
      }

      if (r.findings && r.findings.length) {
        lines.push('Findings & Anomalies');
        lines.push('-'.repeat(50));
        r.findings.forEach(f => {
          lines.push(`  [${(f.severity || 'info').toUpperCase()}] ${f.title}`);
          if (f.detail) lines.push(`      ${f.detail}`);
        });
        lines.push('');
      }

      if (r.tables && r.tables.peak_hours && r.tables.peak_hours.length) {
        lines.push('Peak Traffic Hours');
        lines.push('-'.repeat(50));
        r.tables.peak_hours.forEach((h, i) => {
          const http = h.client_errors !== undefined;
          lines.push(`  #${i + 1} ${h.hour}: ${h.requests.toLocaleString()} ${http ? 'requests' : 'entries'} | success ${h.success.toLocaleString()} | failures ${h.failures.toLocaleString()} (${h.error_rate}%)`
            + (http ? ` | 4xx ${h.client_errors} / 5xx ${h.server_errors}` : '')
            + (h.warnings !== undefined ? ` | warnings ${h.warnings.toLocaleString()}` : ''));
          const codes = Object.entries(h.status_codes || {}).map(([c, n]) => `${c} (${n})`).join(', ');
          if (codes) lines.push(`      Status Codes: ${codes}${h.avg_rt != null ? ` | avg RT ${h.avg_rt}s, p95 ${h.p95_rt}s` : ''}`);
        });
        lines.push('');
      }

      this.breakdownTables(r).forEach(t => {
        lines.push(t.title);
        lines.push('-'.repeat(50));
        t.rows.slice(0, 25).forEach(row => lines.push('  ' + t.cols.map(c => `${c.label}: ${this.cellText(row[c.key])}`).join(' | ')));
        lines.push('');
      });

      const levelTable = r.tables && (r.tables.levels || r.tables.level_summary);
      if (levelTable && levelTable.length) {
        lines.push('Level Breakdown');
        lines.push('-'.repeat(50));
        levelTable.forEach(l => {
          lines.push(`  ${l.level}: ${l.count.toLocaleString()} (${l.pct}%)`);
        });
        lines.push('');
      }

      if (r.duration_stats) {
        lines.push('Duration Stats');
        lines.push('-'.repeat(50));
        lines.push(`  Count: ${r.duration_stats.count}`);
        lines.push(`  Avg: ${r.duration_stats.avg}ms`);
        lines.push(`  P50: ${r.duration_stats.p50}ms`);
        lines.push(`  P95: ${r.duration_stats.p95}ms`);
        lines.push(`  P99: ${r.duration_stats.p99}ms`);
        lines.push(`  Max: ${r.duration_stats.max}ms`);
        lines.push('');
      }

      if (r.tables && r.tables.message_summary && r.tables.message_summary.length) {
        lines.push('Message Breakdown');
        lines.push('-'.repeat(50));
        r.tables.message_summary.forEach(m => {
          lines.push(`  [${m.pct}%] ${m.count.toLocaleString()} — ${m.message}`);
        });
        lines.push('');
      }

      if (r.tables && r.tables.daily_performance && r.tables.daily_performance.length) {
        lines.push('Daily Breakdown');
        lines.push('-'.repeat(50));
        r.tables.daily_performance.forEach(d => {
          const parts = [`${d.date}: ${d.requests.toLocaleString()} entries`];
          if (d.errors) parts.push(`${d.errors} errors`);
          if (d.warnings) parts.push(`${d.warnings} warnings`);
          if (d.error_rate) parts.push(`${d.error_rate}% error rate`);
          lines.push(`  ${parts.join(', ')}`);
        });
        lines.push('');
      }

      if (r.slow_queries && r.slow_queries.length) {
        lines.push(`Slow Queries (${r.slow_queries.length})`);
        lines.push('-'.repeat(50));
        r.slow_queries.slice(0, 10).forEach(q => {
          lines.push(`  [${q.timestamp}] ${q.duration_ms}ms ${q.stmt_type || ''} ${q.table || ''}`);
          lines.push(`    ${q.message}`);
        });
        lines.push('');
      }

      const statusTable = r.tables && (r.tables.status_codes || r.tables.status_summary);
      if (statusTable && statusTable.length) {
        lines.push('Status Codes');
        lines.push('-'.repeat(50));
        statusTable.forEach(s => {
          lines.push(`  ${s.status || s.code}: ${s.count} (${s.pct}%)`);
        });
        lines.push('');
      }

      if (r.tables && r.tables.ip_details && r.tables.ip_details.length) {
        lines.push('IP Details');
        lines.push('-'.repeat(50));
        r.tables.ip_details.slice(0, 15).forEach(ip => {
          const reqs = ip.total || ip.count || '?';
          const errs = ip.error_count != null ? `${ip.error_count} errors (${ip.error_rate || 0}%)` : `${ip.error_rate || 0}% errors`;
          lines.push(`  ${ip.ip}: ${reqs} requests, ${errs}`);
          if (ip.status_codes && typeof ip.status_codes === 'object') {
            const codes = Object.entries(ip.status_codes).sort(([a], [b]) => a.localeCompare(b));
            if (codes.length) lines.push(`    Status Codes: ${codes.map(([c, n]) => `${c} (${n})`).join(', ')}`);
          }
          if (ip.endpoints && typeof ip.endpoints === 'object') {
            const eps = Object.entries(ip.endpoints).slice(0, 5);
            if (eps.length) lines.push(`    Endpoints: ${eps.map(([e, c]) => `${e} (${c})`).join(', ')}`);
          }
          if (ip.methods && typeof ip.methods === 'object') {
            lines.push(`    Methods: ${Object.entries(ip.methods).map(([m, c]) => `${m} (${c})`).join(', ')}`);
          }
        });
        if (r.tables.ip_details.length > 15) lines.push(`  ... and ${r.tables.ip_details.length - 15} more IPs`);
        lines.push('');
      }

      if (r.tables && r.tables.endpoint_details && r.tables.endpoint_details.length) {
        lines.push('Endpoint Details');
        lines.push('-'.repeat(50));
        r.tables.endpoint_details.slice(0, 15).forEach(ep => {
          const reqs = ep.total || ep.count || '?';
          const errs = ep.error_count || ep.errors || 0;
          const erate = ep.error_rate || 0;
          lines.push(`  ${ep.endpoint}: ${reqs} requests, ${errs} errors (${erate}%)`);
        });
        lines.push('');
      }

      if (r.upstream_timing && typeof r.upstream_timing === 'object' && !Array.isArray(r.upstream_timing)) {
        lines.push('Upstream Timing');
        lines.push('-'.repeat(50));
        Object.entries(r.upstream_timing).forEach(([name, data]) => {
          if (data && data.avg != null) {
            lines.push(`  ${name}: avg=${data.avg}s p95=${data.p95 || '—'}s max=${data.max || '—'}s (n=${data.count || '?'})`);
          }
        });
        lines.push('');
      }

      if (r.summary && r.summary.health) {
        lines.push('Health Status');
        lines.push('-'.repeat(50));
        lines.push(`  Status: ${r.summary.health.toUpperCase()}`);
        if (r.summary.warnings && r.summary.warnings.length) {
          lines.push('  Warnings:');
          r.summary.warnings.forEach(w => lines.push(`    - ${w}`));
        }
        lines.push('');
      }

      return lines;
    },
    exportText() {
      const reports = (this.inputMode === 'batch' && this.batchReports.length)
        ? this.batchReports
        : (this.report ? [this.report] : []);
      if (!reports.length) return;
      const lines = [];
      reports.forEach((r, idx) => {
        if (r.error) {
          if (idx != null) lines.push(`--- File ${idx + 1}${r.filename ? ': ' + r.filename : ''} ---`);
          lines.push(`ERROR: ${r.error}`);
          lines.push('');
          return;
        }
        lines.push(...this._reportToText(r, reports.length > 1 ? idx : null));
      });
      lines.push('Generated by LogLens on ' + new Date().toLocaleString());
      const blob = new Blob([lines.join('\n')], {type: 'text/plain'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = `loglens-summary-${reports.length > 1 ? 'batch' : (reports[0].log_type || 'unknown')}-${Date.now()}.txt`;
      a.click(); URL.revokeObjectURL(url);
    },
    exportCSV() {
      if (!this.report || !this.report._entries || !this.report._entries.length) return;
      const entries = this.report._entries;
      const headers = Object.keys(entries[0]);
      const csvRows = [headers.join(',')];
      for (const entry of entries) {
        const values = headers.map(h => {
          const val = entry[h];
          if (val == null) return '';
          const str = String(val);
          if (str.includes(',') || str.includes('"') || str.includes('\n')) {
            return '"' + str.replace(/"/g, '""') + '"';
          }
          return str;
        });
        csvRows.push(values.join(','));
      }
      const blob = new Blob([csvRows.join('\n')], {type: 'text/csv'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `loglens-data-${this.report.log_type || 'unknown'}-${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    },
    _notifyComplete() {
      if ('Notification' in window && Notification.permission === 'granted') {
        const r = this.report;
        const title = 'LogLens Analysis Complete';
        const body = `${r.log_type_label || r.log_type || 'Log'} — ${r.parsed || 0} entries analyzed`;
        try { new Notification(title, { body, icon: '/static/favicon.svg' }); } catch(_) {}
      }
    },
    toggleSection(key) {
      this.collapsedSections[key] = !this.collapsedSections[key];
    },
    isSectionCollapsed(key) {
      return !!this.collapsedSections[key];
    },
    healthLabel(h) { return h === 'healthy' ? 'Healthy' : h === 'degraded' ? 'Degraded' : h === 'critical' ? 'Critical' : null; },
    healthColor(h) { const cs = getComputedStyle(document.documentElement); return h === 'healthy' ? cs.getPropertyValue('--c-success').trim() : h === 'degraded' ? cs.getPropertyValue('--c-warning').trim() : h === 'critical' ? cs.getPropertyValue('--c-danger').trim() : '#9ca3af'; },
    buildExportHeader() {
      const r = this.report;
      // Every value below can come from the log or the user, so escape it before it becomes HTML.
      const esc = t => String(t == null ? '' : t).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
      const chips = [];
      chips.push(`<span style="display:inline-flex;align-items:center;padding:3px 10px;border-radius:9999px;font-size:11px;font-weight:600;background:#dbeafe;color:#1e40af;border:1px solid #93c5fd;">${esc(r.log_type_label || r.log_type || 'unknown')}</span>`);
      const health = r.summary && r.summary.health;
      if (health) {
        const c = this.healthColor(health);
        chips.push(`<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:9999px;font-size:11px;font-weight:600;background:${c}26;color:${c};border:1px solid ${c}40;"><span style="width:6px;height:6px;border-radius:9999px;background:${c};"></span>${this.healthLabel(health)}</span>`);
      }
      if (r.summary && r.summary.incident_count > 0) {
        chips.push(`<span style="font-size:11px;color:#b45309;">${esc(r.summary.incident_count)} incident(s) detected</span>`);
      }
      if (r.time_range && r.time_range.start) {
        chips.push(`<span style="font-size:11px;color:#374151;">${esc(r.time_range.start)} &mdash; ${esc(r.time_range.end)}</span>`);
      }
      if (r.processing_ms != null) {
        chips.push(`<span style="font-size:11px;color:#374151;">Parsed in ${esc(r.processing_ms)}ms</span>`);
      }
      if (r.parsed != null) {
        chips.push(`<span style="font-size:11px;color:#374151;">${esc(r.parsed)} of ${esc(r.total_lines)} entries</span>`);
      }
      if (r.parse_errors > 0) {
        chips.push(`<span style="font-size:11px;color:#b45309;">${esc(r.parse_errors)} parse errors</span>`);
      }
      if (r.time_filter) {
        chips.push(`<span style="font-size:11px;color:#1e40af;">Time window: ${esc(r.time_filter.from || 'start')} &mdash; ${esc(r.time_filter.to || 'end')}</span>`);
      }
      if (r.excluded_ips && r.excluded_ips.length) {
        chips.push(`<span style="font-size:11px;color:#374151;">Excluded: ${esc(r.excluded_ips.join(', '))}</span>`);
      }
      return `<div style="margin-bottom:20px;padding-bottom:16px;border-bottom:1px solid #d1d5db;">
        <div style="font-size:22px;font-weight:700;color:#111827;">LogLens Analysis Report${r.filename ? ' — ' + esc(r.filename) : ''}</div>
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px;">${chips.join('')}</div>
        <div style="font-size:10px;color:#4b5563;margin-top:10px;">Generated by LogLens on ${new Date().toLocaleString()}</div>
      </div>`;
    },
    // Builds a static, theme-independent (high-contrast light) snapshot of the rendered report.
    // The live DOM already holds Alpine's rendered text, so we keep it as-is and only strip
    // the Alpine machinery; charts are re-coloured for a white background and frozen as images.
    async _buildStaticSnapshot(opts = {}) {
      const sourceContent = document.getElementById('report-content');
      if (!sourceContent) return null;
      const root = document.createElement('div');
      root.className = 'export-light';
      root.setAttribute('x-ignore', '');
      root.style.cssText = 'width:100%;padding:24px;';
      root.innerHTML = this.buildExportHeader();
      // The Visualizations block and Detailed Tables render as siblings of #report-content,
      // so include #report-content, every visible section after it, and #report-tables.
      const sources = [sourceContent];
      for (let n = sourceContent.nextElementSibling; n; n = n.nextElementSibling) {
        if (getComputedStyle(n).display !== 'none') sources.push(n);
      }
      const tablesEl = document.getElementById('report-tables');
      if (tablesEl) sources.push(tablesEl);
      const clone = document.createElement('div');
      clone.className = 'space-y-6';
      sources.forEach(src => { const c = src.cloneNode(true); c.removeAttribute('id'); clone.appendChild(c); });
      root.appendChild(clone);

      // Freeze charts as PNGs on a white background with dark labels.
      const liveCanvases = sources.flatMap(src => Array.from(src.querySelectorAll('canvas[data-chart]')));
      const clonedCanvases = clone.querySelectorAll('canvas[data-chart]');
      liveCanvases.forEach((live, i) => {
        const target = clonedCanvases[i];
        if (!target) return;
        if (!live.offsetParent) return;  // hidden section, removed below
        const chart = (typeof Chart !== 'undefined') ? Chart.getChart(live) : null;
        // Charts drawn while the tab was hidden keep a 0x0 backing store; re-measure them first.
        if (chart && (live.width === 0 || live.height === 0)) chart.resize();
        if (live.width === 0 || live.height === 0) { target.closest('.rounded-xl')?.remove(); return; }
        try {
          if (chart) {
            const ink = '#1f2937', grid = '#e5e7eb';
            Object.values(chart.options.scales || {}).forEach(sc => {
              if (sc.ticks) sc.ticks.color = ink;
              if (sc.grid && sc.grid.color !== 'rgba(0,0,0,0)') sc.grid.color = grid;
              if (sc.title) sc.title.color = ink;
            });
            const pl = chart.options.plugins || {};
            if (pl.legend && pl.legend.labels) pl.legend.labels.color = ink;
            if (pl.title) pl.title.color = ink;
            // A chart that is still animating defers its redraw to the next frame; stop the
            // animation and draw synchronously so the capture reflects the final, re-coloured state.
            chart.stop();
            chart.update('none');
            chart.draw();
          }
          const out = document.createElement('canvas');
          out.width = live.width; out.height = live.height;
          const ctx = out.getContext('2d');
          ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, out.width, out.height);
          ctx.drawImage(live, 0, 0);
          const img = document.createElement('img');
          img.src = out.toDataURL('image/png');
          img.alt = 'chart';
          img.style.cssText = 'width:100%;height:auto;max-width:100%;display:block;';
          img.setAttribute('data-chart-replaced', 'true');
          const box = target.parentNode;
          box.style.height = 'auto';
          box.replaceChild(img, target);
        } catch (e) { console.warn('Chart conversion failed:', e); }
      });

      // Drop Alpine templates, hidden elements, interactive controls and any chart we could not freeze
      // (html2canvas throws on 0x0 canvases, and a live canvas would export blank anyway).
      clone.querySelectorAll('canvas').forEach(c => { const card = c.closest('.rounded-xl'); (card && !card.querySelector('img[data-chart-replaced]') ? card : c).remove(); });
      clone.querySelectorAll('template, script, button, input, select, textarea').forEach(el => el.remove());
      clone.querySelectorAll('[style*="display: none"], [style*="display:none"], .hidden, [hidden], [x-cloak]').forEach(el => el.remove());
      clone.querySelectorAll('tfoot').forEach(el => { if (!el.textContent.trim()) el.remove(); });
      // Strip Alpine/event attributes so the snapshot is inert.
      [clone, ...clone.querySelectorAll('*')].forEach(el => {
        Array.from(el.attributes).forEach(attr => {
          const n = attr.name;
          if (n.startsWith('x-') || n.startsWith('@') || n.startsWith(':')) el.removeAttribute(n);
        });
      });
      clone.querySelectorAll('.clickable').forEach(el => el.classList.remove('clickable'));
      if (opts.maxTableRows) {
        clone.querySelectorAll('tbody').forEach(tb => {
          const rows = Array.from(tb.children).filter(r => r.tagName === 'TR');
          if (rows.length <= opts.maxTableRows) return;
          rows.slice(opts.maxTableRows).forEach(r => r.remove());
          const cols = rows[0] ? rows[0].children.length : 1;
          const note = document.createElement('tr');
          note.innerHTML = `<td colspan="${cols}" style="padding:8px 20px;font-size:11px;color:#4b5563;font-style:italic;">… ${rows.length - opts.maxTableRows} more rows not shown in PDF. Use Export HTML or CSV for the full table.</td>`;
          tb.appendChild(note);
        });
      }
      clone.querySelectorAll('.overflow-x-auto, .table-scroll, .overflow-y-auto').forEach(el => { el.style.overflow = 'visible'; el.style.maxHeight = 'none'; el.style.maxWidth = '100%'; });
      // Wait for the chart images to decode so layout measurements and html2canvas see them.
      await Promise.all(Array.from(root.querySelectorAll('img')).map(i => i.decode().catch(() => {})));
      return root;
    },
    _restoreCharts() {
      if (this._savedCollapsed) { this.collapsedSections = this._savedCollapsed; this._savedCollapsed = null; }
      if (!this.report) return;
      this.renderPhase = 5;
      this.chartsRendered = false;  // lets a back-to-back export wait for the re-render
      this.$nextTick(() => {
        document.querySelectorAll('canvas[data-chart]').forEach(c => {
          const ex = Chart.getChart(c);
          if (ex) ex.destroy();
        });
        renderCharts(this.report);
        this.chartsRendered = true;
      });
    },
    async _prepareForSnapshot() {
      // Expand collapsed sections so the export contains the whole report (restored in _restoreCharts).
      this._savedCollapsed = { ...this.collapsedSections };
      this.collapsedSections = {};
      // Make sure every lazily rendered section (and its charts) is on the page first.
      for (let i = 0; i < 30 && !(this.chartsRendered && this.renderPhase >= 5); i++) {
        await new Promise(r => setTimeout(r, 100));
      }
      await this.$nextTick();
      await new Promise(r => requestAnimationFrame(() => setTimeout(r, 400)));
    },
    async exportPdf() {
      if (!this.report.parsed) return;
      this.pdfExporting = true;
      await this._prepareForSnapshot();

      if (typeof html2pdf === 'undefined') {
        this.pdfExporting = false;
        this._showToast('PDF library unavailable — opening browser print dialog instead.', 'warning', 5000);
        window.print();
        return;
      }

      const pdfMargin = [10, 10, 16, 10];
      const pdfPageWidthMm = 420;
      const pdfContentWidthPx = Math.round((pdfPageWidthMm - pdfMargin[1] - pdfMargin[3]) * 96 / 25.4);

      const exportRoot = await this._buildStaticSnapshot({ maxTableRows: 100 });
      if (!exportRoot) { this.pdfExporting = false; return; }
      exportRoot.style.width = pdfContentWidthPx + 'px';

      const prevOverflowX = document.documentElement.style.overflowX;
      document.documentElement.style.overflowX = 'hidden';
      document.body.appendChild(exportRoot);

      const opt = {
        margin: pdfMargin,
        filename: `loglens-report-${this.report.log_type}-${Date.now()}.pdf`,
        image: { type: 'jpeg', quality: 0.92 },
        html2canvas: {
          scale: 2, useCORS: true, letterRendering: true, backgroundColor: '#ffffff',
          scrollX: 0, scrollY: 0,  // otherwise the page's scroll offset shows up as a blank band at the top
          windowWidth: pdfContentWidthPx, logging: false,
          onclone: (doc) => {
            // html2canvas copies <html data-theme>; force the light export palette on the clone.
            doc.documentElement.removeAttribute('data-theme');
            const imgs = doc.querySelectorAll('img');
            return Promise.all(Array.from(imgs).map(img => {
              if (img.complete) return Promise.resolve();
              return new Promise(resolve => { img.onload = resolve; img.onerror = resolve; setTimeout(resolve, 500); });
            }));
          }
        },
        jsPDF: { unit: 'mm', format: 'a3', orientation: 'landscape', compress: true },
        pagebreak: { mode: ['css', 'legacy'], avoid: ['.pdf-avoid', 'tr'], after: '.page-break-after' },
      };

      try {
        // Browsers cap canvas height (~32k px), so render the report in chunks of sections,
        // each starting on a new page, instead of one giant canvas.
        const blocks = [];
        const header = exportRoot.firstElementChild;
        const body = exportRoot.lastElementChild;
        // A3 landscape printable height in CSS px at the export width.
        const pageHeightPx = Math.floor((297 - pdfMargin[0] - pdfMargin[2]) * 96 / 25.4);
        // Keep cards that fit on a page together; let taller ones (long tables) split between rows.
        exportRoot.querySelectorAll('.rounded-xl').forEach(el => {
          if (el.offsetHeight > 0 && el.offsetHeight < pageHeightPx * 0.9) el.classList.add('pdf-avoid');
        });
        const flat = [];
        const collect = el => {
          const kids = Array.from(el.children).filter(k => k.offsetHeight > 0);
          if (el.offsetHeight > 2500 && kids.length > 1) kids.forEach(collect);
          else if (el.offsetHeight > 0) flat.push(el);
        };
        Array.from(body.children).forEach(collect);
        const maxChunkPx = 6000;
        let cur = [header], curH = header.offsetHeight;
        flat.forEach(el => {
          const h = el.offsetHeight;
          if (cur.length && curH + h > maxChunkPx) { blocks.push(cur); cur = []; curH = 0; }
          cur.push(el); curH += h;
        });
        if (cur.length) blocks.push(cur);
        const chunkEls = blocks.map(group => {
          const wrap = document.createElement('div');
          wrap.className = 'export-light';
          wrap.style.cssText = `width:${pdfContentWidthPx}px;padding:24px;`;
          const inner = document.createElement('div');
          inner.className = 'space-y-6';
          group.forEach(el => inner.appendChild(el.cloneNode(true)));
          wrap.appendChild(inner);
          return wrap;
        });
        document.body.removeChild(exportRoot);
        // Cloned chart images (large data URLs) must be decoded before html2canvas paints them.
        await Promise.all(chunkEls.flatMap(w => Array.from(w.querySelectorAll('img')).map(i => i.decode().catch(() => {}))));
        let worker = html2pdf().set(opt).from(chunkEls[0]).toPdf();
        for (let i = 1; i < chunkEls.length; i++) {
          worker = worker.get('pdf').then(p => { p.addPage(); }).from(chunkEls[i]).toContainer().toCanvas().toPdf();
        }
        const pdf = await worker.get('pdf');
        const pageCount = pdf.internal.getNumberOfPages();
        const pageWidth = pdf.internal.pageSize.getWidth();
        const pageHeight = pdf.internal.pageSize.getHeight();
        const stamp = new Date().toLocaleString();
        for (let i = 1; i <= pageCount; i++) {
          pdf.setPage(i);
          pdf.setFontSize(7);
          pdf.setTextColor(55, 65, 81);
          pdf.text(`LogLens · ${this.report.log_type_label || this.report.log_type}`, 10, 8);
          pdf.text(`Generated ${stamp}`, pageWidth - 10, 8, { align: 'right' });
          pdf.setFontSize(8);
          pdf.text(`Page ${i} of ${pageCount}`, pageWidth / 2, pageHeight - 6, { align: 'center' });
        }
        pdf.save(opt.filename);
      } catch(e) {
        console.error('PDF export failed:', e);
        this._showToast('PDF generation failed — opening browser print dialog instead.', 'warning', 5000);
        window.print();
      } finally {
        if (document.body.contains(exportRoot)) document.body.removeChild(exportRoot);
        document.documentElement.style.overflowX = prevOverflowX;
        this._restoreCharts();
        this.pdfExporting = false;
      }
    },
    async exportHtml() {
      if (!this.report.parsed) return;
      this.htmlExporting = true;
      try {
        await this._prepareForSnapshot();
        const snap = await this._buildStaticSnapshot();
        if (!snap) return;
        // Inline the stylesheets so the file opens offline with identical styling.
        let css = '';
        for (const sheet of Array.from(document.styleSheets)) {
          try { css += Array.from(sheet.cssRules).map(r => r.cssText).join('\n') + '\n'; } catch (e) { /* cross-origin sheet */ }
        }
        const esc = t => String(t).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
        const title = `LogLens Report — ${this.report.log_type_label || this.report.log_type}${this.report.filename ? ' — ' + this.report.filename : ''}`;
        const doc = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${esc(title)}</title>
<style>${css}
body{margin:0;background:#ffffff}
.export-light{max-width:1600px;margin:0 auto}
@media print{.export-light{max-width:none}}
</style></head>
<body>${snap.outerHTML}</body></html>`;
        const blob = new Blob([doc], {type: 'text/html'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a'); a.href = url; a.download = `loglens-report-${this.report.log_type}-${Date.now()}.html`;
        a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (e) {
        console.error('HTML export failed:', e);
        this._showToast('HTML export failed.', 'error', 5000);
      } finally {
        this._restoreCharts();
        this.htmlExporting = false;
      }
    },
    formatBytes(b) {
      if (b == null) return '\u2014';
      for (const u of ['B','KB','MB','GB','TB']) { if (Math.abs(b) < 1024) return b.toFixed(b < 10 && u !== 'B' ? 2 : 0) + ' ' + u; b /= 1024; }
      return b.toFixed(2) + ' PB';
    },
    formatNum(v) { return v != null ? Number(v).toLocaleString() : '\u2014'; },
    formatPct(v) { return v != null ? v + '%' : '\u2014'; },

    _batchBytes() { return this.batchFiles.reduce((n, f) => n + (f.file ? f.file.size : new Blob([f.content || '']).size), 0); },
    batchReady() { return this.batchFiles.length > 0 && this.batchFiles.every(f => !f.loading); },
    addBatchFile(fileObj) {
      const limit = this.maxUploadMb * 1024 * 1024;
      if (/\.gz$/i.test(fileObj.name)) {
        this._showToast(`${fileObj.name}: compressed files are only supported in single-file upload. Decompress it first.`, 'error', 6000);
        return;
      }
      if (this._batchBytes() + fileObj.size > limit) {
        this._showToast(`${fileObj.name} not added — multi-file analysis is limited to ${this.maxUploadMb} MB in total.`, 'error', 6000);
        return;
      }
      this.batchFiles.push({ file: fileObj, content: '', name: fileObj.name, size: fileObj.size, loading: true });
      const reader = new FileReader();
      reader.onload = (e) => {
        const idx = this.batchFiles.findIndex(f => f.file === fileObj);
        if (idx >= 0) { this.batchFiles[idx].content = e.target.result; this.batchFiles[idx].loading = false; }
      };
      reader.onerror = () => {
        const idx = this.batchFiles.findIndex(f => f.file === fileObj);
        if (idx >= 0) this.batchFiles.splice(idx, 1);
        this._showToast(`Could not read ${fileObj.name}`, 'error', 5000);
      };
      reader.readAsText(fileObj);
    },

    addBatchPaste(name) {
      this.batchFiles.push({ file: null, content: '', name: name || 'paste-' + (this.batchFiles.length + 1) });
    },

    removeBatchFile(idx) {
      this.batchFiles.splice(idx, 1);
    },

    // POST JSON with upload progress (fetch cannot report it). Resolves to {status, data}.
    _postJsonWithProgress(url, payload) {
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', url);
        xhr.setRequestHeader('Authorization', 'Bearer ' + Alpine.store('auth').token);
        xhr.setRequestHeader('Content-Type', 'application/json');
        this.batchProgress = 0;
        xhr.upload.addEventListener('progress', e => { if (e.lengthComputable) this.batchProgress = Math.round(e.loaded / e.total * 100); });
        xhr.upload.addEventListener('load', () => { this.batchProgress = 100; });
        xhr.addEventListener('load', () => {
          this.batchProgress = -1;
          if (xhr.status === 401) { Alpine.store('auth').expire(); reject(new Error('Session expired')); return; }
          let data = {};
          try { data = JSON.parse(xhr.responseText); } catch (_) {}
          resolve({ status: xhr.status, data });
        });
        xhr.addEventListener('error', () => { this.batchProgress = -1; reject(new Error('Could not reach the server')); });
        xhr.send(JSON.stringify(payload));
      });
    },

    async analyzeBatch() {
      if (!this.batchReady()) return;
      this.batchLoading = true;
      this.batchError = null;
      try {
        const files = this.batchFiles.map(f => ({ content: f.content, name: f.name }));
        const { status, data } = await this._postJsonWithProgress('/api/analyze-batch',
          { files, log_type: this.logType, exclude_ips: this.excludeIps, label: this.batchLabel, slow_threshold: this.slowThreshold, critical_threshold: this.criticalThreshold });
        if (status < 200 || status >= 300) throw new Error(data.detail || 'Batch analysis failed');
        this.batchReports = data.reports || [];
        this.view = 'comparison';
        this.updateHash();
        this.$nextTick(() => renderBatchCharts(this.batchReports));
      } catch(e) {
        this.batchError = e.message;
      } finally {
        this.batchLoading = false;
      }
    },

    async analyzeCorrelate() {
      if (!this.batchReady()) return;
      this.correlationLoading = true;
      this.correlationError = null;
      try {
        const files = this.batchFiles.map(f => ({ content: f.content, name: f.name, log_type: 'auto' }));
        const { status, data } = await this._postJsonWithProgress('/api/analyze-correlate',
          { files, exclude_ips: this.excludeIps, slow_threshold: this.slowThreshold, critical_threshold: this.criticalThreshold });
        if (status < 200 || status >= 300) throw new Error(data.detail || 'Correlation failed');
        this.correlationData = data.correlation || null;
        this.view = 'correlation';
        this.updateHash();
      } catch(e) {
        this.correlationError = e.message;
      } finally {
        this.correlationLoading = false;
      }
    },

    async showContext(analysisId, entryIdx) {
      this.contextLoading = true;
      this.contextError = null;
      this.contextPanel = null;
      try {
        const res = await fetch(`/api/context/${analysisId}/${entryIdx}?before=5&after=5`, {
          headers: {'Authorization': 'Bearer ' + Alpine.store('auth').token}
        });
        if (res.status === 401) { Alpine.store('auth').expire(); throw new Error('Session expired'); }
        if (!res.ok) { const e = await res.json(); throw new Error(e.detail || 'Context not found'); }
        this.contextPanel = await res.json();
      } catch(e) {
        this.contextError = e.message;
      } finally {
        this.contextLoading = false;
      }
    },

    closeContext() { this.contextPanel = null; this.contextError = null; },

    resetBatch() {
      this.batchFiles = [];
      this.batchReports = [];
      this.batchLabel = '';
      this.batchError = null;
      this.batchLoading = false;
      this.batchProgress = -1;
      this.correlationData = null;
      this.correlationError = null;
      this.correlationLoading = false;
      this.contextPanel = null;
      this.contextError = null;
    },
  }));
});
