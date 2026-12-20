(() => {
  const STORAGE_KEYS = {
    read: 'briefwire_read_ids',
    saved: 'briefwire_saved_ids',
    theme: 'briefwire_theme',
    font: 'briefwire_font',
    hideRead: 'briefwire_hide_read'
  };

  const state = {
    articles: [],
    updatedAt: null,
    activeTab: 'top',
    searchQuery: '',
    readIds: new Set(loadStoredArray(STORAGE_KEYS.read)),
    savedIds: new Set(loadStoredArray(STORAGE_KEYS.saved)),
    hideRead: localStorage.getItem(STORAGE_KEYS.hideRead) === 'true',
    theme: localStorage.getItem(STORAGE_KEYS.theme) || 'dark',
    font: localStorage.getItem(STORAGE_KEYS.font) || 'md'
  };

  const els = {
    feed: document.getElementById('feed-container'),
    updatedLabel: document.getElementById('updated-label'),
    countLabel: document.getElementById('count-label'),
    searchInput: document.getElementById('search-input'),
    themeBtn: document.getElementById('theme-btn'),
    fontBtn: document.getElementById('font-btn'),
    hideReadBtn: document.getElementById('hide-read-btn'),
    tabs: Array.from(document.querySelectorAll('.tab'))
  };

  function loadStoredArray(key) {
    try {
      const parsed = JSON.parse(localStorage.getItem(key) || '[]');
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveSet(key, setObj) {
    // Keep localStorage bounded to latest 500 IDs
    const trimmed = Array.from(setObj).slice(-500);
    localStorage.setItem(key, JSON.stringify(trimmed));
  }

  function applyPreferences() {
    document.documentElement.setAttribute('data-theme', state.theme);
    document.documentElement.setAttribute('data-font', state.font);
    els.themeBtn.textContent = state.theme === 'dark' ? 'Light' : 'Dark';
    els.fontBtn.textContent =
      state.font === 'sm' ? 'Aa-' : state.font === 'lg' ? 'Aa+' : 'Aa';
    els.hideReadBtn.classList.toggle('active', state.hideRead);
    els.hideReadBtn.textContent = state.hideRead ? 'Unread only' : 'All items';
  }

  function formatRelativeTime(isoString) {
    if (!isoString) return '';
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return '';
    const diffMs = Date.now() - date.getTime();
    const diffMins = Math.max(1, Math.round(diffMs / 60000));
    if (diffMins < 60) return `${diffMins}m ago`;
    const diffHours = Math.round(diffMins / 60);
    if (diffHours < 24) return `${diffHours}h ago`;
    const diffDays = Math.round(diffHours / 24);
    return `${diffDays}d ago`;
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function filterArticles() {
    const q = state.searchQuery.trim().toLowerCase();
    return state.articles.filter((article) => {
      if (state.hideRead && state.readIds.has(article.id) && state.activeTab !== 'saved') {
        return false;
      }

      if (state.activeTab === 'quick' && article.tier !== 'quick') return false;
      if (state.activeTab === 'deep' && article.tier !== 'deep') return false;
      if (state.activeTab === 'saved' && !state.savedIds.has(article.id)) return false;
      if (['cyber', 'ai', 'tech'].includes(state.activeTab) && article.category !== state.activeTab) {
        return false;
      }

      if (q) {
        const haystack = [
          article.title,
          article.source_name,
          article.overview,
          article.details,
          article.conclusion,
          ...(article.metrics || [])
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }

      return true;
    });
  }

  function renderCard(article) {
    const isRead = state.readIds.has(article.id);
    const isSaved = state.savedIds.has(article.id);
    const catLabel =
      article.category === 'cyber' ? 'Cyber' : article.category === 'ai' ? 'AI' : 'Tech';

    const metricsHtml = (article.metrics || []).length
      ? `<div class="metrics-strip">${article.metrics
          .map((m) => `<span class="metric-pill">${escapeHtml(m)}</span>`)
          .join('')}</div>`
      : '';

    const imagesHtml = (article.images || []).length
      ? `<div class="card-images">${article.images
          .map(
            (img) => `
            <figure class="card-figure">
              <img src="${escapeHtml(img.url)}" alt="${escapeHtml(img.caption || article.title)}" loading="lazy" referrerpolicy="no-referrer" />
              ${img.caption ? `<figcaption>${escapeHtml(img.caption)}</figcaption>` : ''}
            </figure>`
          )
          .join('')}</div>`
      : '';

    const deepBadge =
      article.tier === 'deep'
        ? `<span class="badge badge-deep">Deep Dive · ${article.original_read_mins || 5}m orig</span>`
        : '';

    return `
      <article class="card ${isRead ? 'is-read' : ''}" data-id="${escapeHtml(article.id)}">
        <div class="card-meta">
          <span class="badge badge-${escapeHtml(article.category)}">${catLabel}</span>
          ${deepBadge}
          <span>${escapeHtml(article.source_name)}</span>
          <span>·</span>
          <span>${formatRelativeTime(article.published_at)}</span>
        </div>

        <h2 class="card-title">
          <a href="${escapeHtml(article.url)}" target="_blank" rel="noopener noreferrer">
            ${escapeHtml(article.title)}
          </a>
        </h2>

        ${metricsHtml}

        <div class="ieee-block">
          <p><span class="ieee-label">Overview:</span>${escapeHtml(article.overview)}</p>
          <p><span class="ieee-label">Details:</span>${escapeHtml(article.details)}</p>
          <p><span class="ieee-label">Conclusion:</span>${escapeHtml(article.conclusion)}</p>
        </div>

        ${imagesHtml}

        <div class="card-actions">
          <div class="action-group">
            <button type="button" class="action-btn js-toggle-read ${isRead ? 'active' : ''}" data-id="${escapeHtml(article.id)}">
              ${isRead ? 'Read ✓' : 'Mark read'}
            </button>
            <button type="button" class="action-btn js-toggle-save ${isSaved ? 'active' : ''}" data-id="${escapeHtml(article.id)}">
              ${isSaved ? 'Saved ★' : 'Save'}
            </button>
          </div>
          <a class="source-link" href="${escapeHtml(article.url)}" target="_blank" rel="noopener noreferrer">
            Original →
          </a>
        </div>
      </article>
    `;
  }

  function render() {
    const items = filterArticles();
    els.countLabel.textContent = `${items.length} brief${items.length === 1 ? '' : 's'}`;

    if (!items.length) {
      els.feed.innerHTML = `<div class="empty-state">No briefs match this view yet. Try switching tabs or showing read items.</div>`;
      return;
    }

    const htmlParts = [];
    let insertedDeepDivider = false;

    items.forEach((article, idx) => {
      if (state.activeTab === 'top') {
        if (idx === 0 && article.tier === 'quick') {
          htmlParts.push(`<div class="section-divider">Quick News &amp; Sector Progress</div>`);
        }
        if (article.tier === 'deep' && !insertedDeepDivider) {
          insertedDeepDivider = true;
          htmlParts.push(`<div class="section-divider">Deep Dives &amp; Technical Reports (Summarised)</div>`);
        }
      }
      htmlParts.push(renderCard(article));
    });

    els.feed.innerHTML = htmlParts.join('');
  }

  async function loadFeed() {
    try {
      const res = await fetch(`data/articles.json?ts=${Date.now()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = await res.json();
      state.articles = Array.isArray(payload.articles) ? payload.articles : [];
      state.updatedAt = payload.updated_at;
      els.updatedLabel.textContent = state.updatedAt
        ? `Updated ${formatRelativeTime(state.updatedAt)}`
        : 'Feed loaded';
      render();
    } catch (err) {
      els.updatedLabel.textContent = 'Offline or feed unavailable';
      els.feed.innerHTML = `<div class="empty-state">Could not load articles.json (${escapeHtml(err.message)}).</div>`;
    }
  }

  // Event listeners
  els.tabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeTab = btn.dataset.tab;
      els.tabs.forEach((t) => {
        const active = t === btn;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', String(active));
      });
      render();
    });
  });

  els.searchInput.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    render();
  });

  els.themeBtn.addEventListener('click', () => {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem(STORAGE_KEYS.theme, state.theme);
    applyPreferences();
  });

  els.fontBtn.addEventListener('click', () => {
    const order = ['sm', 'md', 'lg'];
    state.font = order[(order.indexOf(state.font) + 1) % order.length];
    localStorage.setItem(STORAGE_KEYS.font, state.font);
    applyPreferences();
  });

  els.hideReadBtn.addEventListener('click', () => {
    state.hideRead = !state.hideRead;
    localStorage.setItem(STORAGE_KEYS.hideRead, String(state.hideRead));
    applyPreferences();
    render();
  });

  els.feed.addEventListener('click', (e) => {
    const readBtn = e.target.closest('.js-toggle-read');
    if (readBtn) {
      const id = readBtn.dataset.id;
      if (state.readIds.has(id)) state.readIds.delete(id);
      else state.readIds.add(id);
      saveSet(STORAGE_KEYS.read, state.readIds);
      render();
      return;
    }

    const saveBtn = e.target.closest('.js-toggle-save');
    if (saveBtn) {
      const id = saveBtn.dataset.id;
      if (state.savedIds.has(id)) state.savedIds.delete(id);
      else state.savedIds.add(id);
      saveSet(STORAGE_KEYS.saved, state.savedIds);
      render();
    }
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }

  applyPreferences();
  loadFeed();
})();
