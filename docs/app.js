(() => {
  const STORAGE_KEYS = {
    read: 'briefwire_read_ids',
    saved: 'briefwire_saved_ids',
    theme: 'briefwire_theme',
    font: 'briefwire_font',
    hideRead: 'briefwire_hide_read'
  };

  function resolveInitialTheme() {
    const stored = localStorage.getItem(STORAGE_KEYS.theme);
    if (stored === 'light' || stored === 'paper') return 'paper';
    return 'dark';
  }

  const state = {
    articles: [],
    updatedAt: null,
    activeTab: 'top',
    searchQuery: '',
    readIds: new Set(loadStoredArray(STORAGE_KEYS.read)),
    savedIds: new Set(loadStoredArray(STORAGE_KEYS.saved)),
    hideRead: localStorage.getItem(STORAGE_KEYS.hideRead) === 'true',
    theme: resolveInitialTheme(),
    font: localStorage.getItem(STORAGE_KEYS.font) || 'md'
  };

  const els = {
    topbar: document.getElementById('topbar'),
    feed: document.getElementById('feed-container'),
    toast: document.getElementById('toast'),
    updatedLabel: document.getElementById('updated-label'),
    countLabel: document.getElementById('count-label'),
    searchInput: document.getElementById('search-input'),
    themeBtn: document.getElementById('theme-btn'),
    fontBtn: document.getElementById('font-btn'),
    hideReadBtn: document.getElementById('hide-read-btn'),
    themeColorMeta: document.querySelector('meta[name="theme-color"]'),
    tabs: Array.from(document.querySelectorAll('.tab'))
  };

  let toastTimer = null;

  function showToast(message) {
    if (!els.toast) return;
    els.toast.textContent = message;
    els.toast.classList.add('is-visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      els.toast.classList.remove('is-visible');
    }, 1250);
  }

  function loadStoredArray(key) {
    try {
      const parsed = JSON.parse(localStorage.getItem(key) || '[]');
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveSet(key, setObj) {
    const trimmed = Array.from(setObj).slice(-500);
    localStorage.setItem(key, JSON.stringify(trimmed));
  }

  function applyPreferences() {
    document.documentElement.setAttribute('data-theme', state.theme);
    document.documentElement.setAttribute('data-font', state.font);
    els.themeBtn.textContent = state.theme === 'dark' ? 'Paper' : 'Dark';
    if (els.themeColorMeta) {
      els.themeColorMeta.setAttribute(
        'content',
        state.theme === 'paper' ? '#f3ead3' : '#0b0f17'
      );
    }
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

  function cvssSeverityFromScore(score) {
    if (score >= 9.0) return 'Critical';
    if (score >= 7.0) return 'High';
    if (score >= 4.0) return 'Medium';
    return 'Low';
  }

  function isNoisyVersionMetric(str) {
    const s = String(str || '').trim();
    if (!s) return true;
    if (/^v?\d+(?:\.\d+){1,4}(?:-[a-z0-9.]+)?$/i.test(s)) return true;
    if (/^(?:version|ver\.?|build|release|update|patch)\s+v?\d+/i.test(s)) return true;
    if (/^CVSS/i.test(s)) return true;
    return false;
  }

  function resolveCvssAndMetrics(article) {
    let cvss = article.cvss && typeof article.cvss.score === 'number' ? article.cvss : null;
    const rawMetrics = Array.isArray(article.metrics) ? article.metrics : [];

    // Back-compat: lift CVSS from legacy cached metrics into the dedicated side badge
    if (!cvss) {
      for (const item of rawMetrics) {
        const match = String(item).match(/CVSS(?:\s+v?[234](?:\.\d)?)?(?:\s+score)?\s*:?\s*(\d{1,2}(?:\.\d)?)/i);
        if (match) {
          const val = parseFloat(match[1]);
          if (val >= 0.1 && val <= 10.0) {
            cvss = { score: val, severity: cvssSeverityFromScore(val) };
            break;
          }
        }
      }
    }

    const cleanMetrics = rawMetrics.filter((m) => !isNoisyVersionMetric(m));
    return { cvss, cleanMetrics };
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
        const { cvss, cleanMetrics } = resolveCvssAndMetrics(article);
        const haystack = [
          article.title,
          article.source_name,
          article.overview,
          article.details,
          article.conclusion,
          cvss ? `cvss ${cvss.score} ${cvss.severity}` : '',
          ...cleanMetrics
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

    const { cvss, cleanMetrics } = resolveCvssAndMetrics(article);

    const pillsHtml = cleanMetrics.length
      ? `<div class="metrics-strip">${cleanMetrics
          .map((m) => `<span class="metric-pill">${escapeHtml(m)}</span>`)
          .join('')}</div>`
      : '';

    let cvssHtml = '';
    if (cvss && typeof cvss.score === 'number') {
      const sev = cvss.severity || cvssSeverityFromScore(cvss.score);
      const sevClass = `cvss-${sev.toLowerCase()}`;
      const scoreStr = Number(cvss.score).toFixed(1);
      cvssHtml = `<span class="cvss-badge ${sevClass}" title="Common Vulnerability Scoring System base score">CVSS ${escapeHtml(scoreStr)} · ${escapeHtml(sev.toUpperCase())}</span>`;
    }

    const metricsRowHtml =
      pillsHtml || cvssHtml
        ? `<div class="metrics-row">${pillsHtml}${cvssHtml}</div>`
        : '';

    const leadImages = (article.images || []).slice(0, 1);
    const imagesHtml = leadImages.length
      ? `<div class="card-images">${leadImages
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

        ${metricsRowHtml}

        <div class="ieee-block" title="Double-tap to toggle read status">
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

  function toggleReadState(id, cardElem, announce = false) {
    const nowRead = !state.readIds.has(id);
    if (nowRead) state.readIds.add(id);
    else state.readIds.delete(id);
    saveSet(STORAGE_KEYS.read, state.readIds);

    if (announce) {
      showToast(nowRead ? 'Marked as read ✓' : 'Marked as unread');
    }

    // Update in place when not hiding read items so scroll stays rock-solid
    if (cardElem && !(state.hideRead && nowRead && state.activeTab !== 'saved')) {
      cardElem.classList.toggle('is-read', nowRead);
      cardElem.classList.add('tap-pulse');
      setTimeout(() => cardElem.classList.remove('tap-pulse'), 180);
      const btn = cardElem.querySelector('.js-toggle-read');
      if (btn) {
        btn.classList.toggle('active', nowRead);
        btn.textContent = nowRead ? 'Read ✓' : 'Mark read';
      }
      return;
    }
    render();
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

  // Twitter/X-style folding top bar on scroll
  function setupFoldingTopbar() {
    if (!els.topbar) return;
    let lastScrollY = window.scrollY;
    let ticking = false;

    const updateTopbar = () => {
      const currentY = Math.max(0, window.scrollY);
      const delta = currentY - lastScrollY;
      const searchFocused = document.activeElement === els.searchInput;

      if (currentY <= 40 || searchFocused) {
        els.topbar.classList.remove('is-hidden');
      } else if (delta > 10 && currentY > 80) {
        els.topbar.classList.add('is-hidden');
      } else if (delta < -10) {
        els.topbar.classList.remove('is-hidden');
      }

      lastScrollY = currentY;
      ticking = false;
    };

    window.addEventListener(
      'scroll',
      () => {
        if (!ticking) {
          window.requestAnimationFrame(updateTopbar);
          ticking = true;
        }
      },
      { passive: true }
    );
  }

  // Reliable double-tap on main card body to toggle read state (iOS & desktop friendly)
  function setupDoubleTapRead() {
    let downX = 0;
    let downY = 0;
    let lastTapTime = 0;
    let lastTapCardId = null;

    els.feed.addEventListener(
      'pointerdown',
      (e) => {
        downX = e.clientX;
        downY = e.clientY;
      },
      { passive: true }
    );

    els.feed.addEventListener('pointerup', (e) => {
      // Ignore drags/scroll swipes and non-primary mouse buttons
      if (e.button && e.button !== 0) return;
      if (Math.hypot(e.clientX - downX, e.clientY - downY) > 18) return;

      // Ignore interactive elements so links and buttons work normally
      if (e.target.closest('a, button, input, img, figcaption, .card-actions')) return;

      const card = e.target.closest('.card');
      if (!card) return;

      const id = card.dataset.id;
      const now = Date.now();
      if (lastTapCardId === id && now - lastTapTime <= 340) {
        lastTapTime = 0;
        lastTapCardId = null;
        // Clear accidental text selection caused by rapid double-tap on desktop
        if (window.getSelection) {
          window.getSelection().removeAllRanges();
        }
        toggleReadState(id, card, true);
      } else {
        lastTapTime = now;
        lastTapCardId = id;
      }
    });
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
      if (els.topbar) els.topbar.classList.remove('is-hidden');
      window.scrollTo({ top: 0, behavior: 'smooth' });
      render();
    });
  });

  els.searchInput.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    render();
  });

  els.searchInput.addEventListener('focus', () => {
    if (els.topbar) els.topbar.classList.remove('is-hidden');
  });

  els.themeBtn.addEventListener('click', () => {
    state.theme = state.theme === 'dark' ? 'paper' : 'dark';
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
      const card = readBtn.closest('.card');
      toggleReadState(readBtn.dataset.id, card, false);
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
  setupFoldingTopbar();
  setupDoubleTapRead();
  loadFeed();
})();
