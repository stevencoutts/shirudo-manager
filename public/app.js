const usernameInput = document.querySelector('#username');
const passwordInput = document.querySelector('#password');
const unlock = document.querySelector('#unlock');
const login = document.querySelector('#login');
const loginError = document.querySelector('#login-error');
const board = document.querySelector('#board');
const viewMenu = document.querySelector('#view-menu');
const sessionSlot = document.querySelector('#session');
let sessionRole = '';
let quietUnauthorized = false;

viewMenu.addEventListener('click', (event) => {
  const button = event.target.closest('[data-view]');
  if (!button || button.hidden) return;
  showView(button.dataset.view);
});

unlock.addEventListener('click', () => submitLogin());
usernameInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') submitLogin();
});
passwordInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') submitLogin();
});
if (sessionStorage.getItem('shirudoManagerToken')) {
  quietUnauthorized = true;
  openBoard();
}

function sessionToken() {
  return sessionStorage.getItem('shirudoManagerToken') || '';
}

function canOperate() {
  return sessionRole === 'operator' || sessionRole === 'admin';
}

function authHeaders() {
  return { Authorization: `Bearer ${sessionToken()}` };
}

function clearHeader() {
  document.body.classList.remove('signed-in');
  viewMenu.hidden = true;
  viewMenu.querySelector('[data-view="users"]').hidden = true;
  viewMenu.querySelector('[data-view="settings"]').hidden = true;
  for (const button of viewMenu.querySelectorAll('[data-view]')) button.removeAttribute('aria-current');
  sessionSlot.hidden = true;
  sessionSlot.replaceChildren();
}

function showView(name) {
  const usersItem = viewMenu.querySelector('[data-view="users"]');
  const settingsItem = viewMenu.querySelector('[data-view="settings"]');
  if (name === 'users' && usersItem.hidden) name = 'hosts';
  if (name === 'settings' && settingsItem.hidden) name = 'hosts';
  const hosts = document.querySelector('#hosts-view');
  const users = document.querySelector('#users-view');
  const settings = document.querySelector('#settings-view');
  if (hosts) hosts.hidden = name !== 'hosts';
  if (users) users.hidden = name !== 'users';
  if (settings) settings.hidden = name !== 'settings';
  for (const button of viewMenu.querySelectorAll('[data-view]')) {
    if (button.hidden) continue;
    if (button.dataset.view === name) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
}

function mountSession(me) {
  document.body.classList.add('signed-in');
  viewMenu.hidden = false;
  viewMenu.querySelector('[data-view="users"]').hidden = me.role !== 'admin';
  viewMenu.querySelector('[data-view="settings"]').hidden = me.role !== 'admin';
  sessionSlot.hidden = false;
  sessionSlot.replaceChildren();
  const who = document.createElement('p');
  who.className = 'who';
  who.textContent = `${me.username} · ${me.role}`;
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = 'Sign out';
  button.addEventListener('click', () => signOut());
  sessionSlot.append(who, button);
  showView('hosts');
}

function forceLogin(message) {
  sessionStorage.removeItem('shirudoManagerToken');
  sessionRole = '';
  passwordInput.value = '';
  clearHeader();
  login.hidden = false;
  board.hidden = true;
  if (message) {
    loginError.hidden = false;
    loginError.textContent = message;
  } else {
    loginError.hidden = true;
    loginError.textContent = '';
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...authHeaders(), ...(options.headers || {}) }
  });
  const text = await response.text();
  let body = {};
  if (text) body = JSON.parse(text);
  if (response.status === 401) {
    const quiet = quietUnauthorized;
    quietUnauthorized = false;
    forceLogin(quiet ? '' : (body.error || 'unauthorized'));
    throw new Error(body.error || 'unauthorized');
  }
  if (!response.ok) throw new Error(body.error || `request failed (${response.status})`);
  return body;
}

async function submitLogin() {
  loginError.hidden = true;
  quietUnauthorized = false;
  unlock.disabled = true;
  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: usernameInput.value.trim(),
        password: passwordInput.value
      })
    });
    const text = await response.text();
    const body = text ? JSON.parse(text) : {};
    if (!response.ok || !body.token) throw new Error(body.error || 'unauthorized');
    sessionStorage.setItem('shirudoManagerToken', body.token);
    passwordInput.value = '';
    await openBoard();
  } catch (err) {
    forceLogin(err.message);
  } finally {
    unlock.disabled = false;
  }
}

async function signOut() {
  const token = sessionToken();
  sessionStorage.removeItem('shirudoManagerToken');
  if (token) {
    await fetch('/api/logout', {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` }
    }).catch(() => {});
  }
  forceLogin('');
}

function verdictClass(status) {
  if (status === 'ok') return 'ok';
  if (status === 'degraded' || status === 'reboot-pending' || status === 'init-pending') return 'warn';
  return 'bad';
}

const ICONS = {
  shield: '<path d="M12 3 5 6v6c0 4 2.8 6.6 7 8 4.2-1.4 7-4 7-8V6l-7-3z"/><path d="m9 12 2 2 4-4"/>',
  server: '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h.01M8 17h.01"/>',
  check: '<circle cx="12" cy="12" r="8"/><path d="m8.5 12.2 2.3 2.3 4.7-5"/>',
  alert: '<path d="M12 4.5 20 19H4L12 4.5z"/><path d="M12 10v4M12 16.5h.01"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.1.1l1.4-1.4a5 5 0 0 0-7.1-7.1L10.2 5"/><path d="M14 11a5 5 0 0 0-7.1-.1L5.5 12.3a5 5 0 0 0 7.1 7.1L13.8 19"/>',
  key: '<circle cx="8" cy="15" r="3.2"/><path d="M11 15h9l-2 2 2 2"/>',
  chain: '<path d="M9 15H7a4 4 0 0 1 0-8h4a4 4 0 0 1 3.5 2"/><path d="M15 9h2a4 4 0 0 1 0 8h-4a4 4 0 0 1-3.5-2"/>',
  layers: '<path d="m12 4 8 4-8 4-8-4 8-4z"/><path d="m4 12 8 4 8-4"/><path d="m4 16 8 4 8-4"/>',
  cpu: '<rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M9 3v3M12 3v3M15 3v3M9 18v3M12 18v3M15 18v3M3 9h3M3 12h3M3 15h3M18 9h3M18 12h3M18 15h3"/>',
  sliders: '<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="2.2"/><circle cx="15" cy="17" r="2.2"/>',
  radio: '<path d="M5 12a7 7 0 0 1 14 0"/><path d="M8 12a4 4 0 0 1 8 0"/><circle cx="12" cy="16" r="1.2" fill="currentColor" stroke="none"/>',
  activity: '<path d="M3 12h4l2.5-6 4 12L16 12h5"/>',
  upload: '<path d="M12 16V5M8 9l4-4 4 4"/><path d="M5 19h14"/>',
  code: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13 6l-2 12"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.2-5.5"/><path d="M20 4v5h-5"/>',
  unload: '<path d="M9 6H5v12h4"/><path d="M10 12h9M15 8l4 4-4 4"/>',
  file: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/>'
};

const CONDITION_ICONS = {
  LsmAttached: 'link',
  KeyringSealed: 'key',
  ChainIntact: 'chain',
  UpatchesMeasured: 'layers',
  TpmMeasured: 'cpu',
  ConfigActive: 'sliders',
  XdpCovered: 'radio'
};

function svg(name) {
  const span = document.createElement('span');
  span.className = 'icon';
  span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.shield}</svg>`;
  return span;
}

function glyph(name) {
  const holder = svg(name);
  holder.className = 'glyph';
  return holder;
}

function kicker(text) {
  const label = document.createElement('p');
  label.className = 'kicker';
  label.textContent = text;
  return label;
}

function fold(title) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'fold-toggle';
  const mark = document.createElement('span');
  mark.className = 'chev';
  mark.textContent = '▾';
  const label = document.createElement('span');
  label.textContent = title;
  button.append(mark, label);
  const body = document.createElement('div');
  body.className = 'fold';
  button.setAttribute('aria-expanded', 'true');
  button.addEventListener('click', () => {
    body.hidden = !body.hidden;
    const open = !body.hidden;
    button.setAttribute('aria-expanded', String(open));
    mark.textContent = open ? '▾' : '▸';
  });
  return { button, body };
}

function buttonWithIcon(label, iconName, className) {
  const button = document.createElement('button');
  button.type = 'button';
  if (className) button.className = className;
  button.append(svg(iconName), document.createTextNode(label));
  return button;
}

function stat(iconName, label, value, asButton) {
  const item = document.createElement(asButton ? 'button' : 'div');
  if (asButton) item.type = 'button';
  item.className = 'stat';
  const caption = document.createElement('span');
  caption.textContent = label;
  const number = document.createElement('strong');
  number.textContent = value;
  item.append(svg(iconName), caption, number);
  return item;
}

function toneClass(value) {
  const tone = String(value || '').toLowerCase();
  if (tone === 'ok' || tone === 'warn' || tone === 'alert') return tone;
  return '';
}

async function openBoard() {
  loginError.hidden = true;
  try {
    const me = await api('/api/me');
    quietUnauthorized = false;
    sessionRole = me.role;
    login.hidden = true;
    board.hidden = false;
    const hostsView = document.createElement('div');
    hostsView.id = 'hosts-view';
    board.replaceChildren(hostsView);
    if (me.role === 'admin') {
      const usersView = document.createElement('div');
      usersView.id = 'users-view';
      usersView.hidden = true;
      usersView.append(usersCard());
      board.append(usersView);
      const settingsView = document.createElement('div');
      settingsView.id = 'settings-view';
      settingsView.hidden = true;
      settingsView.append(settingsCard());
      board.append(settingsView);
    }
    mountSession(me);
    if (me.role === 'admin') {
      await renderUsers();
      await renderSettings();
    }
    await renderHostList();
  } catch (err) {
    if (!sessionStorage.getItem('shirudoManagerToken')) return;
    clearHeader();
    login.hidden = false;
    board.hidden = true;
    loginError.hidden = false;
    loginError.textContent = err.message;
  }
}

let hostsRenderToken = 0;

async function renderHostList() {
  const token = ++hostsRenderToken;
  const hostsView = document.querySelector('#hosts-view');
  if (!hostsView) return;
  let list = hostsView.querySelector('#host-list');
  if (!list) {
    hostsView.replaceChildren(cvePanel());
    list = document.createElement('div');
    list.id = 'host-list';
    hostsView.append(list);
    renderCves(false);
  }
  const data = await api('/api/hosts');
  if (token !== hostsRenderToken) return;
  list.replaceChildren();
  for (const target of data.targets) {
    if (token !== hostsRenderToken) return;
    const card = document.createElement('article');
    card.className = 'card';
    card.dataset.host = target.name;
    list.append(card);
    await renderHost(card, target.name);
  }
}

let cveBusy = false;

function cvePanel() {
  const panel = document.createElement('section');
  panel.className = 'panel cve-panel';
  panel.id = 'cve-panel';
  const cveFold = fold('CVEs');
  closeFold(cveFold.button, cveFold.body);
  const label = cveFold.button.querySelector('span:not(.chev)');
  label.className = 'cve-titles';
  label.replaceChildren();
  const heading = document.createElement('span');
  heading.className = 'cve-title';
  heading.textContent = 'CVEs';
  label.append(kicker('Upatch'), heading);
  const toolbar = document.createElement('div');
  toolbar.className = 'cve-toolbar';
  const refresh = buttonWithIcon('Refresh', 'refresh');
  refresh.classList.add('cve-refresh');
  refresh.addEventListener('click', () => renderCves(true));
  toolbar.append(refresh);
  const list = document.createElement('div');
  list.className = 'cve-list';
  const status = document.createElement('p');
  status.className = 'cve-status';
  status.hidden = true;
  const error = document.createElement('p');
  error.className = 'error cve-error';
  error.hidden = true;
  const source = document.createElement('p');
  source.className = 'muted';
  source.textContent = 'The list comes from upatch.dev and stevencoutts/shirudo-upatches.';
  cveFold.body.append(source, toolbar, list, cveDetail(), status, error);
  panel.append(cveFold.button, cveFold.body);
  return panel;
}

function cveDetail() {
  const detail = document.createElement('div');
  detail.className = 'cve-detail';
  detail.hidden = true;
  const description = document.createElement('p');
  description.className = 'cve-description';
  detail.append(description);
  if (canOperate()) detail.append(cveAction());
  return detail;
}

function cveAction() {
  const action = document.createElement('div');
  action.className = 'cve-action';
  const label = document.createElement('label');
  label.append(document.createTextNode('Host'));
  const select = document.createElement('select');
  select.className = 'cve-host';
  label.append(select);
  const go = buttonWithIcon('Build and load', 'upload', 'primary');
  go.addEventListener('click', () => applyCve(go));
  action.append(label, go);
  return action;
}

function boardHostNames() {
  return [...document.querySelectorAll('#host-list [data-host]')]
    .map((card) => card.dataset.host)
    .filter(Boolean);
}

function cveRowTitle(item) {
  const slug = String(item.id || '').trim().toLowerCase();
  if (item.source === 'shirudo-upatches') {
    if (slug) return slug;
    const sentence = String(item.title || '').replace(/`/g, '').replace(/\s+/g, ' ').trim().split(/(?<=[.!?])\s/)[0] || '';
    return sentence.length > 48 ? `${sentence.slice(0, 45).trim()}…` : sentence;
  }
  const title = String(item.title || '').replace(/\s+/g, ' ').trim();
  if (title && title.length <= 80) return title;
  return slug || title.slice(0, 80);
}

function cveRow(item) {
  const row = document.createElement('button');
  row.type = 'button';
  row.className = 'cve-row';
  row.dataset.id = item.id || '';
  row.setAttribute('aria-expanded', 'false');
  row.addEventListener('click', () => selectCve(item));
  const id = document.createElement('strong');
  id.textContent = item.id || '';
  const title = document.createElement('span');
  title.className = 'cve-row-title';
  title.textContent = cveRowTitle(item);
  const origin = document.createElement('span');
  origin.className = 'cve-origin';
  origin.textContent = item.source || '';
  row.append(id, title, origin);
  return row;
}

function showCveFeedback(kind, message) {
  const panel = document.querySelector('#cve-panel');
  if (!panel) return;
  const error = panel.querySelector('.cve-error');
  const status = panel.querySelector('.cve-status');
  if (kind === 'error') {
    status.hidden = true;
    status.textContent = '';
    error.hidden = false;
    error.textContent = message;
    return;
  }
  error.hidden = true;
  error.textContent = '';
  status.hidden = false;
  status.className = kind === 'pending' ? 'cve-status reading' : 'cve-status';
  status.textContent = message;
}

function selectCve(item) {
  const panel = document.querySelector('#cve-panel');
  const detail = panel?.querySelector('.cve-detail');
  if (!panel || !detail) return;
  if (!detail.hidden && detail.dataset.id === (item.id || '')) {
    detail.hidden = true;
    detail.dataset.id = '';
    for (const row of panel.querySelectorAll('.cve-row')) {
      row.classList.remove('is-selected');
      row.setAttribute('aria-expanded', 'false');
    }
    return;
  }
  placeCveDetail(panel, detail, item);
}

function placeCveDetail(panel, detail, item) {
  const id = item.id || '';
  const row = [...panel.querySelectorAll('.cve-row')].find((el) => el.dataset.id === id);
  if (row) row.after(detail);
  detail.hidden = false;
  detail.dataset.id = id;
  const text = (item.description || '').trim();
  detail.querySelector('.cve-description').textContent = text || 'No description';
  for (const el of panel.querySelectorAll('.cve-row')) {
    const on = id !== '' && el.dataset.id === id;
    el.classList.toggle('is-selected', on);
    el.setAttribute('aria-expanded', on ? 'true' : 'false');
  }
  const select = detail.querySelector('select');
  if (!select) return;
  select.replaceChildren();
  for (const name of boardHostNames()) {
    const option = document.createElement('option');
    option.value = name;
    option.textContent = name;
    select.append(option);
  }
  const error = panel.querySelector('.cve-error');
  if (!select.options.length && error && error.hidden) showCveFeedback('error', 'No host is on the board.');
}

async function applyCve(button) {
  const panel = document.querySelector('#cve-panel');
  const detail = panel.querySelector('.cve-detail');
  const id = detail?.dataset.id || '';
  const host = detail?.querySelector('select')?.value || '';
  if (!id || !host) {
    showCveFeedback('error', host ? 'Choose a CVE.' : 'No host is on the board.');
    return;
  }
  cveBusy = true;
  button.disabled = true;
  const refresh = panel.querySelector('.cve-refresh');
  if (refresh) refresh.disabled = true;
  showCveFeedback('pending', `Building ${id} and loading it on ${host}.`);
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(host)}/cve-load`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id })
    });
    showCveFeedback('ok', result.message || `Built and loaded ${id} on ${host}.`);
    const card = document.querySelector(`#host-list [data-host="${CSS.escape(host)}"]`);
    if (card) {
      await renderHost(card, host);
      if (result.report) showOutput(card, result.report);
    }
  } catch (err) {
    showCveFeedback('error', err.message || 'upatch source is unavailable');
  } finally {
    cveBusy = false;
    if (button.isConnected) button.disabled = false;
    if (refresh && refresh.isConnected) refresh.disabled = false;
  }
}

async function renderCves(refresh) {
  const panel = document.querySelector('#cve-panel');
  if (!panel) return;
  const list = panel.querySelector('.cve-list');
  const error = panel.querySelector('.cve-error');
  const button = panel.querySelector('.cve-refresh');
  const detail = panel.querySelector('.cve-detail');
  const selected = detail && !detail.hidden ? (detail.dataset.id || '') : '';
  if (detail && list.contains(detail)) list.after(detail);
  button.disabled = true;
  if (!list.childElementCount) {
    const reading = document.createElement('p');
    reading.className = 'reading';
    reading.textContent = 'Reading CVEs.';
    list.append(reading);
  }
  try {
    const data = await api(`/api/upatch-cves${refresh ? '?refresh=1' : ''}`);
    const problems = Array.isArray(data.errors) ? data.errors.map((entry) => entry && entry.error).filter(Boolean) : [];
    if (problems.length) {
      error.hidden = false;
      error.textContent = problems.join(' ');
    } else {
      error.hidden = true;
      error.textContent = '';
    }
    list.replaceChildren();
    const items = Array.isArray(data.items) ? data.items : [];
    if (!items.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = 'No CVEs.';
      list.append(empty);
    } else {
      for (const item of items) list.append(cveRow(item));
    }
    if (selected && detail) {
      const match = items.find((item) => item.id === selected);
      if (match) placeCveDetail(panel, detail, match);
      else {
        detail.hidden = true;
        detail.dataset.id = '';
      }
    }
  } catch (err) {
    const reading = list.querySelector('.reading');
    if (reading) reading.remove();
    const status = panel.querySelector('.cve-status');
    if (status) {
      status.hidden = true;
      status.textContent = '';
    }
    error.hidden = false;
    error.textContent = err.message || 'upatch feed is unavailable';
  } finally {
    if (button.isConnected) button.disabled = cveBusy;
  }
}

async function renderHost(card, name) {
  card.classList.add('panel');
  card.innerHTML = '';
  const reading = document.createElement('p');
  reading.className = 'reading';
  reading.textContent = `Reading ${name}…`;
  card.append(reading);
  let state;
  try {
    state = await api(`/api/hosts/${encodeURIComponent(name)}/state`);
  } catch (err) {
    card.innerHTML = '';
    const head = document.createElement('div');
    head.className = 'identity';
    const title = document.createElement('h2');
    title.textContent = name;
    head.append(glyph('server'), title);
    const error = document.createElement('p');
    error.className = 'error';
    error.textContent = err.message;
    const retry = buttonWithIcon('Retry', 'refresh');
    retry.addEventListener('click', () => renderHost(card, name));
    card.append(head, error, retry);
    return;
  }

  card.innerHTML = '';
  const head = document.createElement('div');
  head.className = 'host-head';
  const titleBlock = document.createElement('button');
  titleBlock.type = 'button';
  titleBlock.className = 'identity host-toggle';
  titleBlock.setAttribute('aria-expanded', 'false');
  const chev = document.createElement('span');
  chev.className = 'chev';
  chev.textContent = '▸';
  const titleWrap = document.createElement('div');
  const title = document.createElement('h2');
  title.textContent = state.name;
  const hostLine = document.createElement('p');
  hostLine.className = 'host-line';
  hostLine.textContent = state.host;
  titleWrap.append(title, hostLine);
  titleBlock.append(chev, glyph('server'), titleWrap);
  const loadedRow = document.createElement('div');
  loadedRow.className = 'host-loaded';
  const loadedCount = (state.upatches || []).filter((upatch) => upatch.loaded === true).length;
  if (loadedCount) {
    const chip = document.createElement('span');
    chip.className = 'upatch-chip loaded';
    chip.setAttribute('role', 'img');
    chip.setAttribute('aria-label', `${loadedCount} active upatch${loadedCount === 1 ? '' : 'es'}`);
    const label = document.createElement('span');
    label.textContent = String(loadedCount);
    chip.append(svg('shield'), label);
    loadedRow.append(chip);
  }
  loadedRow.addEventListener('click', (event) => event.stopPropagation());
  const verdict = document.createElement('p');
  const verdictTone = verdictClass(state.status);
  verdict.className = `verdict ${verdictTone}`;
  verdict.append(svg(verdictTone === 'ok' ? 'check' : 'alert'), document.createTextNode(state.status || 'no verdict'));
  head.append(titleBlock);
  if (loadedCount) head.append(loadedRow);
  head.append(verdict);
  const body = document.createElement('div');
  body.className = 'host-body';
  body.hidden = true;
  titleBlock.addEventListener('click', () => {
    body.hidden = !body.hidden;
    const open = !body.hidden;
    titleBlock.setAttribute('aria-expanded', String(open));
    chev.textContent = open ? '▾' : '▸';
    loadedRow.hidden = open;
  });
  card.append(head, body);

  const stats = document.createElement('div');
  stats.className = 'stats';
  const tamperDetail = document.createElement('div');
  tamperDetail.className = 'tamper-detail';
  tamperDetail.hidden = true;
  if (state.tamperTotal != null) {
    const tamper = stat('activity', 'Tamper this boot', String(state.tamperTotal), true);
    tamper.setAttribute('aria-expanded', 'false');
    tamper.addEventListener('click', () => {
      tamperDetail.hidden = !tamperDetail.hidden;
      tamper.setAttribute('aria-expanded', String(!tamperDetail.hidden));
    });
    fillTamperDetail(tamperDetail, state.tamperCounters);
    stats.append(tamper);
  }
  const upatchStat = stat('layers', 'Upatches', String((state.upatches || []).length), true);
  stats.append(upatchStat);
  body.append(stats, tamperDetail);

  const conditions = fold('Conditions');
  const grid = document.createElement('div');
  grid.className = 'cond-grid';
  for (const condition of state.conditions) {
    const item = document.createElement('article');
    const tone = toneClass(condition.status);
    item.className = `cond ${tone}`;
    const copy = document.createElement('div');
    const top = document.createElement('button');
    top.type = 'button';
    top.className = 'cond-top';
    top.setAttribute('aria-expanded', 'false');
    const nameEl = document.createElement('strong');
    nameEl.textContent = condition.type || '';
    const pill = document.createElement('span');
    pill.className = 'pill';
    pill.textContent = condition.status || '';
    top.append(nameEl, pill);
    const detail = document.createElement('p');
    detail.hidden = true;
    detail.textContent = condition.detail || '';
    top.addEventListener('click', () => {
      detail.hidden = !detail.hidden;
      top.setAttribute('aria-expanded', String(!detail.hidden));
    });
    copy.append(top, detail);
    item.append(glyph(CONDITION_ICONS[condition.type] || 'shield'), copy);
    grid.append(item);
  }
  conditions.body.append(grid);
  body.append(conditions.button, conditions.body);

  const upatches = fold('Upatches');
  upatchStat.addEventListener('click', () => upatches.button.click());
  const list = document.createElement('div');
  list.className = 'upatch-list';
  const unloadable = new Set(state.unloadable.map((item) => `${item.name}:${item.payload_sha256}`));
  if (!state.upatches.length) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.append(svg('layers'), document.createTextNode('No upatches loaded'));
    list.append(empty);
  }
  for (const upatch of state.upatches) {
    const row = document.createElement('div');
    row.className = upatch.loaded === true ? 'upatch loaded' : 'upatch';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const label = document.createElement('strong');
    label.textContent = upatch.name || '';
    const detail = document.createElement('p');
    const sha = document.createElement('span');
    sha.className = 'sha';
    sha.textContent = (upatch.payload_sha256 || '').slice(0, 16) || 'no payload';
    detail.append(document.createTextNode(`${upatch.loaded ? 'loaded' : 'not loaded'} · ${upatch.type || ''} · `), sha);
    meta.append(label, detail);
    row.append(glyph(upatch.type === 'load' ? 'upload' : 'layers'), meta);
    if (canOperate() && unloadable.has(`${upatch.name}:${upatch.payload_sha256}`)) {
      const button = buttonWithIcon('Unload', 'unload', 'warn');
      button.addEventListener('click', () => unload(card, name, upatch, button));
      row.append(button);
    }
    list.append(row);
  }
  upatches.body.append(list);
  body.append(upatches.button, upatches.body);

  if (canOperate()) {
    appendBuild(card, name, body);
    const loadFold = fold('Load');
    loadFold.body.hidden = true;
    loadFold.button.setAttribute('aria-expanded', 'false');
    loadFold.button.querySelector('.chev').textContent = '▸';
    const actions = document.createElement('div');
    actions.className = 'actions row';
    const file = document.createElement('input');
    file.type = 'file';
    file.accept = '.upatch,application/octet-stream';
    const load = buttonWithIcon('Load upatch', 'upload', 'primary');
    load.addEventListener('click', () => loadUpatch(card, name, file, load));
    const refresh = buttonWithIcon('Refresh', 'refresh');
    refresh.addEventListener('click', () => renderHost(card, name));
    actions.append(file, load, refresh);
    loadFold.body.append(actions);
    body.append(loadFold.button, loadFold.body);
  } else {
    const actions = document.createElement('div');
    actions.className = 'actions row';
    const refresh = buttonWithIcon('Refresh', 'refresh');
    refresh.addEventListener('click', () => renderHost(card, name));
    actions.append(refresh);
    body.append(actions);
  }

  const report = fold('Report');
  report.body.hidden = true;
  report.button.setAttribute('aria-expanded', 'false');
  report.button.querySelector('.chev').textContent = '▸';
  const output = document.createElement('pre');
  output.className = 'host-output';
  report.body.append(output);
  const reportWrap = document.createElement('div');
  reportWrap.className = 'report-fold';
  reportWrap.hidden = true;
  reportWrap.append(report.button, report.body);
  const error = document.createElement('pre');
  error.className = 'host-error';
  error.hidden = true;
  body.append(error, reportWrap);
}

function safeStem(filename) {
  const base = String(filename || '').split(/[/\\]/).pop();
  const stem = base.endsWith('.bpf.c') ? base.slice(0, -6) : base;
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(stem)) return '';
  return stem;
}

function bytesFromBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function setButtonText(button, label) {
  const text = [...button.childNodes].find((node) => node.nodeType === Node.TEXT_NODE);
  if (text) text.textContent = label;
}

function showBuildError(error, message) {
  error.hidden = false;
  error.textContent = message;
}

function clearBuildError(error) {
  error.hidden = true;
  error.textContent = '';
}

function appendBuild(card, hostName, parent) {
  const buildFold = fold('Build');
  buildFold.body.hidden = true;
  buildFold.button.setAttribute('aria-expanded', 'false');
  buildFold.button.querySelector('.chev').textContent = '▸';
  const shell = document.createElement('div');
  shell.className = 'build';
  const bar = document.createElement('div');
  bar.className = 'build-bar';
  const fileName = document.createElement('span');
  fileName.className = 'build-file';
  fileName.textContent = 'untitled.bpf.c';
  const choose = buttonWithIcon('Choose file', 'file');
  choose.classList.add('quiet');
  const file = document.createElement('input');
  file.type = 'file';
  file.accept = '.c,text/plain';
  file.hidden = true;
  choose.addEventListener('click', () => file.click());
  const source = document.createElement('textarea');
  source.id = `build-source-${hostName}`;
  source.rows = 12;
  source.spellcheck = false;
  source.placeholder = 'Paste a .bpf.c';
  source.setAttribute('aria-label', 'Upatch source');
  const foot = document.createElement('div');
  foot.className = 'build-foot';
  const nameLabel = document.createElement('label');
  nameLabel.textContent = 'Name';
  nameLabel.htmlFor = `build-name-${hostName}`;
  const nameInput = document.createElement('input');
  nameInput.id = `build-name-${hostName}`;
  nameInput.type = 'text';
  nameInput.autocomplete = 'off';
  nameInput.spellcheck = false;
  nameInput.placeholder = 'upatch name';
  const build = buttonWithIcon('Build', 'code', 'primary');
  const status = document.createElement('p');
  status.className = 'build-status';
  status.hidden = true;
  const error = document.createElement('pre');
  error.className = 'build-error';
  error.hidden = true;
  const result = document.createElement('div');
  result.className = 'build-result upatch';
  result.hidden = true;
  let chosenName = '';
  const paintFile = () => {
    const stem = nameInput.value.trim();
    fileName.textContent = chosenName || (stem ? `${stem}.bpf.c` : 'untitled.bpf.c');
  };
  nameInput.addEventListener('input', paintFile);
  file.addEventListener('change', async () => {
    const chosen = file.files && file.files[0];
    if (!chosen) return;
    if (chosen.size > 256 * 1024) {
      showBuildError(error, 'Source is too large.');
      file.value = '';
      return;
    }
    source.value = await chosen.text();
    chosenName = chosen.name;
    if (!nameInput.value.trim()) {
      const stem = safeStem(chosen.name);
      if (stem) nameInput.value = stem;
    }
    paintFile();
    clearBuildError(error);
  });
  build.addEventListener('click', () => buildUpatch(card, hostName, shell, source, nameInput, build, status, error, result));
  bar.append(fileName, choose, file);
  foot.append(nameLabel, nameInput, build);
  shell.append(bar, source, foot, status, error);
  const wrap = document.createElement('div');
  wrap.className = 'build-wrap';
  wrap.append(shell, result);
  buildFold.body.append(wrap);
  parent.append(buildFold.button, buildFold.body);
}

async function buildUpatch(card, hostName, shell, source, nameInput, button, status, error, resultBox) {
  const text = source.value;
  clearBuildError(error);
  if (!text.trim()) {
    showBuildError(error, 'Paste or choose a .bpf.c first.');
    return;
  }
  const upatchName = nameInput.value.trim();
  if (!upatchName) {
    showBuildError(error, 'Enter an upatch name.');
    return;
  }
  button.disabled = true;
  setButtonText(button, 'Building');
  shell.classList.add('is-building');
  status.hidden = false;
  status.textContent = 'Reading the kernel on this host, then signing on the operator.';
  resultBox.hidden = true;
  resultBox.replaceChildren();
  try {
    const payload = await api(`/api/hosts/${encodeURIComponent(hostName)}/build?name=${encodeURIComponent(upatchName)}`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain; charset=utf-8' },
      body: text
    });
    showBuilt(card, hostName, resultBox, error, payload);
  } catch (err) {
    showBuildError(error, err.message);
  } finally {
    button.disabled = false;
    setButtonText(button, 'Build');
    shell.classList.remove('is-building');
    status.hidden = true;
    status.textContent = '';
  }
}

function showBuilt(card, hostName, resultBox, error, payload) {
  const info = payload.info || {};
  resultBox.hidden = false;
  resultBox.replaceChildren();
  const meta = document.createElement('div');
  meta.className = 'meta';
  const name = document.createElement('strong');
  name.textContent = info.name || 'Signed';
  const detail = document.createElement('p');
  const digest = document.createElement('span');
  digest.className = 'sha';
  const full = info.payload_sha256 || '';
  digest.textContent = full.slice(0, 16) || 'signed';
  if (full) digest.title = full;
  detail.append(document.createTextNode('signed · '), digest);
  meta.append(name, detail);
  const bytes = bytesFromBase64(payload.upatchBase64);
  const load = buttonWithIcon('Load', 'upload', 'primary');
  load.addEventListener('click', () => loadBuilt(card, hostName, bytes, load, error));
  resultBox.append(glyph('shield'), meta, load);
}

async function loadBuilt(card, hostName, bytes, button, error) {
  button.disabled = true;
  setButtonText(button, 'Loading');
  clearBuildError(error);
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(hostName)}/load`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: bytes
    });
    await renderHost(card, hostName);
    showOutput(card, [result.report, result.stderr].filter(Boolean).join('\n'));
  } catch (err) {
    showBuildError(error, err.message);
    button.disabled = false;
    setButtonText(button, 'Load');
  }
}

async function loadUpatch(card, name, fileInput, button) {
  const file = fileInput.files && fileInput.files[0];
  if (!file) {
    showHostError(card, 'Choose a signed .upatch first.');
    return;
  }
  button.disabled = true;
  clearHostError(card);
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(name)}/load`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: await file.arrayBuffer()
    });
    await renderHost(card, name);
    showOutput(card, [result.report, result.stderr].filter(Boolean).join('\n'));
  } catch (err) {
    showHostError(card, err.message);
    button.disabled = false;
  }
}

async function unload(card, name, upatch, button) {
  button.disabled = true;
  clearHostError(card);
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(name)}/unload`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: upatch.name, payloadSha256: upatch.payload_sha256 })
    });
    await renderHost(card, name);
    showOutput(card, [result.report, result.stderr].filter(Boolean).join('\n'));
  } catch (err) {
    showHostError(card, err.message);
    button.disabled = false;
  }
}

function fillTamperDetail(box, counters) {
  const entries = Object.entries(counters || {}).filter(([, value]) => value > 0);
  entries.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (!entries.length) {
    const empty = document.createElement('p');
    empty.textContent = 'No counter is above zero this boot.';
    box.append(empty);
    return;
  }
  const list = document.createElement('ul');
  for (const [name, value] of entries) {
    const row = document.createElement('li');
    const label = document.createElement('span');
    label.textContent = name;
    const number = document.createElement('strong');
    number.textContent = String(value);
    row.append(label, number);
    list.append(row);
  }
  box.append(list);
}

function closeFold(button, body) {
  body.hidden = true;
  button.setAttribute('aria-expanded', 'false');
  button.querySelector('.chev').textContent = '▸';
}

function showHostError(card, message) {
  const error = card.querySelector('.host-error');
  if (!error) return;
  error.hidden = false;
  error.textContent = message;
}

function clearHostError(card) {
  const error = card.querySelector('.host-error');
  if (!error) return;
  error.hidden = true;
  error.textContent = '';
}

function showOutput(card, text) {
  const report = card.querySelector('.report-fold');
  const output = card.querySelector('.host-output');
  if (!report || !output) return;
  clearHostError(card);
  output.textContent = text || '';
  closeFold(report.querySelector('.fold-toggle'), report.querySelector('.fold'));
  report.hidden = !text;
}

function usersCard() {
  const card = document.createElement('article');
  card.className = 'card panel';
  card.id = 'users';
  const title = document.createElement('h2');
  title.textContent = 'Users';
  const list = document.createElement('div');
  list.className = 'upatch-list';
  list.id = 'user-list';
  const error = document.createElement('p');
  error.className = 'error';
  error.id = 'users-error';
  error.hidden = true;
  const add = fold('Add user');
  const name = document.createElement('input');
  name.type = 'text';
  name.autocomplete = 'off';
  name.spellcheck = false;
  name.placeholder = 'Username';
  const pass = document.createElement('input');
  pass.type = 'password';
  pass.autocomplete = 'new-password';
  pass.placeholder = 'Password';
  const role = document.createElement('select');
  for (const value of ['viewer', 'operator', 'admin']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    role.append(option);
  }
  role.value = 'viewer';
  const addButton = buttonWithIcon('Add user', 'key', 'primary');
  addButton.addEventListener('click', () => addUser(name, pass, role, addButton));
  const nameLabel = document.createElement('label');
  nameLabel.textContent = 'Username';
  const passLabel = document.createElement('label');
  passLabel.textContent = 'Password';
  const roleLabel = document.createElement('label');
  roleLabel.textContent = 'Role';
  add.body.append(nameLabel, name, passLabel, pass, roleLabel, role, addButton);
  card.append(kicker('Accounts'), title, list, error, add.button, add.body);
  return card;
}

function usersError(message) {
  const error = document.querySelector('#users-error');
  if (!error) return;
  if (!message) {
    error.hidden = true;
    error.textContent = '';
    return;
  }
  error.hidden = false;
  error.textContent = message;
}

async function renderUsers() {
  const list = document.querySelector('#user-list');
  if (!list) return;
  usersError('');
  try {
    const users = await api('/api/users');
    list.replaceChildren();
    if (!users.length) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = 'No users';
      list.append(empty);
      return;
    }
    for (const user of users) list.append(userRow(user));
  } catch (err) {
    usersError(err.message);
  }
}

function userRow(user) {
  const row = document.createElement('div');
  row.className = 'upatch';
  const meta = document.createElement('div');
  meta.className = 'meta';
  const label = document.createElement('strong');
  label.textContent = user.username;
  meta.append(label);
  if (user.disabled) {
    const note = document.createElement('p');
    note.textContent = 'disabled';
    meta.append(note);
  }
  const role = document.createElement('select');
  role.className = 'role';
  for (const value of ['viewer', 'operator', 'admin']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    role.append(option);
  }
  role.value = user.role;
  role.addEventListener('change', () => patchUser(user.username, { role: role.value }));
  const toggle = document.createElement('button');
  toggle.type = 'button';
  toggle.textContent = user.disabled ? 'Enable' : 'Disable';
  toggle.addEventListener('click', () => patchUser(user.username, { disabled: !user.disabled }));
  const remove = buttonWithIcon('Remove', 'unload', 'warn');
  remove.addEventListener('click', () => removeUser(user.username));
  row.append(meta, role, toggle, remove);
  return row;
}

async function patchUser(username, body) {
  usersError('');
  try {
    await api(`/api/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body)
    });
    await renderUsers();
  } catch (err) {
    usersError(err.message);
    await renderUsers();
  }
}

async function removeUser(username) {
  usersError('');
  try {
    await api(`/api/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
    await renderUsers();
  } catch (err) {
    usersError(err.message);
  }
}

async function addUser(name, pass, role, button) {
  usersError('');
  button.disabled = true;
  try {
    await api('/api/users', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: name.value.trim(),
        password: pass.value,
        role: role.value
      })
    });
    name.value = '';
    pass.value = '';
    role.value = 'viewer';
    await renderUsers();
  } catch (err) {
    usersError(err.message);
  } finally {
    button.disabled = false;
  }
}

function textField(labelText, value, field) {
  const wrap = document.createElement('div');
  const label = document.createElement('label');
  label.textContent = labelText;
  const input = document.createElement('input');
  input.type = 'text';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.dataset.field = field;
  input.value = value ?? '';
  wrap.append(label, input);
  return wrap;
}

function settingsHostRow(target = {}) {
  const row = document.createElement('div');
  row.className = 'settings-host';
  row.append(
    textField('Name', target.name, 'name'),
    textField('Host', target.host, 'host'),
    textField('User', target.user, 'user'),
    textField('Shirudo', target.shirudo, 'shirudo')
  );
  const remove = buttonWithIcon('Remove', 'unload', 'warn settings-remove');
  remove.addEventListener('click', () => row.remove());
  row.append(remove);
  return row;
}

function settingsCard() {
  const card = document.createElement('article');
  card.className = 'card panel';
  card.id = 'settings';
  const title = document.createElement('h2');
  title.textContent = 'Settings';
  const operator = document.createElement('div');
  operator.id = 'settings-operator';
  operator.className = 'settings-fields';
  const list = document.createElement('div');
  list.id = 'settings-hosts';
  const error = document.createElement('p');
  error.className = 'error';
  error.id = 'settings-error';
  error.hidden = true;
  const note = document.createElement('p');
  note.id = 'settings-note';
  note.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'row settings-actions';
  const add = buttonWithIcon('Add host', 'server');
  add.addEventListener('click', () => {
    settingsNote('');
    list.append(settingsHostRow());
  });
  const save = buttonWithIcon('Save', 'check', 'primary');
  save.addEventListener('click', () => saveSettings(save));
  actions.append(add, save);
  card.append(kicker('Lab'), title, kicker('Operator'), operator, kicker('Hosts'), list, actions, error, note);
  return card;
}

function settingsError(message) {
  const error = document.querySelector('#settings-error');
  if (!error) return;
  if (!message) {
    error.hidden = true;
    error.textContent = '';
    return;
  }
  error.hidden = false;
  error.textContent = message;
}

function settingsNote(message) {
  const note = document.querySelector('#settings-note');
  if (!note) return;
  if (!message) {
    note.hidden = true;
    note.textContent = '';
    return;
  }
  note.hidden = false;
  note.textContent = message;
}

function fieldValue(scope, field) {
  return scope.querySelector(`[data-field="${field}"]`).value.trim();
}

function collectSettings() {
  const operator = document.querySelector('#settings-operator');
  const list = document.querySelector('#settings-hosts');
  return {
    operator: {
      host: fieldValue(operator, 'host'),
      user: fieldValue(operator, 'user'),
      shirudo: fieldValue(operator, 'shirudo'),
      keysDir: fieldValue(operator, 'keysDir'),
      genVmlinuxH: fieldValue(operator, 'genVmlinuxH')
    },
    targets: [...list.querySelectorAll(':scope > .settings-host')].map((row) => ({
      name: fieldValue(row, 'name'),
      host: fieldValue(row, 'host'),
      user: fieldValue(row, 'user'),
      shirudo: fieldValue(row, 'shirudo')
    }))
  };
}

async function renderSettings() {
  const operator = document.querySelector('#settings-operator');
  const list = document.querySelector('#settings-hosts');
  if (!operator || !list) return;
  settingsError('');
  settingsNote('');
  try {
    const data = await api('/api/settings');
    operator.replaceChildren(
      textField('Host', data.operator.host, 'host'),
      textField('User', data.operator.user, 'user'),
      textField('Shirudo', data.operator.shirudo, 'shirudo'),
      textField('Keys directory', data.operator.keysDir, 'keysDir'),
      textField('gen-vmlinux-h', data.operator.genVmlinuxH, 'genVmlinuxH')
    );
    list.replaceChildren(...data.targets.map((target) => settingsHostRow(target)));
  } catch (err) {
    settingsError(err.message);
  }
}

async function saveSettings(button) {
  settingsError('');
  settingsNote('');
  button.disabled = true;
  try {
    await api('/api/settings', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(collectSettings())
    });
    await renderSettings();
    settingsNote('Saved');
    await renderHostList();
  } catch (err) {
    settingsError(err.message);
  } finally {
    button.disabled = false;
  }
}
