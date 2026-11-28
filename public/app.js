const tokenInput = document.querySelector('#token');
const login = document.querySelector('#login');
const loginError = document.querySelector('#login-error');
const board = document.querySelector('#board');
const saved = sessionStorage.getItem('shirudoManagerToken') || '';
tokenInput.value = saved;

document.querySelector('#unlock').addEventListener('click', () => openBoard());
tokenInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') openBoard();
});
if (saved) openBoard();

function authHeaders() {
  return { Authorization: `Bearer ${tokenInput.value}` };
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...authHeaders(), ...(options.headers || {}) }
  });
  const text = await response.text();
  let body = {};
  if (text) body = JSON.parse(text);
  if (!response.ok) throw new Error(body.error || `request failed (${response.status})`);
  return body;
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
    const data = await api('/api/hosts');
    sessionStorage.setItem('shirudoManagerToken', tokenInput.value);
    login.hidden = true;
    board.hidden = false;
    board.replaceChildren();
    for (const target of data.targets) {
      const card = document.createElement('article');
      card.className = 'card';
      card.dataset.host = target.name;
      board.append(card);
      await renderHost(card, target.name);
    }
  } catch (err) {
    login.hidden = false;
    board.hidden = true;
    loginError.hidden = false;
    loginError.textContent = err.message;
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
  const loadedUpaches = (state.upatches || []).filter((upatch) => upatch.loaded === true);
  for (const upatch of loadedUpaches) {
    const chip = document.createElement('span');
    chip.className = 'upatch-chip';
    const label = document.createElement('span');
    label.textContent = upatch.name || '';
    chip.append(svg('shield'), label);
    loadedRow.append(chip);
  }
  loadedRow.addEventListener('click', (event) => event.stopPropagation());
  const verdict = document.createElement('p');
  const verdictTone = verdictClass(state.status);
  verdict.className = `verdict ${verdictTone}`;
  verdict.append(svg(verdictTone === 'ok' ? 'check' : 'alert'), document.createTextNode(state.status || 'no verdict'));
  head.append(titleBlock);
  if (loadedUpaches.length) head.append(loadedRow);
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
    row.className = 'upatch';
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
    if (unloadable.has(`${upatch.name}:${upatch.payload_sha256}`)) {
      const button = buttonWithIcon('Unload', 'unload', 'warn');
      button.addEventListener('click', () => unload(card, name, upatch, button));
      row.append(button);
    }
    list.append(row);
  }
  upatches.body.append(list);
  body.append(upatches.button, upatches.body);

  const loadFold = fold('Load');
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

  const output = document.createElement('pre');
  output.hidden = true;
  body.append(output);
}

async function loadUpatch(card, name, fileInput, button) {
  const file = fileInput.files && fileInput.files[0];
  const output = card.querySelector('pre');
  if (!file) {
    output.hidden = false;
    output.textContent = 'Choose a signed .upatch first.';
    return;
  }
  button.disabled = true;
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(name)}/load`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: await file.arrayBuffer()
    });
    await renderHost(card, name);
    showOutput(card, [result.report, result.stderr].filter(Boolean).join('\n'));
  } catch (err) {
    output.hidden = false;
    output.textContent = err.message;
    button.disabled = false;
  }
}

async function unload(card, name, upatch, button) {
  const output = card.querySelector('pre');
  button.disabled = true;
  try {
    const result = await api(`/api/hosts/${encodeURIComponent(name)}/unload`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: upatch.name, payloadSha256: upatch.payload_sha256 })
    });
    await renderHost(card, name);
    showOutput(card, [result.report, result.stderr].filter(Boolean).join('\n'));
  } catch (err) {
    output.hidden = false;
    output.textContent = err.message;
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

function showOutput(card, text) {
  const output = card.querySelector('pre');
  output.hidden = false;
  output.textContent = text;
}
