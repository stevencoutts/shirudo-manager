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

function kicker(text) {
  const label = document.createElement('p');
  label.className = 'kicker';
  label.textContent = text;
  return label;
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
  card.innerHTML = `<p>Reading ${name}…</p>`;
  let state;
  try {
    state = await api(`/api/hosts/${encodeURIComponent(name)}/state`);
  } catch (err) {
    card.innerHTML = '';
    const title = document.createElement('h2');
    title.textContent = name;
    const error = document.createElement('p');
    error.className = 'error';
    error.textContent = err.message;
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'ghost';
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => renderHost(card, name));
    card.append(title, error, retry);
    return;
  }

  card.innerHTML = '';
  const head = document.createElement('div');
  head.className = 'host-head';
  const titleBlock = document.createElement('div');
  const title = document.createElement('h2');
  title.textContent = state.name;
  const hostLine = document.createElement('p');
  hostLine.className = 'host-line';
  hostLine.textContent = state.host;
  titleBlock.append(title, hostLine);
  const verdict = document.createElement('p');
  verdict.className = `verdict ${verdictClass(state.status)}`;
  verdict.textContent = state.status || 'no verdict';
  head.append(titleBlock, verdict);
  card.append(head);

  card.append(kicker('(Conditions)'));
  const conditions = document.createElement('table');
  conditions.innerHTML = '<thead><tr><th>Condition</th><th>Status</th><th>Detail</th></tr></thead>';
  const body = document.createElement('tbody');
  for (const condition of state.conditions) {
    const row = document.createElement('tr');
    const values = [condition.type, condition.status, condition.detail];
    values.forEach((value, index) => {
      const cell = document.createElement('td');
      cell.textContent = value ?? '';
      if (index === 1) cell.className = toneClass(value);
      row.append(cell);
    });
    body.append(row);
  }
  conditions.append(body);
  card.append(conditions);

  if (state.tamperTotal != null) {
    const note = document.createElement('p');
    note.className = 'muted';
    note.textContent = `Tamper total this boot: ${state.tamperTotal}`;
    card.append(note);
  }

  card.append(kicker('(Upatches)'));
  const table = document.createElement('table');
  table.className = 'upatches';
  table.innerHTML = '<thead><tr><th>Name</th><th>Loaded</th><th>Type</th><th>Payload</th><th></th></tr></thead>';
  const rows = document.createElement('tbody');
  const unloadable = new Set(state.unloadable.map((item) => `${item.name}:${item.payload_sha256}`));
  for (const upatch of state.upatches) {
    const row = document.createElement('tr');
    for (const value of [upatch.name, String(upatch.loaded), upatch.type, (upatch.payload_sha256 || '').slice(0, 16)]) {
      const cell = document.createElement('td');
      cell.textContent = value ?? '';
      row.append(cell);
    }
    const action = document.createElement('td');
    if (unloadable.has(`${upatch.name}:${upatch.payload_sha256}`)) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'warn';
      button.textContent = 'Unload';
      button.addEventListener('click', () => unload(card, name, upatch, button));
      action.append(button);
    }
    row.append(action);
    rows.append(row);
  }
  if (!state.upatches.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 5;
    cell.textContent = 'none';
    row.append(cell);
    rows.append(row);
  }
  table.append(rows);
  card.append(table);

  card.append(kicker('(Load)'));
  const actions = document.createElement('div');
  actions.className = 'actions row';
  const file = document.createElement('input');
  file.type = 'file';
  file.accept = '.upatch,application/octet-stream';
  const load = document.createElement('button');
  load.type = 'button';
  load.textContent = 'Load upatch';
  load.addEventListener('click', () => loadUpatch(card, name, file, load));
  const refresh = document.createElement('button');
  refresh.type = 'button';
  refresh.className = 'ghost';
  refresh.textContent = 'Refresh';
  refresh.addEventListener('click', () => renderHost(card, name));
  actions.append(file, load, refresh);
  card.append(actions);

  const output = document.createElement('pre');
  output.hidden = true;
  card.append(output);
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

function showOutput(card, text) {
  const output = card.querySelector('pre');
  output.hidden = false;
  output.textContent = text;
}
