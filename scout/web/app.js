'use strict';

// Invite fragments are consumed before any network request or service-worker setup.
const inviteFragment = new URLSearchParams(location.hash.slice(1)).get('invite');
if (location.hash) history.replaceState(null, '', location.pathname + location.search);

const $ = id => document.getElementById(id);
const state = {
  authenticated: false, epoch: 0, tab: 'situation', status: null,
  connection: null, connectionRevealed: false, notification: null,
  pollTimer: null, polling: false, controllers: new Set(),
  sessionChecking: false, loginBusy: false, connectionBusy: false,
  notificationBusy: false, deferredInstall: null, toastTimer: null,
};
const POLL_INTERVAL = 5000;
const providerNames = {none: '未启用服务', bark: 'Bark', ntfy: 'ntfy'};

class ApiError extends Error {
  constructor(message, status = 0) { super(message); this.status = status; }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function message(id, text, kind = '') {
  $(id).textContent = text;
  $(id).className = `form-message ${kind}`.trim();
}
function errorText(error) {
  if (!navigator.onLine) return '当前离线，请连接网络后重试。';
  if (error instanceof ApiError) return error.message;
  return '暂时无法连接服务，请稍后重试。';
}
function ignored(error) { return error.name === 'AbortError' || error.status === 401; }
function toast(text) {
  clearTimeout(state.toastTimer);
  $('toast').textContent = text;
  $('toast').hidden = false;
  state.toastTimer = setTimeout(() => { $('toast').hidden = true; }, 3200);
}
function dateTime(value, full = false) {
  if (!Number.isFinite(Number(value)) || Number(value) <= 0) return '尚无记录';
  const date = new Date(Number(value) * 1000);
  if (Number.isNaN(date.getTime())) return '时间未知';
  return date.toLocaleString('zh-CN', full
    ? {month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit'}
    : {hour: '2-digit', minute: '2-digit', second: '2-digit'});
}
function number(value, fallback = '未知') {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString('zh-CN') : fallback;
}
function stopPolling() { clearTimeout(state.pollTimer); state.pollTimer = null; }
function abortRequests() {
  for (const controller of state.controllers) controller.abort();
  state.controllers.clear();
}

async function api(path, {method = 'GET', body, protectedRequest = true} = {}) {
  if (!navigator.onLine) throw new ApiError('当前离线，请连接网络后重试。');
  const controller = new AbortController();
  state.controllers.add(controller);
  const epoch = state.epoch;
  const timeout = setTimeout(() => controller.abort(), 18000);
  let timedOut = true;
  try {
    const response = await fetch(`api/${path}`, {
      method, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: body === undefined ? {Accept: 'application/json'} : {'Content-Type': 'application/json', Accept: 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body), signal: controller.signal,
    });
    if (protectedRequest && epoch !== state.epoch) throw new DOMException('Session changed', 'AbortError');
    if (response.status === 401) {
      if (protectedRequest) clearSession('登录已失效，请重新使用邀请码登录。');
      throw new ApiError('邀请码无效或已使用，请向管理员索取新邀请。', 401);
    }
    let data;
    try { data = await response.json(); }
    catch { throw new ApiError('服务返回了无法识别的内容，请稍后重试。', response.status); }
    if (protectedRequest && epoch !== state.epoch) throw new DOMException('Session changed', 'AbortError');
    if (!response.ok) throw new ApiError(typeof data.error === 'string' ? data.error : `请求失败（${response.status}），请重试。`, response.status);
    return data;
  } catch (error) {
    timedOut = controller.signal.aborted && state.controllers.has(controller);
    if (error.name === 'AbortError' && timedOut) throw new ApiError('服务响应超时，请重试。');
    throw error;
  } finally {
    clearTimeout(timeout);
    state.controllers.delete(controller);
  }
}

function clearSession(reason = '已退出。再次进入需使用新的邀请。') {
  state.epoch += 1;
  state.authenticated = false;
  stopPolling();
  abortRequests();
  state.status = null;
  state.connection = null;
  state.notification = null;
  state.connectionRevealed = false;
  $('app-panel').hidden = true;
  $('auth-panel').hidden = false;
  $('invite').value = '';
  $('notification-endpoint').value = '';
  $('connection-secrets').replaceChildren();
  $('connection-content').hidden = true;
  $('notifications-form').hidden = true;
  $('status-content').hidden = true;
  $('incoming-list').replaceChildren();
  $('tile-list').replaceChildren();
  $('engine-warnings').replaceChildren();
  $('connection-host').textContent = '';
  $('connection-detail').textContent = '';
  $('connection-warning').textContent = '';
  $('destinations').replaceChildren();
  $('display-name').textContent = '';
  $('notification-current').textContent = '';
  $('notification-message').textContent = '';
  $('notification-provider').value = 'none';
  $('notification-enabled').checked = false;
  $('identity-name').textContent = '';
  $('identity-server').textContent = '';
  $('toast').hidden = true;
  $('status-error').hidden = true;
  message('auth-message', reason);
  updateNetwork();
}
function signedIn(session) {
  state.epoch += 1;
  state.authenticated = true;
  $('invite').value = '';
  $('auth-panel').hidden = true;
  $('app-panel').hidden = false;
  $('display-name').textContent = session.display_name ? `私人手札 / ${session.display_name}` : '私人手札 / 已登录';
  $('status-loading').hidden = false;
  selectTab('situation');
}
async function checkSession() {
  if (state.sessionChecking || state.authenticated || state.loginBusy) return;
  state.sessionChecking = true;
  $('login-button').disabled = true;
  $('session-retry').disabled = true;
  try {
    const session = await api('session', {protectedRequest: false});
    if (session.authenticated) signedIn(session);
    else message('auth-message', '输入邀请码，打开你的私人战情簿。');
  } catch (error) {
    if (error.status === 401) message('auth-message', '输入邀请码，打开你的私人战情簿。');
    else if (!ignored(error)) message('auth-message', errorText(error), 'error');
  } finally {
    state.sessionChecking = false;
    $('session-retry').disabled = !navigator.onLine;
    updateNetwork();
  }
}
async function login(invite) {
  if (state.loginBusy || state.sessionChecking || !invite) return;
  state.loginBusy = true;
  $('login-button').disabled = true;
  message('auth-message', '正在验证一次性邀请…');
  try {
    await api('session', {method: 'POST', body: {invite}, protectedRequest: false});
    const session = await api('session', {protectedRequest: false});
    if (!session.authenticated) throw new ApiError('登录未完成，请重试。');
    signedIn(session);
  } catch (error) { if (error.name !== 'AbortError') message('auth-message', errorText(error), 'error'); }
  finally { state.loginBusy = false; $('login-button').disabled = !navigator.onLine; }
}

function selectTab(tab) {
  state.tab = tab;
  if (tab !== 'connection' && state.connectionRevealed) {
    state.connectionRevealed = false;
    renderSecrets();
    message('copy-message', '');
  }
  for (const button of document.querySelectorAll('[data-tab]')) {
    const selected = button.dataset.tab === tab;
    button.classList.toggle('active', selected);
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
    $(`panel-${button.dataset.tab}`).hidden = !selected;
  }
  stopPolling();
  if (tab === 'situation') pollStatus();
  else if (tab === 'connection') loadConnection();
  else if (tab === 'notifications') loadNotifications();
}
function schedulePoll() {
  stopPolling();
  if (state.authenticated && !document.hidden && navigator.onLine && state.tab === 'situation') {
    state.pollTimer = setTimeout(pollStatus, POLL_INTERVAL);
  }
}
async function pollStatus() {
  stopPolling();
  if (!state.authenticated || document.hidden || !navigator.onLine || state.tab !== 'situation' || state.polling) return;
  state.polling = true;
  $('refresh-button').disabled = true;
  try {
    const status = await api('status');
    state.status = status;
    renderStatus(status);
    $('status-error').hidden = true;
  } catch (error) {
    if (!ignored(error)) {
      $('status-error').textContent = state.status
        ? `${errorText(error)} 以下保留上次观测，情报可能已过期。`
        : `${errorText(error)} 尚未取得任何战情。`;
      $('status-error').hidden = false;
      $('status-loading').hidden = true;
    }
  } finally {
    state.polling = false;
    $('refresh-button').disabled = !navigator.onLine;
    updateNetwork();
    schedulePoll();
  }
}
function empty(title, description, glyph = '—') {
  const node = el('div', 'empty-state');
  const mark = el('span', 'empty-icon', glyph);
  mark.setAttribute('aria-hidden', 'true');
  node.append(mark, el('h2', '', title), el('p', '', description));
  return node;
}
function renderStatus(status) {
  $('status-loading').hidden = true;
  $('status-content').hidden = false;
  $('gateway-state').textContent = status.connected ? '代理已连接' : '代理未连接';
  $('gateway-state').className = `status-pill${status.connected ? ' live' : ''}`;
  $('identity-name').textContent = status.identity?.player_name || '等待游戏身份';
  $('identity-server').textContent = status.identity
    ? `${status.identity.server_name || '服务器'}${status.identity.server_id != null ? ` / ${status.identity.server_id}` : ' / 未识别'} · 不推定赛季`
    : '请先通过代理登录游戏 · 尚未识别服务器';
  $('last-observed').textContent = dateTime(status.last_observed_at);
  $('history-count').textContent = `历史战报 ${number(status.history_reports, '0')} 份`;
  $('disconnected-note').hidden = !!status.connected;
  const warnings = Array.isArray(status.warnings) ? status.warnings : [];
  $('engine-warnings').replaceChildren(...warnings.map(warning => el('p', '', String(warning))));
  $('engine-warnings').hidden = !warnings.length;
  const incoming = Array.isArray(status.incoming) ? status.incoming : [];
  $('incoming-count').textContent = number(incoming.length);
  renderMarchList($('incoming-list'), incoming, true, '尚未观测到来袭', status.connected ? '保持游戏连接。只有实际捕获的来袭行军才会出现在这里。' : '连接游戏后，才有新的来袭情报。没有记录不代表周围安全。');
  const tile = status.viewed_tile;
  $('tile-coordinate').textContent = tile ? `坐标 ${tile.coordinate ?? '未知'}` : '尚未选中';
  renderMarchList($('tile-list'), Array.isArray(tile?.marches) ? tile.marches : [], false,
    tile ? '当前地块暂无行军记录' : '去游戏里点一块地',
    tile ? '这是当前观测结果，不推断未被捕获的部队。' : '打开游戏，选中目标地块。捕获到的驻守与行军将记在此处。');
  updateCountdowns();
}
function renderMarchList(container, marches, incoming, emptyTitle, emptyDescription) {
  const open = new Set([...container.querySelectorAll('details[open]')].map(node => node.dataset.army));
  const nodes = marches.map(march => marchCard(march, incoming, open.has(String(march.army_id))));
  container.replaceChildren(...(nodes.length ? nodes : [empty(emptyTitle, emptyDescription, incoming ? '哨' : '地')]));
}
function troopName(type, providedName) {
  if (type == null) return '未知兵种';
  return providedName || ({1: '弓', 2: '步', 3: '骑'})[type] || `兵种 #${type}`;
}
function marchCard(march, incoming, opened) {
  const card = el('article', `march-card${incoming ? ' incoming' : ''}`);
  const heading = el('div', 'march-heading');
  const name = el('div');
  name.append(el('h3', '', march.player_name || '未知玩家'), el('p', 'march-id', `部队 ${march.army_id ?? '未知'} · 玩家 ${march.player_id ?? '未知'}`));
  heading.append(name, el('span', 'march-badge', march.state === 6 ? '驻守' : march.state === 1 ? '行军' : `状态 ${march.state ?? '未知'}`));
  card.append(heading);
  const route = el('div', 'march-route');
  const origin = el('span', 'route-stop');
  const target = el('span', 'route-stop');
  origin.append(el('small', '', '出发地'), document.createTextNode(String(march.origin ?? '未知')));
  target.append(el('small', '', '目的地'), document.createTextNode(String(march.target ?? '未知')));
  const arrow = el('span', 'route-arrow', '⟶');
  arrow.setAttribute('aria-hidden', 'true');
  route.append(origin, arrow, target);
  card.append(route);
  const timing = el('div', 'march-time');
  const timeLabel = el('span', '', march.state === 6 ? '已观测驻守' : march.arrives_at ? `预计 ${dateTime(march.arrives_at)} 到达` : '到达时间未捕获');
  const countdown = el('span', 'countdown');
  countdown.dataset.arrival = String(march.arrives_at || 0);
  countdown.dataset.state = String(march.state ?? '');
  timing.append(timeLabel, countdown);
  card.append(timing);
  const troops = el('div', 'troop-line');
  const types = Array.isArray(march.troop_types) ? march.troop_types : [];
  for (let i = 0; i < 3; i++) {
    troops.append(el('span', `troop-chip${types[i] == null ? ' unknown' : ''}`, `${['大营', '中军', '前锋'][i]} · ${troopName(types[i], march.troop_type_names?.[i])}`));
  }
  card.append(troops, historyDetails(march, opened));
  card.append(el('p', 'candidate-meta', `观测于 ${dateTime(march.observed_at, true)}${march.starts_at ? ` · 出发 ${dateTime(march.starts_at)}` : ''}`));
  return card;
}
function historyDetails(march, opened) {
  const history = march.history || {};
  const candidates = Array.isArray(history.candidates) ? history.candidates : [];
  const totalKnown = typeof history.total_candidates === 'number' && Number.isFinite(history.total_candidates);
  const total = totalKnown ? history.total_candidates : null;
  const known = Array.isArray(march.troop_types) ? march.troop_types.filter(type => type != null).length : 0;
  const details = el('details', 'history-details');
  details.dataset.army = String(march.army_id);
  details.open = opened;
  const summary = el('summary');
  summary.append(el('span', 'inferred-label', '历史推断'));
  summary.append(document.createTextNode(totalKnown ? (total > 0 ? `${number(total)} 组候选${total > candidates.length ? ` · 展示 ${candidates.length} 组` : ''}` : '暂无匹配阵容') : `总数未知${candidates.length ? ` · 已返回 ${candidates.length} 组` : ''}`));
  details.append(summary);
  let explanation;
  if (!known) explanation = '实测兵种全部未知：未按兵种过滤。以下仅是同名玩家在本服务器的历史记录，不能视为当前阵容。';
  else if (known < 3) explanation = `兵种证据不完整（${known}/3 位已知）：只匹配已知位置，其余位置不猜测。历史阵容不是当前阵容确认。`;
  else explanation = '按同名玩家及三处已知兵种匹配历史。当前武将尚未确认，不排除同名玩家或阵容变化。';
  if (typeof history.matched_positions === 'number') explanation += ` 匹配位置：${history.matched_positions}/3。`;
  details.append(el('p', 'history-explanation', explanation));
  if (!candidates.length) details.append(el('p', 'history-empty', '尚无可展示的历史候选。未采集、服务器未识别或兵种不匹配都可能导致没有结果。'));
  for (const candidate of candidates) {
    const node = el('div', 'candidate');
    const heroes = Array.isArray(candidate.heroes) ? candidate.heroes : [];
    node.append(el('p', 'candidate-names', [0, 1, 2].map(index => heroes[index] || '未知武将').join(' / ')));
    const troopTypes = Array.isArray(candidate.troop_types) ? candidate.troop_types : [];
    node.append(el('p', 'candidate-meta', `大营 / 中军 / 前锋 · ${[0, 1, 2].map(index => troopName(troopTypes[index], candidate.troop_type_names?.[index])).join(' / ')}`));
    node.append(el('p', 'candidate-meta', `${number(candidate.report_count)} 份历史战报 · 最近 ${dateTime(candidate.last_seen, true)}`));
    details.append(node);
  }
  return details;
}
function updateCountdowns() {
  if (document.hidden || !state.authenticated || state.tab !== 'situation') return;
  const now = Date.now() / 1000;
  for (const node of document.querySelectorAll('.countdown')) {
    const arrival = Number(node.dataset.arrival);
    const remaining = Math.ceil(arrival - now);
    node.classList.toggle('urgent', arrival > 0 && remaining > 0 && remaining <= 60 && node.dataset.state !== '6');
    if (node.dataset.state === '6') node.textContent = '驻守中';
    else if (!arrival) node.textContent = '时间未知';
    else if (remaining <= 0) node.textContent = '计划时间已到 · 待确认';
    else {
      const hours = Math.floor(remaining / 3600);
      const minutes = Math.floor(remaining % 3600 / 60);
      const seconds = String(remaining % 60).padStart(2, '0');
      node.textContent = hours ? `${hours}:${String(minutes).padStart(2, '0')}:${seconds}` : `${minutes}:${seconds}`;
    }
  }
}

async function loadConnection() {
  if (!state.authenticated || state.connectionBusy || document.hidden) return;
  state.connectionBusy = true;
  message('connection-message', '正在读取私有通道…');
  try {
    const connection = await api('connection');
    state.connection = connection;
    renderConnection();
    message('connection-message', '');
  } catch (error) { if (!ignored(error)) message('connection-message', `${errorText(error)}${state.connection ? ' 以下为上次取得的配置。' : ''}`, 'error'); }
  finally { state.connectionBusy = false; }
}
function renderConnection() {
  const connection = state.connection;
  if (!connection) return;
  $('connection-content').hidden = false;
  $('connection-state').textContent = connection.configured ? '公网 TLS 入口已配置' : '等待管理员配置';
  $('connection-state').className = `status-pill${connection.configured ? ' live' : ''}`;
  $('connection-host').textContent = connection.configured ? `${connection.host}:${connection.port}` : '尚未配置可用入口';
  $('connection-detail').textContent = connection.configured
    ? `${connection.tls ? 'TLS 加密' : '未启用 TLS'} · 证书名称 ${connection.server_name || '未设置'}`
    : '管理员需要配置公网域名与可信 TLS 证书，完成后才会生成真实节点。';
  $('connection-warning').textContent = connection.warning || '';
  const destinations = Array.isArray(connection.allowed_destinations) ? connection.allowed_destinations : [];
  $('destinations').replaceChildren(...(destinations.length ? destinations.map(destination => el('li', '', String(destination))) : [el('li', '', '尚无允许的目的地，请联系管理员。')]));
  $('reveal-button').disabled = !connection.configured;
  $('rotate-button').disabled = !connection.configured || !navigator.onLine;
  renderSecrets();
}
function renderSecrets() {
  const revealed = state.connectionRevealed && !!state.connection?.configured;
  $('reveal-button').textContent = revealed ? '收起私有配置' : '显示私有配置';
  $('reveal-button').setAttribute('aria-expanded', String(revealed));
  $('connection-secrets').hidden = !revealed;
  $('connection-secrets').replaceChildren();
  if (!revealed) return;
  const values = [
    ['trojan_url', 'Trojan 节点链接', '复制节点'],
    ['v2rayng_subscription', 'v2rayNG 私有订阅', '复制订阅'],
    ['shadowrocket_rules', 'Shadowrocket 分流规则', '复制规则'],
  ];
  for (const [key, label, buttonLabel] of values) {
    const row = el('div', 'secret-row');
    const title = el('label', '', label);
    title.htmlFor = `secret-${key}`;
    row.append(title);
    const value = state.connection[key];
    if (!value) row.append(el('p', 'unavailable', '服务未提供此项，请使用上方已提供的配置。'));
    else {
      const field = el('textarea');
      field.id = `secret-${key}`;
      field.value = value;
      field.readOnly = true;
      field.spellcheck = false;
      field.autocomplete = 'off';
      const copy = el('button', 'button', buttonLabel);
      copy.type = 'button';
      copy.addEventListener('click', () => copySecret(value, field));
      row.append(field, copy);
    }
    $('connection-secrets').append(row);
  }
}
async function copySecret(value, field) {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(value);
    message('copy-message', '已复制。请仅导入你信任的代理客户端。', 'success');
    toast('私有配置已复制');
  } catch {
    field.focus();
    field.select();
    message('copy-message', '浏览器未允许自动复制，已选中文本；请长按或使用系统复制。');
  }
}
async function rotateConnection() {
  if (state.connectionBusy || !navigator.onLine || !state.connection?.configured) return;
  if (!window.confirm('轮换将立即撤销全部旧节点和订阅，并断开正在使用的游戏代理连接。你需要在客户端重新导入新配置。确定继续？')) return;
  state.connectionBusy = true;
  $('rotate-button').disabled = true;
  $('reveal-button').disabled = true;
  state.connectionRevealed = false;
  renderSecrets();
  message('connection-message', '正在撤销旧连接并生成新凭据…');
  try {
    state.connection = await api('connection/rotate', {method: 'POST', body: {}});
    message('connection-message', '旧凭据已撤销。请显示并重新导入新配置；旧连接已断开。', 'success');
    message('copy-message', '');
  } catch (error) {
    if (!ignored(error)) message('connection-message', `${errorText(error)} 轮换结果可能尚未确认，请重新读取配置，勿继续依赖旧链接。`, 'error');
    state.connection = null;
    $('connection-content').hidden = true;
  } finally {
    state.connectionBusy = false;
    if (state.connection) renderConnection();
  }
}

async function loadNotifications() {
  if (!state.authenticated || state.notificationBusy || document.hidden) return;
  state.notificationBusy = true;
  message('notifications-load-message', '正在读取推送设置…');
  try {
    state.notification = await api('notifications');
    renderNotifications();
    message('notifications-load-message', '');
  } catch (error) { if (!ignored(error)) message('notifications-load-message', errorText(error), 'error'); }
  finally {
    state.notificationBusy = false;
    updateProviderForm();
  }
}
function renderNotifications() {
  const notification = state.notification;
  if (!notification) return;
  $('notifications-form').hidden = false;
  $('notification-provider').value = notification.provider;
  $('notification-enabled').checked = !!notification.enabled;
  $('notification-endpoint').value = '';
  $('notification-endpoint').setCustomValidity('');
  const current = [];
  current.push(el('p', '', `${providerNames[notification.provider] || notification.provider} · ${notification.configured ? '地址已保存（不回显）' : '尚未保存地址'} · ${notification.enabled ? '已启用' : '已停用'}`));
  current.push(el('p', '', `最近发送：${dateTime(notification.last_sent_at, true)}`));
  if (notification.last_error) current.push(el('p', 'warning-text', `上次推送错误：${notification.last_error}`));
  $('notification-current').replaceChildren(...current);
  updateProviderForm();
}
function updateProviderForm() {
  const provider = $('notification-provider').value;
  const none = provider === 'none';
  const retain = state.notification?.configured && state.notification.provider === provider;
  $('endpoint-fields').hidden = none;
  $('notification-endpoint').required = !none && !retain;
  $('notification-endpoint').setCustomValidity('');
  $('notification-enabled').disabled = none || !navigator.onLine || state.notificationBusy;
  if (none) $('notification-enabled').checked = false;
  $('notification-endpoint').placeholder = provider === 'bark' ? 'https://api.day.app/你的设备密钥' : 'https://ntfy.sh/你的私有主题';
  $('endpoint-help').textContent = `${retain ? '留空保留现有地址；填写新地址会替换旧地址。' : '请填写完整的 HTTPS 地址。'} ${provider === 'ntfy' ? '主题名称请使用不可猜测的随机字符串。' : '设备密钥只在保存时发送，不在页面回显。'}`;
  $('notification-test').disabled = !navigator.onLine || state.notificationBusy || !state.notification?.enabled || !state.notification?.configured || state.notification.provider === 'none';
  $('notification-save').disabled = !navigator.onLine || state.notificationBusy;
}
async function saveNotifications(event) {
  event.preventDefault();
  if (state.notificationBusy || !navigator.onLine) return;
  const provider = $('notification-provider').value;
  const endpoint = provider === 'none' ? '' : $('notification-endpoint').value.trim();
  if (endpoint) {
    try {
      const url = new URL(endpoint);
      if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid endpoint');
    } catch {
      $('notification-endpoint').setCustomValidity('请输入不含用户名或密码的完整 HTTPS 地址。');
      $('notification-endpoint').reportValidity();
      return;
    }
  }
  state.notificationBusy = true;
  updateProviderForm();
  message('notification-message', '正在保存推送设置…');
  try {
    state.notification = await api('notifications', {method: 'PUT', body: {provider, endpoint, enabled: provider !== 'none' && $('notification-enabled').checked}});
    renderNotifications();
    message('notification-message', '设置已保存。可发送真实测试，确认手机端是否收到。', 'success');
  } catch (error) { if (!ignored(error)) message('notification-message', errorText(error), 'error'); }
  finally { state.notificationBusy = false; updateProviderForm(); }
}
async function testNotification() {
  if (state.notificationBusy || !navigator.onLine || !state.notification?.enabled || !state.notification?.configured) return;
  state.notificationBusy = true;
  updateProviderForm();
  message('notification-message', '正在向已保存的推送服务发送真实测试…');
  try {
    const result = await api('notifications/test', {method: 'POST', body: {}});
    if (!result.ok) throw new ApiError(result.error || '推送服务未确认成功，请检查已保存地址和服务状态。');
    message('notification-message', '推送服务已接受测试。请在 Bark / ntfy App 及系统通知中确认是否收到。', 'success');
    try {
      const latest = await api('notifications');
      state.notification = latest;
      // Refresh delivery evidence without discarding unsaved form edits.
      $('notification-current').replaceChildren(el('p', '', `${providerNames[latest.provider]} · 最近发送：${dateTime(latest.last_sent_at, true)}`));
    } catch (error) {
      if (!ignored(error)) message('notification-message', '推送服务已接受测试，但发送详情暂未刷新。请在手机上确认收件。', 'success');
    }
  } catch (error) { if (!ignored(error)) message('notification-message', errorText(error), 'error'); }
  finally { state.notificationBusy = false; updateProviderForm(); }
}

function updateNetwork() {
  const online = navigator.onLine;
  $('offline-banner').hidden = online;
  $('network-state').textContent = !online ? '离线手札' : !state.authenticated ? '等待登录' : $('status-error').hidden ? '服务在线' : '情报待更新';
  $('network-state').className = `network-state ${online ? 'online' : 'offline'}`;
  $('login-button').disabled = !online || state.loginBusy || state.sessionChecking;
  $('session-retry').disabled = !online || state.loginBusy || state.sessionChecking;
  $('refresh-button').disabled = !online || state.polling;
  $('rotate-button').disabled = !online || state.connectionBusy || !state.connection?.configured;
  $('logout-button').disabled = !online;
  if (state.notification) updateProviderForm();
}

$('login-form').addEventListener('submit', event => { event.preventDefault(); login($('invite').value.trim()); });
$('session-retry').addEventListener('click', checkSession);
$('logout-button').addEventListener('click', async () => {
  $('logout-button').disabled = true;
  try { await api('logout', {method: 'POST', body: {}}); clearSession(); }
  catch (error) { if (!ignored(error)) toast(`${errorText(error)} 尚未退出，请重试。`); }
  finally { $('logout-button').disabled = !navigator.onLine; }
});
for (const button of document.querySelectorAll('[data-tab]')) {
  button.addEventListener('click', () => selectTab(button.dataset.tab));
  button.addEventListener('keydown', event => {
    const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    event.preventDefault();
    const tabs = [...document.querySelectorAll('[data-tab]')];
    let index = tabs.indexOf(button);
    index = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
    selectTab(tabs[index].dataset.tab);
    tabs[index].focus();
  });
}
$('refresh-button').addEventListener('click', pollStatus);
$('reveal-button').addEventListener('click', () => {
  state.connectionRevealed = !state.connectionRevealed;
  message('copy-message', '');
  renderSecrets();
});
$('rotate-button').addEventListener('click', rotateConnection);
$('connection-refresh').addEventListener('click', loadConnection);
$('notifications-refresh').addEventListener('click', loadNotifications);
$('notification-provider').addEventListener('change', updateProviderForm);
$('notification-endpoint').addEventListener('input', () => $('notification-endpoint').setCustomValidity(''));
$('notifications-form').addEventListener('submit', saveNotifications);
$('notification-test').addEventListener('click', testNotification);
document.addEventListener('visibilitychange', () => {
  stopPolling();
  if (document.hidden) {
    state.connectionRevealed = false;
    renderSecrets();
  } else if (state.authenticated) {
    updateCountdowns();
    if (state.tab === 'situation') pollStatus();
  }
});
window.addEventListener('offline', () => { stopPolling(); updateNetwork(); });
window.addEventListener('online', () => {
  updateNetwork();
  if (!state.authenticated) checkSession();
  else if (state.tab === 'situation') pollStatus();
  else if (state.tab === 'connection') loadConnection();
  else loadNotifications();
});
window.addEventListener('pagehide', () => { state.connectionRevealed = false; renderSecrets(); stopPolling(); });
window.addEventListener('pageshow', event => { if (event.persisted && state.authenticated) checkRestoredSession(); });
async function checkRestoredSession() {
  try { await api('session'); if (state.tab === 'situation') pollStatus(); }
  catch (error) { if (!ignored(error)) updateNetwork(); }
}
window.addEventListener('beforeinstallprompt', event => {
  event.preventDefault();
  state.deferredInstall = event;
  $('install-button').hidden = false;
  $('install-hint').hidden = true;
});
$('install-button').addEventListener('click', async () => {
  if (!state.deferredInstall) return;
  const prompt = state.deferredInstall;
  state.deferredInstall = null;
  await prompt.prompt();
  await prompt.userChoice;
  $('install-button').hidden = true;
  $('install-hint').hidden = false;
});
window.addEventListener('appinstalled', () => { $('install-button').hidden = true; $('install-hint').hidden = true; });

setInterval(updateCountdowns, 1000);
updateNetwork();
if (inviteFragment) login(inviteFragment);
else checkSession();
if ('serviceWorker' in navigator && window.isSecureContext) {
  navigator.serviceWorker.register('sw.js', {scope: './'}).catch(() => {
    $('install-hint').textContent = '离线外壳未能启用；联网时仍可正常使用';
  });
}
