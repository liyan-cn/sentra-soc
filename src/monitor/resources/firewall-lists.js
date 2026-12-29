'use strict';

const deviceListsTrigger = document.createElement('button');
deviceListsTrigger.id = 'openDeviceLists';
deviceListsTrigger.className = 'secondary';
deviceListsTrigger.textContent = '管理防火墙名单';
const createOnDevice = document.createElement('button');
createOnDevice.className = 'secondary';
createOnDevice.textContent = '新增到设备';
$('#addWhitelist').after(createOnDevice, deviceListsTrigger);
document.body.insertAdjacentHTML('beforeend', `
  <dialog id="deviceListsDialog" class="soc-dialog firewall-lists-dialog" aria-labelledby="deviceListsTitle">
    <div class="device-lists-layout">
      <header class="device-lists-header">
        <div><h2 id="deviceListsTitle">防火墙名单</h2><p id="deviceListsTarget"></p></div>
        <button type="button" class="secondary" data-close-dialog="deviceListsDialog">关闭</button>
      </header>
      <div class="device-lists-toolbar">
        <label>名单类型<select id="deviceListsType"><option value="blacklist">黑名单</option><option value="whitelist">白名单</option></select></label>
        <label>查找 IP<input id="deviceListsSearch" placeholder="筛选设备名单" inputmode="decimal"></label>
        <div class="device-lists-actions">
          <button id="deviceListsRefresh" type="button" class="secondary">从设备刷新</button>
          <button id="deviceListsWriteMode" type="button" class="secondary">开启手工写入</button>
          <button id="deviceListsCreate" type="button">新增条目</button>
        </div>
      </div>
      <div id="deviceScope" class="quality-note" hidden></div>
      <div class="device-lists-summary">
        <p id="deviceListsStatus" role="status"></p>
        <span id="deviceListsCount"></span>
      </div>
      <form id="deviceListEntryForm" class="hidden" novalidate>
        <h3 id="deviceListEntryTitle"></h3>
        <div class="soc-form-grid">
          <label>方向<select id="deviceListDirection"><option value="src">源地址</option><option value="dst">目的地址</option></select></label>
          <label>IPv4 <input id="deviceListEntryIp" required maxlength="15" placeholder="192.0.2.10" inputmode="decimal"></label>
          <label id="deviceListEntryAgeField">时长（分钟，留空表示永久）<input id="deviceListEntryAge" type="number" min="1" max="525600"></label>
          <label id="deviceListDescriptionField">设备备注 <input id="deviceListDescription" maxlength="63" pattern="[A-Za-z0-9_\\-]{1,63}"></label>
          <label>审计原因 <input id="deviceListReason" maxlength="300" required></label>
        </div>
        <p id="deviceListEntryStatus" role="status" aria-live="polite"></p>
        <div class="dialog-actions"><button id="deviceListEntryCancel" type="button" class="secondary">取消</button><button type="submit">提交到设备</button></div>
      </form>
      <div class="table-wrap" role="region" aria-label="设备名单条目" tabindex="0">
        <table><thead><tr><th scope="col">IPv4</th><th scope="col">方向</th><th scope="col">协议</th><th scope="col">时长</th><th scope="col">备注</th><th scope="col">操作</th></tr></thead><tbody id="deviceListsRows"></tbody></table>
      </div>
    </div>
  </dialog>`);

const deviceLists = {target:null, rows:[], enabled:false, editing:null, busy:false, scope:null, supportsDst:false};
const deviceListBase = '/api/v1/firewall-lists';
const deviceListType = () => $('#deviceListsType').value;
const deviceListUrl = () => `${deviceListBase}/${deviceListType()}`;
const deviceStatus = message => { $('#deviceListsStatus').textContent = message; };
const entryStatus = message => { $('#deviceListEntryStatus').textContent = message; };
const validDeviceIp = value => /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value) &&
  value.split('.').every(part => Number(part) <= 255);

const directionName = value => value === 'dst' ? '目的地址' : '源地址';
function validDeviceNetwork(value) {
  const [ip, bits, ...extra] = value.split('/');
  return validDeviceIp(ip) && !extra.length && /^(?:[0-9]|[12][0-9]|3[01])$/.test(bits);
}
function inDeviceNetwork(value, network) {
  const [ip, bits] = network.split('/');
  const number = address => address.split('.').reduce((n, part) => n * 256 + Number(part), 0);
  const size = 2 ** (32 - Number(bits));
  return validDeviceIp(value) && Math.floor(number(value) / size) === Math.floor(number(ip) / size);
}
function matchesDeviceScope(item) {
  const scope = deviceLists.scope;
  if (!scope) return true;
  return item.direction === scope.direction &&
    (scope.subnet ? inDeviceNetwork(item.ip, scope.ip) : item.ip === scope.ip);
}

function renderDeviceList() {
  const filter = $('#deviceListsSearch').value.trim();
  const canWrite = deviceLists.enabled && !deviceLists.busy;
  $('#deviceListsTarget').textContent = deviceLists.target ?
    `${deviceLists.target.name} · ${deviceLists.target.host} · ${deviceLists.enabled ? '手工写入已开启' : '手工写入已关闭'}` : '请先选择已登记的防火墙';
  $('#deviceListsWriteMode').textContent = deviceLists.enabled ? '关闭手工写入' : '开启手工写入';
  $('#deviceListsWriteMode').disabled = !deviceLists.target || deviceLists.busy;
  $('#deviceListsRefresh').disabled = !deviceLists.target || deviceLists.busy;
  const scope = deviceLists.scope;
  $('#deviceListsType').disabled = deviceLists.busy || Boolean(scope);
  $('#deviceListsSearch').disabled = Boolean(scope && !scope.subnet);
  $('#deviceListsCreate').textContent = scope?.subnet ? '新增单个 IP' : '新增条目';
  $('#deviceListsCreate').classList.toggle('hidden', Boolean(scope && !scope.subnet && !scope.create));
  $('#deviceScope').hidden = !scope;
  $('#deviceScope').textContent = !scope ? '' : scope.subnet
    ? `本地网段 ${scope.ip} · 仅显示网段内的设备源地址。防火墙白名单按单个 IP 管理，不会下发整个网段。`
    : `${directionName(scope.direction)} ${scope.ip} · 仅管理此方向的设备规则。`;
  $('#deviceListsCreate').disabled = !canWrite;
  $('#deviceListEntryForm [type=submit]').disabled = !canWrite;
  const rows = deviceLists.rows.map((item, index) => ({item, index})).filter(({item}) => matchesDeviceScope(item) && (validDeviceIp(filter) ? item.ip === filter : item.ip.includes(filter)));
  $('#deviceListsCount').textContent = scope || filter ? `匹配 ${rows.length} / 共 ${deviceLists.rows.length} 条` : `共 ${rows.length} 条`;
  $('#deviceListsRows').innerHTML = rows.length ? rows.map(({item,index}) => `<tr>
    <td>${esc(item.ip)}</td><td>${item.direction === 'src' ? '源地址' : '目的地址'}</td>
    <td>${esc(item.protocol)}</td><td>${item.permanent ? '永久' : esc(item.age_time) + ' 分钟'}</td>
    <td>${esc(item.description || '—')}</td><td>${item.editable && canWrite ?
    `<div class="row-actions"><button class="secondary" data-device-list-edit="${index}">修改</button><button class="danger" data-device-list-delete="${index}">删除</button></div>` : !item.editable ? '设备只读' : deviceLists.busy ? '核对中' : '写入已关闭'}</td></tr>`).join('') : empty(6, '没有匹配的设备名单条目');
}

async function deviceListRequest(work, status = deviceStatus) {
  if (deviceLists.busy) return;
  deviceLists.busy = true;
  renderDeviceList();
  try { await work(); }
  catch (error) { status(error.message); }
  finally { deviceLists.busy = false; renderDeviceList(); }
}

async function readDeviceList(refresh) {
  if (!deviceLists.target) return;
  const query = new URLSearchParams({target_id:deviceLists.target.id});
  if (refresh) query.set('refresh','1');
  const result = await api(`${deviceListUrl()}?${query}`, {timeoutMs:35000});
  deviceLists.rows = result.rows;
  deviceLists.enabled = result.write_enabled;
  deviceStatus(refresh ? '已从设备读取并核对名单条数。' : '当前显示最近同步的名单。');
}

function editDeviceListItem(item) {
  const isBlack = deviceListType() === 'blacklist';
  deviceLists.editing = item;
  const direction = $('#deviceListDirection');
  direction.value = item?.direction || deviceLists.scope?.direction || 'src';
  direction.disabled = Boolean(item || deviceLists.scope || !deviceLists.supportsDst);
  $('#deviceListEntryTitle').textContent = item ? '修改设备条目' : '新增设备条目';
  const searchIp = $('#deviceListsSearch').value.trim();
  $('#deviceListEntryIp').value = item?.ip || (validDeviceIp(searchIp) ? searchIp : '');
  $('#deviceListEntryAge').value = item && !item.permanent ? item.age_time : '';
  $('#deviceListDescription').value = item?.description || 'Monitor_manual';
  $('#deviceListEntryAgeField').classList.toggle('hidden', !isBlack);
  $('#deviceListDescriptionField').classList.toggle('hidden', !isBlack);
  $('#deviceListReason').value = '';
  entryStatus(isBlack ? '提交前请确认封禁方向、时长与备注。' :
    '设备白名单按永久单个地址添加。本地白名单独立保留，不随设备操作修改。');
  $('#deviceListEntryForm').classList.remove('hidden');
  $('#deviceListEntryIp').focus();
}

function closeDeviceListEditor() {
  deviceLists.editing = null;
  $('#deviceListEntryForm').classList.add('hidden');
}

async function writeDeviceList(method, fields) {
  const result = await api(deviceListUrl(), {method,timeoutMs:60000,body:JSON.stringify({target_id:deviceLists.target.id,...fields})});
  deviceLists.rows = result.rows;
  closeDeviceListEditor();
  if (fields.ip) {
    const scope = deviceLists.scope;
    if (scope && !scope.subnet) {
      scope.ip = fields.ip;
      scope.create = false;
    }
    $('#deviceListsSearch').value = scope?.subnet ? '' : fields.ip;
  }
  const message = '防火墙已回读确认';
  const feedback = $('#listSyncFeedback');
  deviceStatus(message + '，正在更新主列表…');
  try {
    if (!result.published) {
      await api(`${deviceListBase}/refresh`, {method:'POST',body:'{}',timeoutMs:35000});
    }
    await loadLists();
    feedback.textContent = message + '，主列表已更新。';
    feedback.classList.remove('warn');
  } catch {
    feedback.textContent = message + '，主列表刷新失败，请点击重置核对，无需重复提交。';
    feedback.classList.add('warn');
  }
  deviceStatus(feedback.textContent);
}

function openDeviceList({type, ip = '', direction = 'src', create = false} = {}) {
  if (!requireToken()) return;
  if (deviceLists.busy) {
    $('#deviceListsDialog').showModal();
    return;
  }
  $('#deviceListsType').value = type || ($('.list-tab.active').dataset.listTab === 'white' ? 'whitelist' : 'blacklist');
  const subnet = validDeviceNetwork(ip);
  deviceLists.scope = ip ? {ip, subnet, direction, create} : null;
  deviceLists.supportsDst = false;
  $('#deviceListsSearch').value = subnet ? '' : ip;
  deviceLists.rows = [];
  deviceLists.enabled = false;
  deviceLists.target = null;
  closeDeviceListEditor();
  deviceStatus('正在读取防火墙设置…');
  $('#deviceListsDialog').showModal();
  deviceListRequest(async () => {
    const config = await api(`${deviceListBase}/settings`);
    deviceLists.target = config.target;
    deviceLists.supportsDst = Boolean(config.directions?.includes('dst'));
    deviceLists.enabled = config.write_enabled;
    if (!deviceLists.target) return deviceStatus('请先在同步配置中选择防火墙。');
    await readDeviceList(Boolean(ip || create));
    if (subnet) {
      deviceStatus('已从防火墙回读，修改设备条目不会更改本地网段。');
      return;
    }
    const found = deviceLists.rows.some(item => item.ip === ip && item.direction === direction);
    if (ip && !create && !found) {
      deviceStatus(`设备已无此${directionName(direction)}，请返回主列表点击重置同步。`);
    } else if (create && !found) {
      if (deviceLists.enabled) editDeviceListItem(null);
      else deviceStatus('手工写入已关闭，请开启后点击新增条目。');
    } else if (ip) {
      deviceStatus((create ? '设备已有此地址，请勿重复下发。' : '已核对设备条目。') +
        (deviceListType() === 'whitelist' ? '修改或删除设备条目不会删除本地白名单。' : '修改或删除仅作用于选中的方向。'));
    }
  });
}
deviceListsTrigger.addEventListener('click', () => openDeviceList());
createOnDevice.addEventListener('click', () => openDeviceList({create:true}));
$('#lists').addEventListener('click', event => {
  const button = event.target.closest('[data-manage-device]');
  if (!button) return;
  openDeviceList({type:button.dataset.manageDevice, ip:button.dataset.deviceIp, direction:button.dataset.direction, create:button.dataset.create === 'true'});
});
$('#deviceListsType').addEventListener('change', () => deviceListRequest(async () => {
  closeDeviceListEditor();
  deviceLists.rows = [];
  renderDeviceList();
  await readDeviceList(false);
}));
$('#deviceListsSearch').addEventListener('input', renderDeviceList);
$('#deviceListsRefresh').addEventListener('click', () => deviceListRequest(() => readDeviceList(true)));
$('#deviceListsCreate').addEventListener('click', () => editDeviceListItem(null));
$('#deviceListEntryCancel').addEventListener('click', closeDeviceListEditor);
$('#deviceListsWriteMode').addEventListener('click', () => {
  const enabled = !deviceLists.enabled;
  if (enabled && !confirm(`允许 Web 管理员手工写入防火墙 ${deviceLists.target.host} 的黑白名单？请确认该设备的账号已获得名单管理权限。`)) return;
  deviceListRequest(async () => {
    const result = await api(`${deviceListBase}/settings`, {
      method:'PUT',body:JSON.stringify({target_id:deviceLists.target.id,enabled}),
    });
    deviceLists.enabled = result.write_enabled;
    if (!enabled) closeDeviceListEditor();
    deviceStatus(enabled ? '手工写入已开启。每次提交都会从设备回读。' : '手工写入已关闭。');
  });
});
$('#deviceListsRows').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || deviceLists.busy || !deviceLists.enabled) return;
  if (button.dataset.deviceListEdit !== undefined) editDeviceListItem(deviceLists.rows[Number(button.dataset.deviceListEdit)]);
  if (button.dataset.deviceListDelete === undefined) return;
  const item = deviceLists.rows[Number(button.dataset.deviceListDelete)];
  const label = deviceListType() === 'blacklist' ? '黑名单' : '白名单';
  const reason = prompt(`从防火墙 ${deviceLists.target.host} 的${label}删除${directionName(item.direction)} ${item.ip}。${label === '白名单'?'保留本地白名单。':''}请输入操作原因。`)?.trim();
  if (reason) deviceListRequest(() => writeDeviceList('DELETE', {original_ip:item.ip,direction:item.direction,revision:item.revision,reason}));
});
$('#deviceListEntryForm').addEventListener('submit', event => {
  event.preventDefault();
  const ip = $('#deviceListEntryIp');
  const reason = $('#deviceListReason');
  const fields = {ip:ip.value.trim(),reason:reason.value.trim(),direction:$('#deviceListDirection').value};
  const scope = deviceLists.scope;
  let invalid;
  if (!validDeviceIp(fields.ip)) invalid = [ip, '请输入有效的 IPv4 地址。'];
  else if (scope?.subnet && !inDeviceNetwork(fields.ip, scope.ip)) invalid = [ip, `请输入 ${scope.ip} 内的单个地址。`];
  else if (!fields.reason) invalid = [reason, '请填写审计原因。'];
  if (deviceListType() === 'blacklist') {
    const age = $('#deviceListEntryAge');
    const description = $('#deviceListDescription');
    const value = age.value;
    fields.minutes = value ? Number(value) : null;
    fields.description = description.value.trim();
    if (!invalid && (age.validity.badInput || (value && !age.validity.valid))) {
      invalid = [age, '时长须为 1 至 525600 分钟的整数，留空表示永久。'];
    }
    if (!invalid && !/^[A-Za-z0-9_-]{1,63}$/.test(fields.description)) {
      invalid = [description, '设备备注须为 1 至 63 个字母、数字、下划线或连字符。'];
    }
  }
  if (invalid) {
    entryStatus(invalid[1]);
    invalid[0].focus();
    return;
  }
  const item = deviceLists.editing;
  if (item) Object.assign(fields,{original_ip:item.ip,revision:item.revision});
  const label = deviceListType() === 'blacklist' ? '黑名单' : '白名单';
  const direction = directionName(fields.direction);
  const change = item && item.ip !== fields.ip ? `将${direction} ${item.ip} 替换为 ${fields.ip}` : `提交${direction} ${fields.ip}`;
  const duration = fields.minutes ? `${fields.minutes} 分钟` : '永久';
  if (confirm(`确认在防火墙 ${deviceLists.target.host} 的${label}中${change}（${duration}）？`)) {
    entryStatus('正在核对设备名单并提交，请等待回读结果…');
    deviceListRequest(() => writeDeviceList(item ? 'PUT' : 'POST', fields), entryStatus);
  }
});
