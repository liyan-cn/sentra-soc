'use strict';

const deviceListsTrigger = document.createElement('button');
deviceListsTrigger.id = 'openDeviceLists';
deviceListsTrigger.className = 'secondary';
deviceListsTrigger.textContent = '管理防火墙名单';
$('#addWhitelist').after(deviceListsTrigger);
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
      <div class="device-lists-summary">
        <p id="deviceListsStatus" role="status"></p>
        <span id="deviceListsCount"></span>
      </div>
      <form id="deviceListEntryForm" class="hidden" novalidate>
        <h3 id="deviceListEntryTitle"></h3>
        <div class="soc-form-grid">
          <label>源 IPv4 <input id="deviceListEntryIp" required maxlength="15" placeholder="192.0.2.10" inputmode="decimal"></label>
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

const deviceLists = {target:null, rows:[], enabled:false, editing:null, busy:false};
const deviceListBase = '/api/v1/firewall-lists';
const deviceListType = () => $('#deviceListsType').value;
const deviceListUrl = () => `${deviceListBase}/${deviceListType()}`;
const deviceStatus = message => { $('#deviceListsStatus').textContent = message; };
const entryStatus = message => { $('#deviceListEntryStatus').textContent = message; };
const validDeviceIp = value => /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value) &&
  value.split('.').every(part => Number(part) <= 255);

function renderDeviceList() {
  const filter = $('#deviceListsSearch').value.trim();
  const canWrite = deviceLists.enabled && !deviceLists.busy;
  $('#deviceListsTarget').textContent = deviceLists.target ?
    `${deviceLists.target.name} · ${deviceLists.target.host} · ${deviceLists.enabled ? '手工写入已开启' : '手工写入已关闭'}` : '请先选择已登记的防火墙';
  $('#deviceListsWriteMode').textContent = deviceLists.enabled ? '关闭手工写入' : '开启手工写入';
  $('#deviceListsWriteMode').disabled = !deviceLists.target || deviceLists.busy;
  $('#deviceListsRefresh').disabled = !deviceLists.target || deviceLists.busy;
  $('#deviceListsType').disabled = deviceLists.busy;
  $('#deviceListsCreate').disabled = !canWrite;
  $('#deviceListEntryForm [type=submit]').disabled = !canWrite;
  const rows = deviceLists.rows.map((item, index) => ({item, index})).filter(({item}) => item.ip.includes(filter));
  $('#deviceListsCount').textContent = filter ? `匹配 ${rows.length} / 共 ${deviceLists.rows.length} 条` : `共 ${rows.length} 条`;
  $('#deviceListsRows').innerHTML = rows.length ? rows.map(({item,index}) => `<tr>
    <td>${esc(item.ip)}</td><td>${item.direction === 'src' ? '源地址' : '目的地址'}</td>
    <td>${esc(item.protocol)}</td><td>${item.permanent ? '永久' : esc(item.age_time) + ' 分钟'}</td>
    <td>${esc(item.description || '—')}</td><td>${item.editable && canWrite ?
    `<div class="row-actions"><button class="secondary" data-device-list-edit="${index}">修改</button><button class="danger" data-device-list-delete="${index}">删除</button></div>` : '—'}</td></tr>`).join('') : empty(6, '没有匹配的设备名单条目');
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
  const result = await api(`${deviceListUrl()}?${query}`);
  deviceLists.rows = result.rows;
  deviceLists.enabled = result.write_enabled;
  deviceStatus(refresh ? '已从设备读取并核对名单条数。' : '当前显示最近同步的名单。');
}

function editDeviceListItem(item) {
  const isBlack = deviceListType() === 'blacklist';
  deviceLists.editing = item;
  $('#deviceListEntryTitle').textContent = item ? '修改设备条目' : '新增设备条目';
  const searchIp = $('#deviceListsSearch').value.trim();
  $('#deviceListEntryIp').value = item?.ip || (validDeviceIp(searchIp) ? searchIp : '');
  $('#deviceListEntryAge').value = item && !item.permanent ? item.age_time : '';
  $('#deviceListDescription').value = item?.description || 'Monitor_manual';
  $('#deviceListEntryAgeField').classList.toggle('hidden', !isBlack);
  $('#deviceListDescriptionField').classList.toggle('hidden', !isBlack);
  $('#deviceListReason').value = '';
  entryStatus('');
  $('#deviceListEntryForm').classList.remove('hidden');
  $('#deviceListEntryIp').focus();
}

function closeDeviceListEditor() {
  deviceLists.editing = null;
  $('#deviceListEntryForm').classList.add('hidden');
}

async function writeDeviceList(method, fields) {
  const result = await api(deviceListUrl(), {method,body:JSON.stringify({target_id:deviceLists.target.id,...fields})});
  deviceLists.rows = result.rows;
  closeDeviceListEditor();
  deviceStatus('操作成功，已从目标防火墙回读确认。');
}

deviceListsTrigger.addEventListener('click', () => {
  if (!requireToken()) return;
  $('#deviceListsType').value = $('.list-tab.active').dataset.listTab === 'white' ? 'whitelist' : 'blacklist';
  $('#deviceListsSearch').value = '';
  deviceLists.rows = [];
  deviceLists.enabled = false;
  deviceLists.target = null;
  closeDeviceListEditor();
  deviceStatus('正在读取防火墙设置…');
  $('#deviceListsDialog').showModal();
  deviceListRequest(async () => {
    const config = await api(`${deviceListBase}/settings`);
    deviceLists.target = config.target;
    deviceLists.enabled = config.write_enabled;
    if (deviceLists.target) await readDeviceList(false);
    else deviceStatus('请先在同步配置中选择防火墙。');
  });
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
  const reason = prompt(`从 ${deviceLists.target.host} 删除 ${item.ip}。请输入操作原因。`)?.trim();
  if (reason) deviceListRequest(() => writeDeviceList('DELETE', {original_ip:item.ip,revision:item.revision,reason}));
});
$('#deviceListEntryForm').addEventListener('submit', event => {
  event.preventDefault();
  const ip = $('#deviceListEntryIp');
  const reason = $('#deviceListReason');
  const fields = {ip:ip.value.trim(),reason:reason.value.trim()};
  let invalid;
  if (!validDeviceIp(fields.ip)) invalid = [ip, '请输入有效的源 IPv4 地址。'];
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
  if (confirm(`将 ${fields.ip} 提交至 ${deviceLists.target.host} 的${label}？`)) {
    entryStatus('正在核对设备名单并提交，请等待回读结果…');
    deviceListRequest(() => writeDeviceList(item ? 'PUT' : 'POST', fields), entryStatus);
  }
});
