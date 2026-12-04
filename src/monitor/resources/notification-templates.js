'use strict';

$('#notifications').insertAdjacentHTML('beforeend', `
  <article id="notificationTemplatePanel" class="panel notification-template-panel">
    <div class="panel-head"><h2>通知模板</h2><span>预览使用样例数据</span></div>
    <form id="notificationTemplateForm" class="notification-template-grid">
      <div>
        <label>通知类型<select id="notificationTemplateKind"></select></label>
        <label>通知正文<textarea id="notificationTemplateText" rows="11" required spellcheck="false"></textarea></label>
        <div class="notification-template-variables">
          <label>可用字段<select id="notificationTemplateVariable"></select></label>
          <button type="button" class="secondary" id="notificationTemplateInsert">插入字段</button>
        </div>
        <div class="row-actions">
          <button type="submit">保存模板</button>
          <button type="button" class="secondary" id="notificationTemplatePreview">预览</button>
          <button type="button" class="secondary" id="notificationTemplateReset">恢复默认</button>
        </div>
        <p id="notificationTemplateStatus" class="soc-muted" role="status"></p>
      </div>
      <div>
        <h3>消息预览</h3>
        <pre id="notificationTemplateOutput" class="probe-results" aria-live="polite"></pre>
      </div>
    </form>
  </article>`);

const notificationTemplateApi = '/api/v1/notification-templates';
const notificationTemplateKind = $('#notificationTemplateKind');
const notificationTemplateVariable = $('#notificationTemplateVariable');
const notificationTemplateText = $('#notificationTemplateText');
const notificationTemplateOutput = $('#notificationTemplateOutput');
const notificationTemplateForm = $('#notificationTemplateForm');
let notificationTemplates = [];
let notificationTemplateBusy = false;

const setNotificationTemplateStatus = text => { $('#notificationTemplateStatus').textContent = text; };
const selectedNotificationTemplate = () => notificationTemplates.find(item => item.kind === notificationTemplateKind.value);
function showNotificationTemplate() {
  const template = selectedNotificationTemplate();
  if (!template) return;
  notificationTemplateText.value = template.text;
  notificationTemplateVariable.replaceChildren(...template.variables.map(field => new Option(field.label + ' · ' + field.name, field.name)));
  notificationTemplateOutput.textContent = '点击「预览」查看企微消息样式。';
  setNotificationTemplateStatus(template.custom ? '当前使用自定义模板' : '当前使用系统默认模板');
}
async function notificationTemplateOperation(work) {
  if (notificationTemplateBusy) return;
  notificationTemplateBusy = true;
  const controls = [...notificationTemplateForm.querySelectorAll('button, select, textarea')];
  controls.forEach(control => { control.disabled = true; });
  try { await work(); }
  catch (error) { setNotificationTemplateStatus(error.message); }
  finally {
    notificationTemplateBusy = false;
    controls.forEach(control => { control.disabled = false; });
  }
}
async function loadNotificationTemplates() {
  if (!state.token) return;
  await notificationTemplateOperation(async () => {
    const previous = notificationTemplateKind.value;
    notificationTemplates = await api(notificationTemplateApi);
    notificationTemplateKind.replaceChildren(...notificationTemplates.map(item => new Option(item.name, item.kind)));
    if (notificationTemplates.some(item => item.kind === previous)) notificationTemplateKind.value = previous;
    showNotificationTemplate();
  });
}
const loadNotificationChannelsView = loaders.notifications;
loaders.notifications = () => Promise.all([loadNotificationChannelsView(), loadNotificationTemplates()]);

notificationTemplateKind.addEventListener('change', showNotificationTemplate);
$('#notificationTemplateInsert').addEventListener('click', () => {
  if (!selectedNotificationTemplate() || !notificationTemplateVariable.value) return;
  const token = `{{${notificationTemplateVariable.value}}}`;
  notificationTemplateText.setRangeText(token, notificationTemplateText.selectionStart, notificationTemplateText.selectionEnd, 'end');
  notificationTemplateText.focus();
});

async function previewNotificationTemplate() {
  const template = selectedNotificationTemplate();
  if (!template) return;
  const result = await api(`${notificationTemplateApi}/${template.kind}/preview`, {
    method:'POST', body:JSON.stringify({text:notificationTemplateText.value}),
  });
  notificationTemplateOutput.textContent = result.content;
}
$('#notificationTemplatePreview').addEventListener('click', () => notificationTemplateOperation(previewNotificationTemplate));

function updateNotificationTemplate(method) {
  const template = selectedNotificationTemplate();
  if (!template || !requireToken()) return;
  notificationTemplateOperation(async () => {
    const saved = await api(`${notificationTemplateApi}/${template.kind}`, {
      method, ...(method === 'PUT' ? {body:JSON.stringify({text:notificationTemplateText.value})} : {}),
    });
    notificationTemplates = notificationTemplates.map(item => item.kind === saved.kind ? saved : item);
    showNotificationTemplate();
    setNotificationTemplateStatus(method === 'PUT' ? '模板已保存，后续通知使用新格式。' : '已恢复系统默认模板。');
    await previewNotificationTemplate();
  });
}
notificationTemplateForm.addEventListener('submit', event => {
  event.preventDefault();
  updateNotificationTemplate('PUT');
});
$('#notificationTemplateReset').addEventListener('click', () => {
  if (selectedNotificationTemplate() && confirm('恢复当前通知类型的系统默认格式？')) updateNotificationTemplate('DELETE');
});
