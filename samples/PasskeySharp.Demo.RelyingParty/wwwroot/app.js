const el = id => document.getElementById(id);
let operation = null;
async function session() {
  const response = await fetch('/api/session', {credentials:'same-origin'});
  if (!response.ok) throw new Error('会话建立失败');
  const value = await response.json();
  el('site').textContent = 'Origin: ' + value.origin + ' · RP ID: ' + value.rpId;
  el('identity').textContent = value.account ? '当前登录：' + value.account : '尚未登录';
  return value;
}
async function post(path, value) {
  const state = await session();
  const response = await fetch(path, {method:'POST', credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-CSRF-TOKEN':state.csrfToken}, body:JSON.stringify(value)});
  const result = await response.json();
  if (!response.ok) throw new Error(result.title || '请求失败');
  return result;
}
async function begin(kind, discoverable=false) {
  operation = null;
  el('options').value = '';
  const result = await post('/api/' + kind + '/options', {account:discoverable ? null : el('account').value});
  operation = {kind, id:result.operationId};
  el('options').value = JSON.stringify(result);
  el('result').textContent = 'Options 已生成。请在本地客户端完成 ' + (kind === 'registration' ? 'register' : 'authenticate') + '。';
}
function action(id, handler) {
  el(id).onclick = async () => {
    el(id).disabled = true;
    try { await handler(); } catch (error) { el('result').textContent = error.message; }
    finally { el(id).disabled = false; }
  };
}
action('register', () => begin('registration'));
action('authenticate', () => begin('authentication'));
action('discover', () => begin('authentication',true));
action('copy', () => navigator.clipboard.writeText(el('options').value));
action('finish', async () => {
  if (!operation) throw new Error('请先获取 options');
  const selected = operation;
  operation = null;
  const result = await post('/api/' + selected.kind + '/complete', {operationId:selected.id, credential:JSON.parse(el('response').value)});
  el('result').textContent = JSON.stringify(result,null,2);
  await session();
});
session().catch(error => { el('result').textContent=error.message; });
