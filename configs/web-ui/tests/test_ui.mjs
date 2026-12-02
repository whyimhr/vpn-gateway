// UI checks: headless Chrome over CDP, Node ≥ 22 (built-in WebSocket), no npm.
// Mock API — tests/mock_server.py (127.0.0.1 only).
//   node tests/test_ui.mjs
// Not part of CI: needs Chrome. Run manually after editing index.html.
// Exit code: 0 — all checks passed, 1 — some failed.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const INDEX = join(HERE, '..', process.env.INDEX || 'index.html');
const CHROME = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const PORT = 8765, DBG = 9333, BASE = `http://127.0.0.1:${PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
let fails = 0, total = 0;
const check = (name, ok, detail = '') => { total++; if (!ok) fails++; console.log(`${ok ? 'OK  ' : 'FAIL'} ${name}${detail !== '' && !ok ? ` — ${JSON.stringify(detail)}` : ''}`); };

const profile = mkdtempSync(join(tmpdir(), 'vg-ui-chrome-'));
const mock = spawn('python3', [join(HERE, 'mock_server.py'), String(PORT), INDEX], { stdio: 'inherit' });
const chrome = spawn(CHROME, ['--headless=new', `--remote-debugging-port=${DBG}`, `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', '--disable-extensions', 'about:blank'], { stdio: 'ignore' });
const cleanup = () => { try { chrome.kill(); } catch {} try { mock.kill(); } catch {} try { rmSync(profile, { recursive: true, force: true }); } catch {} };

async function cdp() {
  for (let i = 0; i < 50; i++) {
    try { const r = await fetch(`http://127.0.0.1:${DBG}/json/new?about:blank`, { method: 'PUT' }); if (r.ok) return (await r.json()).webSocketDebuggerUrl; } catch {}
    await sleep(200);
  }
  throw new Error('chrome devtools not reachable');
}

const errors = [];
let ws, seq = 0; const pending = new Map();
function send(method, params = {}) {
  const id = ++seq; ws.send(JSON.stringify({ id, method, params }));
  return new Promise((res, rej) => pending.set(id, { res, rej }));
}
async function ev(expr) {
  const r = await send('Runtime.evaluate', { expression: `(async()=>{${expr}})()`, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}
async function open(scenario = 'etalon', extra = '') {
  await fetch(`${BASE}/__set?s=${scenario}${extra}`);
  await send('Page.navigate', { url: `${BASE}/` });
  await sleep(800);
}
const go = async hash => { await ev(`location.hash=${JSON.stringify(hash)}`); await sleep(400); };
const mainText = () => ev(`return document.getElementById('main').innerText`);
const last = async () => (await fetch(`${BASE}/__last`)).json();
const click = sel => ev(`const e=document.querySelector(${JSON.stringify(sel)}); if(!e) return false; e.click(); return true`);
const submit = async (sel, values) => {
  await ev(`const f=document.querySelector(${JSON.stringify(sel)}); const v=${JSON.stringify(values)};
    for(const k in v){ f.elements[k].value=v[k]; f.elements[k].dispatchEvent(new Event('input',{bubbles:true})); } f.requestSubmit();`);
  await sleep(300);
};
const PAGES = ['#/overview', '#/clients', '#/connections', '#/connections/demo-slot', '#/connections/amnezia', '#/connections/tor', '#/routing', '#/activity'];

try {
  // ── File ──
  const html = readFileSync(INDEX, 'utf8'), pageJs = join(profile, 'page.js');
  writeFileSync(pageJs, html.match(/<script>([\s\S]*)<\/script>/)[1]);
  const nc = spawnSync(process.execPath, ['--check', pageJs], { encoding: 'utf8' });
  check('node --check of the page script', nc.status === 0, nc.stderr);
  check('no external resources', !/<script\b[^>]*\bsrc\s*=/i.test(html) && !/<link\b/i.test(html) && !/url\(\s*['"]?https?:/i.test(html));
  check('no inline handlers: data never becomes code', !/\son[a-z]+\s*=\s*["'`]/i.test(html));
  check('all text is English', !/[\u0430-\u044f\u0451]/i.test(html), html.match(/.{0,30}[\u0430-\u044f\u0451].{0,30}/i)?.[0]);
  check('lang="en"', /<html lang="en">/.test(html));

  ws = new WebSocket(await cdp());
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.rej(new Error(d.error.message)) : p.res(d.result); }
    if (d.method === 'Runtime.exceptionThrown') errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  };
  await send('Runtime.enable'); await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

  // ── Data output: subscription names as text only ──
  await open('xss', '&cfg=xss');
  for (const h of PAGES) await go(h);
  await go(`#/connections/${encodeURIComponent(await ev(`return Object.keys(S.subs)[0]`))}`);
  const x = await ev(`return {xss:window.__xss||null,slot:window.__xss_slot||null,text:document.getElementById('main').innerText,
    bad:document.querySelectorAll('main img,main svg[onload],main [onerror],main [onclick]').length}`);
  check('XSS: code from names did not run', !x.xss && !x.slot, x);
  check('XSS: no elements from data in the markup', x.bad === 0, x.bad);
  check('XSS: node name shown as text', x.text.includes('<img src=x'));
  await go('#/activity');
  check('XSS: history shown as text', (await mainText()).includes('<img src=x'));
  await go('#/routing');
  check('XSS: exclusions shown as text', await ev(`return !document.querySelector('main img')`));

  // ── Overview ──
  await open();
  let t = await mainText();
  check('Overview: groups, clients, chain', t.includes('Group A') && t.includes('vpn-router-downloads') && t.includes('demo-slot'), t);
  check('Overview: no problem banner when healthy', await ev(`return !document.querySelector('.problem')`));
  await ev(`const s=document.getElementById('sw-group_0'); s.value='demo-slot'; s.dispatchEvent(new Event('change',{bubbles:true}))`);
  await sleep(300);
  let w = await last();
  check('Route: POST switch with the chosen VPN', w?.path === '/api/groups/group_0/switch' && w.body?.vpn === 'demo-slot', w);
  check('Route: group shown as pinned', (await mainText()).includes('Pinned'));
  await ev(`const s=document.getElementById('sw-group_0'); s.value=''; s.dispatchEvent(new Event('change',{bubbles:true}))`);
  await sleep(300);
  w = await last();
  check('Route: Automatic clears the pin', w?.path === '/api/groups/group_0/switch' && w.body?.vpn === null, w);
  await click('[data-act=edit-group][data-gid=group_0]'); await sleep(200);
  await click('[data-act=gmove][data-i="1"][data-d="-1"]'); await sleep(100);
  await submit('form[data-submit=save-group]', {}); w = await last();
  check('Group edit: new order saved', w?.path === '/api/groups/group_0' && w.body?.vpns?.[0] === 'demo-slot', w);
  check('Group edit: panel closed', await ev(`return !document.getElementById('panel').open`));
  check('Group edit: notifications on by default', w?.body?.notify === true, w);
  await click('[data-act=edit-group][data-gid=group_0]'); await sleep(200);
  await ev(`const c=document.querySelector('form[data-submit=save-group] input[name=notify]'); c.checked=false; c.dispatchEvent(new Event('input',{bubbles:true}))`);
  await submit('form[data-submit=save-group]', {}); w = await last();
  check('Group notifications can be turned off', w?.path === '/api/groups/group_0' && w.body?.notify === false, w);
  check('Group marked Notifications off', (await mainText()).includes('Notifications off'));

  // ── Groups: default group, UDP required and No bypass flags, create and delete ──
  await open();
  const groupText = gid => ev(`return document.querySelector('[data-gid=${gid}]').closest('section').innerText`);
  const tick = (sel, on, evt = 'change') => ev(`const c=document.querySelector(${JSON.stringify(sel)}); c.checked=${on}; c.dispatchEvent(new Event('${evt}',{bubbles:true}))`);
  t = await groupText('group_3');
  check('Both flags — a single Full protection badge', t.includes('Full protection') && !t.includes('UDP required') && !t.includes('No bypass'), t);
  t = await groupText('group_0');
  check('UDP required badge', t.includes('UDP required') && !t.includes('Full protection'), t);
  t = await groupText('group_1');
  check('No bypass badge', t.includes('No bypass') && !t.includes('UDP required'), t);
  check('Default group: badge, no delete button; other groups can be deleted', (await groupText('group_0')).includes('Default')
    && await ev(`return !document.querySelector('[data-act=del-group][data-gid=group_0]') && !!document.querySelector('[data-act=del-group][data-gid=group_1]')`));
  check('Chain shows a VPN without UDP', (await groupText('group_2')).includes('no UDP'));
  await click('[data-act=edit-group][data-gid=group_2]'); await sleep(200);
  t = await ev(`return document.getElementById('panel').innerText`);
  check('Edit: UDP of each VPN from /vpns', t.includes('UDP yes') && t.includes('UDP unknown') && t.includes('UDP no'), t);
  await ev(`document.getElementById('panel').close()`);
  await click('[data-act=add-group]'); await sleep(200);
  check('New group: tor selectable without UDP required', await ev(`return !!document.querySelector('#gadd option[value=tor]')`));
  await tick('#panel input[name=udp]', true); await sleep(100);
  check('New group: tor unavailable with UDP required', await ev(`return !document.querySelector('#gadd option[value=tor]') && document.querySelector('#panel input[name=udp]').checked`));
  await click('[data-act=gadd]'); await sleep(100);
  await submit('form[data-submit=save-group]', { name: 'Lab group 7' }); w = await last();
  check('New group: create POST with both flags', w?.path === '/api/groups' && w.body?.name === 'Lab group 7' && w.body?.udp_required === true
    && w.body?.no_bypass === false && !('full_protection' in (w.body || {})) && JSON.stringify(w.body?.vpns) === '["amnezia"]', w);
  t = await groupText('group_4');
  check('New group: shown, not the default', t.includes('Lab group 7') && t.includes('UDP required') && !t.includes('Default'), t);
  await go('#/routing'); await click('[data-act=add-exc]'); await sleep(200);
  check('Exclusions: all groups listed, including new ones', await ev(`return [...document.querySelectorAll('#panel input[name=group]')].map(x=>x.value).join()`) === 'group_0,group_1,group_2,group_3,group_4');
  await ev(`document.getElementById('panel').close()`);
  await go('#/overview');
  await click('[data-act=del-group][data-gid=group_4]'); await sleep(200);
  check('Group delete: confirmation first', await ev(`return document.getElementById('confirm').open && document.getElementById('c-text').textContent.includes('default group')`));
  await ev(`document.getElementById('confirm').close('yes')`); await sleep(300); w = await last();
  check('Group delete: DELETE', w?.method === 'DELETE' && w.path === '/api/groups/group_4', w);
  check('Group delete: row removed', !(await mainText()).includes('Lab group 7'));
  await click('[data-act=edit-group][data-gid=group_1]'); await sleep(200);
  await tick('#panel input[name=udp]', true); await sleep(100);
  check('Edit: tor in a UDP required group chain — warning', (await ev(`return document.getElementById('panel').innerText`)).includes('Tor has no UDP'));
  await submit('form[data-submit=save-group]', {}); w = await last();
  check('Edit: server rejection shown in a toast, panel stays open', w?.body?.udp_required === true
    && (await ev(`return document.getElementById('toast').innerText`)).includes('tor cannot be used') && await ev(`return document.getElementById('panel').open`), w);
  await ev(`document.getElementById('panel').close()`);
  await click('[data-act=edit-group][data-gid=group_0]'); await sleep(200);
  await tick('#panel input[name=no_bypass]', true, 'input');
  await submit('form[data-submit=save-group]', {}); w = await last();
  check('Edit: No bypass plus UDP required — Full protection badge', w?.path === '/api/groups/group_0' && w.body?.udp_required === true && w.body?.no_bypass === true
    && (await groupText('group_0')).includes('Full protection'), w);
  check('Route of a UDP required group: no tor', await ev(`return !document.querySelector('#sw-group_0 option[value=tor]') && !!document.querySelector('#sw-group_1 option[value=tor]')`));
  // Clearing UDP required on a protected client's group (vpn-router-secure, router) — confirmation
  await click('[data-act=edit-group][data-gid=group_0]'); await sleep(200);
  await tick('#panel input[name=udp]', false); await sleep(100);
  await submit('form[data-submit=save-group]', {}); await sleep(200);
  check('Clearing UDP required: confirmation lists protected clients', await ev(`return document.getElementById('confirm').open
    && document.getElementById('c-text').textContent.includes('vpn-router-secure') && document.getElementById('c-text').textContent.includes('refused')`));
  await ev(`document.getElementById('confirm').close('no')`); await sleep(200);
  check('Clearing UDP required: cancel sends nothing, panel stays open', await last() === null && await ev(`return document.getElementById('panel').open`));
  await submit('form[data-submit=save-group]', {}); await sleep(200);
  await ev(`document.getElementById('confirm').close('yes')`); await sleep(300); w = await last();
  check('Clearing UDP required: POST after confirmation', w?.path === '/api/groups/group_0' && w.body?.udp_required === false, w);
  await go('#/clients');
  check('Clearing UDP required: protected client is now refused', (await ev(`return [...document.querySelectorAll('main tbody tr')].find(r=>r.innerText.includes('vpn-router-secure'))?.innerText||''`)).includes('Connections refused: Group A'));
  await go('#/overview');
  await click('[data-act=edit-group][data-gid=group_2]'); await sleep(200);
  await tick('#panel input[name=default]', true, 'input');
  await submit('form[data-submit=save-group]', {}); w = await last();
  check('Default group: POST with default, badge and delete button move', w?.path === '/api/groups/group_2' && w.body?.default === true
    && (await groupText('group_2')).includes('Default') && !(await groupText('group_0')).includes('Default')
    && await ev(`return !document.querySelector('[data-act=del-group][data-gid=group_2]') && !!document.querySelector('[data-act=del-group][data-gid=group_0]')`), w);

  // ── Clients ──
  const row = name => ev(`return [...document.querySelectorAll('main tbody tr')].find(r=>r.innerText.includes(${JSON.stringify(name)}))?.innerText||''`);
  await open(); await go('#/clients');
  t = await mainText();
  check('Clients: every client kind', ['vpn-router-downloads', 'CI runner', 'ci-runner', '192.168.1.20', 'vpn-router-games', 'vpn-router-private',
    'vpn-router-secure', 'vpn-router-legacy', 'tun', 'redsocks', 'Private'].every(s => t.includes(s)), t);
  check('Clients: tun in a group whose VPN has no UDP — warning', t.includes('UDP and DNS do not work: tor has no UDP'), t);
  check('Clients: redsocks in a UDP required group — warning', (await row('vpn-router-downloads')).includes('UDP and DNS go around the tunnel'));
  check('Clients: refused client — warning in the row', (await row('vpn-router-legacy')).includes('Connections refused: Group C has no UDP required'));
  check('Clients: Protection — owner, router, group', (await row('vpn-router-private')).includes('Full') && (await row('vpn-router-secure')).includes('router')
    && (await row('CI runner')).includes('No bypass') && (await row('vpn-router-games')).includes('None'));
  t = await row('vpn-router-downloads');
  check('Clients: traffic ↑/↓ with units', t.includes('↑ 50 MB') && t.includes('↓ 3.0 GB') && (await row('CI runner')).includes('↑ 1.5 KB'), t);
  check('Clients: since caption', (await mainText()).includes('Traffic since'));
  const opts = () => ev(`return [...document.querySelectorAll('#panel select[name=group] option')].map(o=>o.value).join()`);
  await click('[data-act=edit-client][data-id="172.22.31.13"]'); await sleep(200);
  check('Client with full protection: flag on, No bypass on and disabled', await ev(`const f=document.querySelector('#panel input[name=full]'), c=document.querySelector('#panel input[name=no_bypass]');
    return f.checked && !f.disabled && c.checked && c.disabled`));
  check('Client with full protection: only UDP required groups', await opts() === ',group_0,group_3', await opts());
  await ev(`document.getElementById('panel').close()`);
  await click('[data-act=edit-client][data-id="172.22.31.14"]'); await sleep(200);
  check('Router-protected client: flag on and disabled, with a note', await ev(`const f=document.querySelector('#panel input[name=full]'); return f.checked && f.disabled
    && document.getElementById('panel').innerText.includes('VPN_CLIENT_FULL_PROTECTION')`));
  await ev(`document.getElementById('panel').close()`);
  await click('[data-act=edit-client][data-id="172.22.31.15"]'); await sleep(200);
  t = await ev(`return document.getElementById('panel').innerText`);
  check('Refused client: warning in the panel and a way out', t.includes('Connections refused: Group C has no UDP required') && t.includes('Save to move the client to Group A'), t);
  check('Refused client: Default offered, the default group has UDP required', await opts() === ',group_0,group_3', await opts());
  await submit('form[data-submit=save-client]', {}); w = await last();
  check('Refused client: Save moves it to a UDP required group', w?.path === '/api/clients/172.22.31.15' && w.body?.group === 'group_0' && w.body?.full_protection === true, w);
  check('Mock: protected client rule to a group without UDP required — 400', await ev(`return (await fetch('/api/clients/172.22.31.13',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({group:'group_2'})})).status`) === 400);
  const pickGroup = v => ev(`const s=document.querySelector('#panel select[name=group]'); s.value=${JSON.stringify(v)}; s.dispatchEvent(new Event('change',{bubbles:true}))`);
  await click('[data-act=edit-client][data-id="ci-runner"]'); await sleep(200);
  check('Client without a rule: Default with the default group', await ev(`return document.querySelector('#panel select[name=group]').selectedOptions[0].textContent`) === 'Default (Group A)');
  await pickGroup('group_3'); await sleep(100);
  check('Client: choosing a strict group turns on No bypass', await ev(`const c=document.querySelector('#panel input[name=no_bypass]'); return c.checked && c.disabled`));
  await submit('form[data-submit=save-client]', {}); w = await last();
  check('Client: group change — rule POST', w?.path === '/api/clients/ci-runner' && w.body?.group === 'group_3' && w.body?.no_bypass === true && w.body?.name === 'CI runner', w);
  t = await row('CI runner');
  check('Client: rule shown in the table', t.includes('Private') && t.includes('rule'), t);
  await click('[data-act=edit-client][data-id="ci-runner"]'); await sleep(200);
  await pickGroup(''); await sleep(100);
  await submit('form[data-submit=save-client]', {}); w = await last();
  check('Client: Default clears the rule', w?.path === '/api/clients/ci-runner' && w.body?.group === null, w);
  await click('[data-act=edit-client][data-id="ci-runner"]'); await sleep(200);
  await tick('#panel input[name=full]', true); await sleep(100);
  check('Full protection: only UDP required groups, the UDP required default kept, No bypass disabled', await opts() === ',group_0,group_3'
    && await ev(`const c=document.querySelector('#panel input[name=no_bypass]'); return document.querySelector('#panel select[name=group]').value==='' && c.checked && c.disabled`), await opts());
  await submit('form[data-submit=save-client]', {}); w = await last();
  check('Full protection: flag POST without a rule', w?.path === '/api/clients/ci-runner' && w.body?.full_protection === true && w.body?.group === null, w);
  check('Full protection: shown in the table', (await row('CI runner')).includes('Full'));
  await click('[data-act=edit-client][data-id="ci-runner"]'); await sleep(200);
  await click('[data-act=del-client]'); await sleep(200);
  check('Client delete: confirmation mentions the label', await ev(`return document.getElementById('confirm').open && document.getElementById('c-text').textContent.includes('label')`));
  await ev(`document.getElementById('confirm').close('yes')`); await sleep(300); w = await last();
  check('Client delete: DELETE', w?.method === 'DELETE' && w.path === '/api/clients/ci-runner', w);
  check('Client delete: row removed', !(await mainText()).includes('CI runner'));

  await open('nocand');
  check('Failure: problem banner links to the connection', await ev(`const p=document.querySelector('.problem a'); return !!p && p.getAttribute('href').includes('demo-slot')`));

  // ── Connections ──
  await open(); await go('#/connections');
  t = await mainText();
  check('Connections: all types', ['Xray', 'AmneziaWG', 'Tor'].every(s => t.includes(s)), t);
  check('Connections: UDP yes/unknown/no for each VPN', (await row('AmneziaWG')).includes('Yes') && (await row('demo-slot')).includes('Unknown')
    && (await row('Tor')).includes('No'), t);
  check('Connections: VPN traffic', (await row('AmneziaWG')).includes('↑ 1.5 GB') && (await row('AmneziaWG')).includes('↓ 20 GB') && (await row('demo-slot')).includes('↑ 300 MB'));
  check('Connections: UDP and since hints', t.includes('unknown until the next check') && t.includes('Traffic since'), t);
  await click('[data-act=add-conn]'); await sleep(200);
  check('Add connection: three types', await ev(`return document.querySelectorAll('#panel .type').length`) === 3);
  await click('[data-act=add-xray]'); await sleep(200);
  await submit('form[data-submit=create-slot]', { name: 'New', url: 'https://sub.invalid/x' }); w = await last();
  check('Add connection: create POST', w?.path === '/subscriptions' && w.body?.name === 'New', w);

  await open(); await go('#/connections/demo-slot');
  t = await mainText();
  check('Xray: nodes, states, container and image', t.includes('Node-7') && t.includes('Alive') && t.includes('Dead') && t.includes('vpn-gateway-vpn-xray'), t);
  check('Card: UDP with hint, and traffic', t.includes('Unknown') && t.includes('unknown again after a node switch') && t.includes('↑ 300 MB · ↓ 4.0 GB'), t);
  const order = () => ev(`return [...document.querySelectorAll('main table tbody tr td:first-child')].map(td=>td.innerText.trim()).filter(x=>/^\\d+$/.test(x)).slice(0,3).join()`);
  const before = await order();
  await click('[data-act=sort-nodes][data-k=ping_ms]'); await sleep(100);
  check('Sort TCP: ascending', await order() === '0,1,2' && await ev(`return !!document.querySelector('th[aria-sort=ascending]')`));
  await click('[data-act=sort-nodes][data-k=ping_ms]'); await sleep(100);
  check('Sort TCP: descending', await order() === '20,19,18');
  await click('[data-act=sort-nodes][data-k=deep_ms]'); await sleep(100);
  check('Sort Latency: alive first, nodes without a value last', await order() === '7,9,0');
  await click('[data-act=sort-nodes][data-k=deep_ms]'); await sleep(100);
  check('Sort Latency: descending keeps alive nodes first', await order() === '9,7,0');
  await click('[data-act=sort-nodes][data-k=deep_ms]'); await sleep(100);
  check('Sort: third click restores subscription order', await order() === before);
  await click('[data-act=del-url]'); await sleep(200);
  check('Source delete: confirmation first', await ev(`return document.getElementById('confirm').open`));
  await last();
  await ev(`document.getElementById('confirm').close('no')`); await sleep(200);
  check('Source delete: cancel sends nothing', await last() === null);
  await click('[data-act=use-node][data-dead="1"]'); await sleep(200);
  check('Dead node: warning in the confirmation', await ev(`return document.getElementById('c-text').textContent.includes('did not pass')`));
  await ev(`document.getElementById('confirm').close('yes')`); await sleep(300); w = await last();
  check('Node select: POST select', !!w?.path.endsWith('/select') && Number.isInteger(w.body?.index), w);

  await open(); await go('#/connections/amnezia');
  await click('[data-act=save-cfg]'); await sleep(200);
  check('Amnezia: hidden keys are not sent', (await ev(`return document.getElementById('toast').innerText`)).includes('hidden'));
  await go('#/connections/tor');
  check('Tor: config loaded', (await ev(`return document.querySelector('main textarea').value`)).includes('SocksPort'));

  // ── Routing ──
  await open(); await go('#/routing');
  await submit('form[data-submit=check]', { ip: '203.0.113.10' });
  t = await mainText();
  check('Address check: result text', ['bypasses the VPN', 'Example services', 'Group A'].every(s => t.includes(s)), t);
  await submit('form[data-submit=check]', { ip: 'nope' });
  check('Address check: error shown', (await mainText()).includes('Not a valid'));
  await click('[data-act=add-exc]'); await sleep(200);
  await ev(`const f=document.querySelector('form[data-submit=save-exc]'); f.all.checked=false; f.all.dispatchEvent(new Event('change',{bubbles:true}));
    f.querySelector('input[value=group_1]').checked=true; f.elements.name.value='<b>x</b>'; f.elements.cidrs.value='10.99.99.0/24'; f.requestSubmit();`);
  await sleep(300); w = await last();
  check('New list: groups in the request', w?.path === '/exclusions' && JSON.stringify(w.body?.groups) === '["group_1"]', w);
  t = await mainText();
  check('New list: name as text, group shown', t.includes('<b>x</b>') && t.includes('Group B'), t);

  // ── Input survives a refresh ──
  await go('#/routing');
  await ev(`const i=document.querySelector('form[data-submit=check] input'); i.value='1.2.3.4'; i.dispatchEvent(new Event('input',{bubbles:true}));`);
  await ev(`await refresh(true)`);
  check('Input survives a re-render', await ev(`return document.querySelector('form[data-submit=check] input').value`) === '1.2.3.4');

  // ── Data error is visible ──
  await open('error');
  check('Load failure shown', (await ev(`return document.getElementById('foot-updated').textContent`)).includes('Update failed'));

  // ── Theme ──
  await open();
  check('Theme: three equal-width segments', await ev(`return new Set([...document.querySelectorAll('.seg button')].map(b=>b.offsetWidth)).size`) === 1);
  await click('.seg [data-v=light]');
  check('Theme: light', await ev(`return document.documentElement.dataset.theme`) === 'light');
  await click('.seg [data-v=""]');
  check('Theme: system', await ev(`return document.documentElement.dataset.theme===undefined`));

  // ── Width ──
  await send('Emulation.setDeviceMetricsOverride', { width: 1024, height: 768, deviceScaleFactor: 1, mobile: false });
  for (const h of PAGES) {
    await go(h);
    const sw = await ev(`return document.getElementById('main').scrollWidth-document.getElementById('main').clientWidth`);
    check(`1024 px, ${h}: no horizontal scroll`, sw <= 0, sw);
  }

  check('no JS errors on the page', errors.length === 0, errors);
} catch (e) {
  check('run without exceptions', false, String(e));
} finally {
  cleanup();
}
console.log(`\n${total - fails}/${total} passed`);
process.exit(fails ? 1 : 0);
