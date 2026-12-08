const logEl = document.getElementById('log');
const dot = document.getElementById('dot');
const statusText = document.getElementById('statusText');
const portInfo = document.getElementById('portInfo');
const apBody = document.querySelector('#apTable tbody');
const apCount = document.getElementById('apCount');
const clientCount = document.getElementById('clientCount');
const clientBody = document.querySelector('#clientTable tbody');
const crashBanner = document.getElementById('crashBanner');
const ownConfirm = document.getElementById('ownConfirm');
const atkBox = document.querySelector('.btns.danger');
const helpText = document.getElementById('helpText');
const helpDefault = helpText.textContent;

const aps = new Map();          // bssid -> {idx,rssi,channel,essid,dtype,vendor}
let apOrder = [];               // bssid insertion order = marauder index
const clients = new Map();      // devMac -> {mac,dtype,peer,ts}
const filters = {};
document.querySelectorAll('.filters input').forEach(cb=>{
  filters[cb.dataset.f]=cb.checked;
  cb.addEventListener('change',()=>{filters[cb.dataset.f]=cb.checked; applyFilters();});
});

// ---------- live hover help ----------
function bindHelp(root){
  root.querySelectorAll('[data-help]').forEach(el=>{
    if(el.dataset.helpBound) return;
    el.dataset.helpBound='1';
    el.addEventListener('mouseenter',()=>{ helpText.textContent = el.dataset.help; });
    el.addEventListener('focus',()=>{ helpText.textContent = el.dataset.help; });
    el.addEventListener('mouseleave',()=>{ helpText.textContent = helpDefault; });
    el.addEventListener('blur',()=>{ helpText.textContent = helpDefault; });
  });
}
bindHelp(document);

let ws, retry=0;
function connect(){
  ws = new WebSocket(`ws://${location.host}/ws`);
  ws.onopen = ()=>{ retry=0; };
  ws.onclose = ()=>{ setConn(false); setTimeout(connect, Math.min(3000,500*(++retry))); };
  ws.onmessage = ev=>handle(JSON.parse(ev.data));
}
function setConn(on){
  dot.className = 'dot '+(on?'on':'off');
  statusText.textContent = on?'board connected':'waiting for board…';
}
function send(cmd){
  if(ws && ws.readyState===1){ ws.send(JSON.stringify({cmd})); pushLine({kind:'line',raw:'> '+cmd,ts:now()}); }
}
function now(){return new Date().toLocaleTimeString('en-US',{hour12:false});}

function handle(e){
  if(e.kind==='ap') upsertAp(e);
  if(e.kind==='station' && e.bssid && !e.grp) upsertClient(e);
  if(e.kind==='crash'){ crashBanner.classList.remove('hidden'); crashBanner.textContent='Board crashed/rebooted — reset reason captured:\n'+e.raw; }
  if(e.kind==='boot'){ setConn(true); }
  if(e.raw && e.raw.includes('serial connected')){ setConn(true); portInfo.textContent=''; }
  if(e.raw && e.raw.includes('serial disconnected')){ setConn(false); }
  pushLine(e);
}

function upsertAp(e){
  const key=e.bssid;
  if(!aps.has(key)){ apOrder.push(key); }
  aps.set(key,{idx:apOrder.indexOf(key),rssi:e.rssi,channel:e.channel,essid:e.essid,dtype:e.dtype,vendor:e.vendor});
  renderAps();
}
function rssiColor(r){ if(r>=-60)return'var(--rssi-good)'; if(r>=-72)return'var(--rssi-mid)'; return'var(--rssi-bad)';}
function renderAps(){
  apCount.textContent = aps.size;
  const rows = apOrder.map(b=>{const a=aps.get(b);return {b,...a};})
    .sort((x,y)=>y.rssi-x.rssi);
  apBody.innerHTML='';
  for(const a of rows){
    const tr=document.createElement('tr');
    tr.innerHTML=`<td>${a.idx}</td>
      <td class="rssi" style="color:${rssiColor(a.rssi)}">${a.rssi}</td>
      <td>${a.channel}</td><td class="mono">${a.b}</td><td>${escapeHtml(a.essid||'')}</td>
      <td class="dtype">${escapeHtml(a.dtype||'Access point')}</td>`;
    tr.onclick=()=>{document.getElementById('selIdx').value=a.idx;
      [...apBody.children].forEach(r=>r.classList.remove('sel')); tr.classList.add('sel');};
    apBody.appendChild(tr);
  }
}
function escapeHtml(s){return (s==null?'':String(s)).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}

function apName(bssid){ const a=aps.get(bssid); return a&&a.essid&&a.essid.trim()? a.essid.trim(): (bssid||''); }
function upsertClient(e){
  clients.set(e.bssid,{mac:e.bssid,dtype:e.dtype||'Client device',peer:e.peer||'',ts:e.ts||now()});
  renderClients();
}
function renderClients(){
  clientCount.textContent = clients.size;
  const rows=[...clients.values()].sort((x,y)=> (y.ts>x.ts?1:-1));
  clientBody.innerHTML='';
  for(const c of rows){
    const tr=document.createElement('tr');
    const priv=/private|randomized/i.test(c.dtype);
    tr.innerHTML=`<td class="mono">${escapeHtml(c.mac)}</td>
      <td class="dtype${priv?' priv':''}">${escapeHtml(c.dtype)}</td>
      <td class="mono">${escapeHtml(apName(c.peer))}</td>
      <td class="muted">${escapeHtml(c.ts)}</td>`;
    clientBody.appendChild(tr);
  }
}

function pushLine(e){
  const div=document.createElement('div');
  div.className='l '+e.kind;
  div.dataset.kind=e.kind;
  let tag = e.dtype ? `<span class="dtag">${escapeHtml(e.dtype)}</span>` : '';
  div.innerHTML=`<span class="t">${e.ts||now()}</span>${escapeHtml(e.raw)}${tag}`;
  if(filters[e.kind]===false) div.style.display='none';
  logEl.appendChild(div);
  while(logEl.children.length>4000) logEl.removeChild(logEl.firstChild);
  logEl.scrollTop=logEl.scrollHeight;
}
function applyFilters(){ [...logEl.children].forEach(d=>{ d.style.display = filters[d.dataset.kind]===false?'none':''; }); }

// command buttons
document.querySelectorAll('button[data-cmd]').forEach(b=>{
  if(b.hasAttribute('data-atk')) return;
  b.addEventListener('click',()=>{
    if(b.dataset.cmdtpl) return;
    send(b.dataset.cmd);
  });
});
document.querySelectorAll('button[data-cmdtpl]').forEach(b=>{
  b.addEventListener('click',()=>{
    let tpl=b.dataset.cmdtpl;
    tpl=tpl.replace(/\{(\w+)\}/g,(_,id)=>document.getElementById(id)?.value||'');
    send(tpl.trim());
  });
});
// attack gating
ownConfirm.addEventListener('change',()=>{ atkBox.classList.toggle('armed',ownConfirm.checked); });
document.querySelectorAll('button[data-atk]').forEach(b=>{
  b.addEventListener('click',()=>{
    if(!ownConfirm.checked) return;
    if(!confirm(`Transmit: "${b.dataset.cmd}" against the SELECTED network.\nOnly proceed on a network you own or are authorized to test. Continue?`)) return;
    send(b.dataset.cmd);
  });
});
// custom command
document.getElementById('cmdForm').addEventListener('submit',ev=>{
  ev.preventDefault();
  const i=document.getElementById('cmdInput');
  if(i.value.trim()){ send(i.value.trim()); i.value=''; }
});
document.querySelectorAll('.tab').forEach(t=>{
  t.addEventListener('click',()=>{
    document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));
    document.querySelectorAll('.tabpane').forEach(x=>x.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('tab-'+t.dataset.tab).classList.add('active');
  });
});
document.getElementById('clearTbl').onclick=()=>{aps.clear();apOrder=[];clients.clear();renderAps();renderClients();};
document.getElementById('clearLog').onclick=()=>{logEl.innerHTML='';crashBanner.classList.add('hidden');};

connect();
