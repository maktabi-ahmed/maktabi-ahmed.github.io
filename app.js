'use strict';
/* مكتبي - كل البيانات على الجهاز فقط (IndexedDB) ومشفرة بـ AES-GCM من الرقم السري */
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const WKEY = 'my_arabic_wallet_transactions_v1';
const BASE = new URL('./', location.href).href;
const S = { docs: [], folders: [], sessions: [] };
let KEY = null, db = null, view = { n: 'home' }, hiddenAt = 0;
const BUILTIN = [
  { id: 'f_ids', name: 'الهويات والكارنيهات والرخص', icon: '🪪', builtin: true },
  { id: 'f_min', name: 'محاضر وجلسات', icon: '📝', builtin: true },
  { id: 'f_poa', name: 'توكيلات', icon: '📜', builtin: true },
  { id: 'f_jdg', name: 'أحكام', icon: '⚖️', builtin: true },
  { id: 'f_oth', name: 'غير مصنف', icon: '📂', builtin: true },
  { id: 'f_trash', name: 'المحذوفات', icon: '🗑️', builtin: true, trash: true }
];

/* ---------- utils ---------- */
const uid = p => p + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
function toast(t, ms = 2600) { const e = $('#toast'); e.textContent = t; e.style.display = 'block'; clearTimeout(toast.t); toast.t = setTimeout(() => e.style.display = 'none', ms); }
function norm(s) {
  return String(s || '').toLowerCase()
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '')
    .replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي')
    .replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d))
    .replace(/\s+/g, ' ').trim();
}
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const pad = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const fmtD = (s) => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d).toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }); };
const fmtT = t => { if (!t) return ''; const [h, m] = t.split(':').map(Number); return new Date(2000, 0, 1, h, m).toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' }); };
const dayDiff = s => { const [y, m, d] = s.split('-').map(Number); const t = new Date(); t.setHours(0, 0, 0, 0); return Math.round((new Date(y, m - 1, d) - t) / 864e5); };

/* ---------- storage + crypto ---------- */
function openDB() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('awraq', 1);
    r.onupgradeneeded = () => { const d = r.result; d.createObjectStore('meta', { keyPath: 'k' }); d.createObjectStore('recs', { keyPath: 'id' }); d.createObjectStore('blobs', { keyPath: 'id' }); d.createObjectStore('rem', { keyPath: 'id' }); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
const idb = (st, mode, fn) => new Promise((res, rej) => { const t = db.transaction(st, mode); const rq = fn(t.objectStore(st)); t.oncomplete = () => res(rq && rq.result); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error); });
async function deriveKey(pin, salt) {
  const km = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encBuf(buf, key = KEY) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buf); return { iv, ct }; }
const decBuf = (r, key = KEY) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv }, key, r.ct);
async function saveRec(kind, obj) { const e = await encBuf(enc.encode(JSON.stringify(obj))); await idb('recs', 'readwrite', s => s.put({ id: obj.id, kind, iv: e.iv, ct: e.ct })); }
const delRec = id => idb('recs', 'readwrite', s => s.delete(id));
async function putBlob(id, buf) { const e = await encBuf(buf); await idb('blobs', 'readwrite', s => s.put({ id, iv: e.iv, ct: e.ct })); }
async function getBlob(id) { const r = await idb('blobs', 'readonly', s => s.get(id)); return r ? decBuf(r) : null; }
const delBlob = id => idb('blobs', 'readwrite', s => s.delete(id));
async function loadAll() {
  const recs = await idb('recs', 'readonly', s => s.getAll());
  S.docs = []; S.folders = []; S.sessions = [];
  for (const r of recs) {
    try { const o = JSON.parse(dec.decode(await decBuf(r))); (r.kind === 'd' ? S.docs : r.kind === 'f' ? S.folders : S.sessions).push(o); } catch (e) { console.warn('rec', r.id, e); }
  }
  for (const f of BUILTIN) if (!S.folders.find(x => x.id === f.id)) { S.folders.push({ ...f }); await saveRec('f', f); }
  S.docs.sort((a, b) => b.ts - a.ts);
}
const getMeta = k => idb('meta', 'readonly', s => s.get(k));
const setMeta = (k, v) => idb('meta', 'readwrite', s => s.put({ k, v }));

/* ---------- lock screen ---------- */
async function showLock() {
  KEY = null; S.docs = []; S.folders = []; S.sessions = [];
  $('#app').hidden = true; closeAllSheets();
  const auth = await getMeta('auth');
  const L = $('#lock'); L.hidden = false;
  if (!auth) {
    L.innerHTML = `<div style="font-size:48px">🔐</div><h2>مكتبي</h2>
    <small>اختار رقم سري (٤ أرقام على الأقل). الأوراق بتتشفر على موبايلك بيه. <b>لو نسيته مفيش طريقة لاسترجاع الأوراق</b>، فاحفظ نسخة احتياطية من "المزيد".</small>
    <input id="p1" type="password" inputmode="numeric" autocomplete="new-password" placeholder="الرقم السري">
    <input id="p2" type="password" inputmode="numeric" autocomplete="new-password" placeholder="أعد كتابته">
    <button class="btn" id="go">إنشاء</button><div id="err"></div>`;
    $('#go').onclick = async () => {
      const a = $('#p1').value, b = $('#p2').value;
      if (a.length < 4) return $('#err').textContent = 'الرقم السري لازم يكون ٤ أرقام على الأقل';
      if (a !== b) return $('#err').textContent = 'الرقمين مش متطابقين';
      $('#go').disabled = true; $('#err').textContent = 'جاري التجهيز...';
      const salt = crypto.getRandomValues(new Uint8Array(16)); KEY = await deriveKey(a, salt);
      const e = await encBuf(enc.encode('awraq-ok'));
      await setMeta('auth', { salt, iv: e.iv, ct: e.ct });
      try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch (e) { }
      await enterApp();
    };
  } else {
    L.innerHTML = `<div style="font-size:48px">🔒</div><h2>مكتبي</h2><input id="p1" type="password" inputmode="numeric" autocomplete="current-password" placeholder="الرقم السري"><button class="btn" id="go">فتح</button><div id="err"></div>`;
    const go = async () => {
      const fails = +localStorage.getItem('fails') || 0, until = +localStorage.getItem('until') || 0;
      if (Date.now() < until) return $('#err').textContent = 'محاولات كتير غلط. استنى ' + Math.ceil((until - Date.now()) / 1000) + ' ثانية';
      const pin = $('#p1').value; if (!pin) return;
      $('#go').disabled = true; $('#err').textContent = '...';
      try {
        const k = await deriveKey(pin, auth.v ? auth.v.salt : auth.salt);
        const a = auth.v || auth;
        const t = dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct));
        if (t !== 'awraq-ok') throw 0;
        KEY = k; localStorage.setItem('fails', 0); await enterApp();
      } catch (e) {
        const f = fails + 1; localStorage.setItem('fails', f);
        if (f >= 5) { localStorage.setItem('until', Date.now() + 30000 * Math.min(f - 4, 10)); }
        $('#err').textContent = 'الرقم السري غلط'; $('#go').disabled = false; $('#p1').value = '';
      }
    };
    $('#go').onclick = go; $('#p1').addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
  }
}
async function enterApp() {
  await loadAll(); $('#lock').hidden = true; $('#lock').innerHTML = ''; $('#app').hidden = false;
  S.docs.forEach(d => { if (d.ocrFail) d.ocrFail = 0; }); view = { n: 'home' }; render(); syncReminders(); checkDueNow(); kickOCR();
  if (!(await getMeta('lastBackup'))) await setMeta('lastBackup', { v: 0, since: Date.now() });
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (KEY && hiddenAt && Date.now() - hiddenAt > 30000) { showLock(); }
  else if (KEY) { checkDueNow(); kickOCR(); }
});

/* ---------- sheets ---------- */
function sheet(html, cls = '') {
  const d = document.createElement('div'); d.className = 'sheet ' + cls; d.innerHTML = '<div>' + html + '</div>';
  d.addEventListener('mousedown', e => { if (e.target === d && !cls.includes('full')) d.remove(); });
  $('#layer').appendChild(d); return d;
}
const closeSheet = el => { const s = el.closest('.sheet'); if (s) { s.querySelectorAll('img[data-url]').forEach(i => URL.revokeObjectURL(i.dataset.url)); s.remove(); } };
const closeAllSheets = () => { $('#layer').innerHTML = ''; };

/* ---------- classification ---------- */
const KW = {
  f_ids: ['بطاقة تحقيق الشخصية', 'بطاقة الرقم القومي', 'الرقم القومي', 'جمهورية مصر العربية', 'نقابة المحامين', 'كارنيه', 'رخصة قيادة', 'رخصة تسيير', 'رخصة', 'ادارة المرور', 'جواز سفر', 'passport', 'national id', 'identity card', 'بطاقة عضوية', 'عضو نقابة', 'محامي بالنقض', 'محامي بالاستئناف', 'تاريخ الميلاد', 'محل الاقامة', 'الديانة', 'الحالة الاجتماعية'],
  f_min: ['محضر', 'جلسة', 'محكمة', 'دعوي', 'صحيفة', 'مذكرة', 'نيابة', 'قسم شرطة', 'قيد', 'اعلان', 'رول', 'محضر جلسة', 'محضر اجتماع', 'اثبات حالة', 'خبير', 'قضية', 'لسنة', 'دائرة', 'المدعي', 'المدعي عليه', 'محضر الجلسة', 'قرار'],
  f_poa: ['توكيل', 'وكالة', 'الشهر العقاري', 'توثيق', 'موكل', 'اوكل', 'وكيلا عنه', 'توكيل رسمي', 'توكيل عام', 'توكيل خاص'],
  f_jdg: ['باسم الشعب', 'حكمت المحكمة', 'منطوق الحكم', 'حيثيات', 'صدر الحكم', 'قضت المحكمة', 'الحكم المطعون فيه', 'بعد الاطلاع علي الاوراق']
};
const KWN = {}; for (const k in KW) KWN[k] = KW[k].map(norm);
function classify(text, cardMode) {
  const n = norm(text); const sc = {};
  for (const k in KWN) sc[k] = KWN[k].reduce((a, w) => a + (n.includes(w) ? 1 : 0), 0);
  if (/(^|\D)[23]\d{13}(\D|$)/.test(n.replace(/\s/g, ''))) sc.f_ids += 3;
  if (cardMode) sc.f_ids += 2;
  if (n.length > 700) sc.f_ids -= 3;
  if (sc.f_ids < 2) sc.f_ids = 0;
  let best = 'f_oth', bs = 0;
  for (const k in sc) if (sc[k] > bs) { best = k; bs = sc[k]; }
  if (best === 'f_oth' && cardMode && n.length < 500) best = 'f_ids';
  return best;
}
const folderName = id => (S.folders.find(f => f.id === id) || { name: 'غير مصنف' }).name;

/* ---------- trash (delete with undo) ---------- */
function undoBar(msg, fn) {
  let b = document.getElementById('undobar'); if (b) b.remove();
  b = document.createElement('div'); b.id = 'undobar'; b.style.cssText = 'position:fixed;left:8px;right:8px;bottom:70px;z-index:50;background:#0f172a;color:#fff;border-radius:12px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:14px';
  b.innerHTML = '<span></span><button class="btn" style="background:#f59e0b;color:#000">↩️ تراجع</button>'; b.firstChild.textContent = msg;
  b.querySelector('button').onclick = async () => { b.remove(); await fn(); };
  document.body.appendChild(b); setTimeout(() => b.remove(), 12000);
}
async function trashDocs(ids) {
  const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean);
  const prev = ds.map(d => ({ id: d.id, folder: d.folder, manual: !!d.manual, auto: !!d.auto }));
  for (const d of ds) { d.folder = 'f_trash'; d.manual = true; d.auto = false; await saveRec('d', d); }
  render(); undoBar('اتنقلت ' + ds.length + ' ورقة للمحذوفات', async () => { for (const p of prev) { const d = S.docs.find(x => x.id === p.id); if (d) { d.folder = p.folder; d.manual = p.manual; d.auto = p.auto; await saveRec('d', d); } } render(); toast('اترجعت'); });
}
async function purgeDocs(ds) { for (const d of ds) { for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); } const ids = new Set(ds.map(d => d.id)); S.docs = S.docs.filter(x => !ids.has(x.id)); }

/* ---------- client folders ---------- */
const isClientF = f => !!f && !f.builtin && (f.client || f.icon === '👤');
const clientFolders = () => S.folders.filter(isClientF);
function clientMatch(text) {
  const n = ' ' + norm(text) + ' '; const hits = [];
  for (const f of clientFolders()) {
    const names = [f.name, ...(f.aliases || [])].map(norm).filter(Boolean); let best = 0;
    for (const nm of names) {
      const tk = nm.split(' ').filter(Boolean); if (!tk.length) continue;
      if (tk.length >= 2 && n.includes(' ' + nm + ' ')) best = Math.max(best, 3);
      else if (tk.length >= 2 && tk.every(t => n.includes(t))) best = Math.max(best, 2);
      else if (tk.length === 1 && tk[0].length >= 3 && n.includes(' ' + tk[0] + ' ')) best = Math.max(best, 1);
    }
    if (best) hits.push({ fid: f.id, sc: best });
  }
  if (!hits.length) return null;
  hits.sort((a, b) => b.sc - a.sc);
  const top = hits[0]; const conf = top.sc === 3 && !(hits[1] && hits[1].sc >= 3);
  return { fid: top.fid, conf };
}
function clientTarget(d, type) {
  const text = (d.ocr || '') + ' ' + (d.title || ''); const m = clientMatch(text);
  const curF = S.folders.find(x => x.id === d.folder); const inClient = isClientF(curF);
  if (m && m.conf) return { folder: m.fid, sugg: '' };
  const base = inClient ? d.folder : (type !== 'f_oth' || !d.folder ? type : d.folder);
  return { folder: base, sugg: m && m.fid !== base ? m.fid : '' };
}
function applyClientTarget(d, type) {
  if (d.folder === 'f_trash') { d.type = type; return d.folder; }
  d.type = type; const t = clientTarget(d, type); d.sugg = t.sugg;
  if (t.folder !== d.folder) { d.folder = t.folder; const cf = S.folders.find(x => x.id === t.folder); if (isClientF(cf)) d.client = d.client || cf.name; }
  d.auto = true; return t.folder;
}
function clientSheet(fid) {
  const f = fid ? S.folders.find(x => x.id === fid) : null;
  const sh = sheet(`<h2>👤 ${f ? 'أسماء العميل' : 'عميل جديد'}</h2><label>اسم العميل (زي ما بيتكتب في الأوراق)</label><input id="cl1" value="${esc(f ? f.name : '')}"><label>أسماء تانية أو تهجئة مختلفة (اختياري، افصل بينها بفاصلة)</label><textarea id="cl2" rows="3" placeholder="مثال: محمد احمد علي، محمد أحمد">${esc(f ? (f.aliases || []).join('، ') : '')}</textarea><p class="muted">الاسم بالكامل (كلمتين أو أكتر) بيتصنف تلقائي. الاسم من كلمة واحدة بيتقترح عليك بس.</p><button class="btn block" id="cl-ok">حفظ</button><button class="btn sec block" id="cl-x">إلغاء</button>`);
  const q = i => sh.querySelector(i); q('#cl-x').onclick = () => closeSheet(q('#cl-x'));
  q('#cl-ok').onclick = async () => {
    const n = q('#cl1').value.trim(); if (!n) return toast('اكتب اسم العميل');
    const al = q('#cl2').value.split(/[,،\n]/).map(x => x.trim()).filter(Boolean);
    let g = f; if (!g) { g = { id: uid('f_'), name: n, icon: '👤', client: true, aliases: al }; S.folders.push(g); } else { g.name = n; g.aliases = al; g.client = true; }
    await saveRec('f', g); closeSheet(q('#cl-ok'));
    let c = 0; for (const d of S.docs) { if (d.manual || !d.ocrDone || d.folder === g.id) continue; const m = clientMatch(d.ocr + ' ' + d.title); if (m && m.fid === g.id) { d.sugg = g.id; await saveRec('d', d); c++; } }
    render(); if (c) { toast('لقيت ' + c + ' ورقة ممكن تخص ' + n); setTimeout(suggSheet, 300); } else toast('تم');
  };
}
const suggDocs = () => S.docs.filter(d => d.sugg && d.sugg !== d.folder && S.folders.find(f => f.id === d.sugg));
function suggSheet() {
  const ds = suggDocs();
  const sh = sheet(`<h2>💡 أوراق مقترحة لعملاء</h2>${ds.length ? '' : '<p class="muted">مفيش اقتراحات.</p>'}<div id="sg">${ds.map(d => `<div class="card" style="margin:6px 0;display:flex;gap:8px;align-items:center"><img src="${d.thumb}" style="width:56px;height:56px;object-fit:cover;border-radius:8px"><div style="flex:1;font-size:13px"><b>${esc(d.title)}</b><br>مقترح: 👤 ${esc(folderName(d.sugg))}</div><button class="btn" data-id="${d.id}" data-y="1">✅</button><button class="btn sec" data-id="${d.id}" data-y="0">✖</button></div>`).join('')}</div>${ds.length ? '<button class="btn block" id="sg-all">✅ انقل الكل لعملائها</button>' : ''}<button class="btn sec block" id="sg-x">إغلاق</button>`);
  const q = i => sh.querySelector(i); q('#sg-x').onclick = () => { closeSheet(q('#sg-x')); render(); };
  const mv = async (d, y) => { if (y) { const cf = S.folders.find(f => f.id === d.sugg); d.folder = d.sugg; d.client = d.client || (cf ? cf.name : ''); d.auto = false; d.manual = true; } d.sugg = ''; await saveRec('d', d); };
  sh.querySelectorAll('[data-y]').forEach(b => b.onclick = async () => { const d = S.docs.find(x => x.id === b.dataset.id); if (!d) return; await mv(d, b.dataset.y === '1'); b.closest('.card').remove(); });
  const all = q('#sg-all'); if (all) all.onclick = async () => { for (const d of suggDocs()) await mv(d, true); closeSheet(all); render(); toast('تم النقل'); };
}

/* ---------- image helpers ---------- */
const loadImg = blob => new Promise((res, rej) => { const u = URL.createObjectURL(blob); const i = new Image(); i.onload = () => { res(i); URL.revokeObjectURL(u); }; i.onerror = rej; i.src = u; });
function dHash(src, w, h) {
  const c = document.createElement('canvas'); c.width = 9; c.height = 8; const x = c.getContext('2d'); x.drawImage(src, 0, 0, w, h, 0, 0, 9, 8);
  const d = x.getImageData(0, 0, 9, 8).data; let bits = '';
  for (let y = 0; y < 8; y++) for (let i = 0; i < 8; i++) { const a = d[(y * 9 + i) * 4] * .3 + d[(y * 9 + i) * 4 + 1] * .59 + d[(y * 9 + i) * 4 + 2] * .11, b = d[(y * 9 + i + 1) * 4] * .3 + d[(y * 9 + i + 1) * 4 + 1] * .59 + d[(y * 9 + i + 1) * 4 + 2] * .11; bits += a > b ? '1' : '0'; }
  return bits;
}
const hamm = (a, b) => { let n = 0; for (let i = 0; i < 64; i++) if (a[i] !== b[i]) n++; return n; };
const toBlob = (c, q = .82) => new Promise(r => c.toBlob(r, 'image/jpeg', q));

/* ---------- camera ---------- */
function openCamera(mode) {
  return new Promise(async resolve => {
    const shots = []; let card = false, stream = null;
    const ov = document.createElement('div'); ov.className = 'cam';
    ov.innerHTML = `<video autoplay playsinline muted></video><div class="guide" hidden></div>
    <div class="cbar"><button class="t" data-k="x">إلغاء</button><button class="t" data-k="m">${mode === 'search' ? '' : '🪪 بطاقة'}</button><button class="shut" data-k="s" aria-label="التقاط"></button><span id="cnt" style="min-width:44px;text-align:center">${mode === 'search' ? '' : '0'}</span><button class="t" data-k="d">${mode === 'search' ? '' : 'تم ✔'}</button></div>`;
    document.body.appendChild(ov);
    const v = ov.querySelector('video'), g = ov.querySelector('.guide');
    const stop = () => { if (stream) stream.getTracks().forEach(t => t.stop()); ov.remove(); };
    try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false }); v.srcObject = stream; }
    catch (e) { stop(); toast('الكاميرا مش متاحة: اسمح للتطبيق بالكاميرا من إعدادات Chrome للموقع ده'); return resolve(null); }
    ov.onclick = async e => {
      const k = e.target.dataset.k; if (!k) return;
      if (k === 'x') { stop(); resolve(null); }
      if (k === 'm') { card = !card; e.target.classList.toggle('on', card); g.hidden = !card; }
      if (k === 'd') { stop(); resolve(shots.length ? { shots, card } : null); }
      if (k === 's') {
        if (!v.videoWidth) return;
        const sc = Math.min(1, 1800 / Math.max(v.videoWidth, v.videoHeight));
        const c = document.createElement('canvas'); c.width = Math.round(v.videoWidth * sc); c.height = Math.round(v.videoHeight * sc);
        c.getContext('2d').drawImage(v, 0, 0, c.width, c.height);
        const blob = await toBlob(c); const th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height); th.width = Math.round(c.width * ts); th.height = Math.round(c.height * ts);
        th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
        shots.push({ buf: await blob.arrayBuffer(), w: c.width, h: c.height, hash: dHash(c, c.width, c.height), thumb: th.toDataURL('image/jpeg', .6) });
        if (navigator.vibrate) navigator.vibrate(30);
        if (mode === 'search') { stop(); resolve({ shots, card }); } else ov.querySelector('#cnt').textContent = shots.length;
      }
    };
  });
}

/* ---------- document scan (edge crop + lighting enhance) ---------- */
function scanGray(img, mw) {
  const sc = Math.min(1, mw / Math.max(img.width, img.height));
  const w = Math.max(8, Math.round(img.width * sc)), h = Math.max(8, Math.round(img.height * sc));
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  c.getContext('2d').drawImage(img, 0, 0, w, h);
  const d = c.getContext('2d').getImageData(0, 0, w, h).data, g = new Float32Array(w * h);
  for (let i = 0; i < w * h; i++) g[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  return { g, w, h };
}
function boxBlur(g, w, h, r) {
  const t = new Float32Array(w * h), o = new Float32Array(w * h);
  for (let y = 0; y < h; y++) {
    const row = y * w; let s = 0;
    for (let x = -r; x <= r; x++) s += g[row + Math.min(w - 1, Math.max(0, x))];
    for (let x = 0; x < w; x++) { t[row + x] = s / (2 * r + 1); s += g[row + Math.min(w - 1, x + r + 1)] - g[row + Math.max(0, x - r)]; }
  }
  for (let x = 0; x < w; x++) {
    let s = 0;
    for (let y = -r; y <= r; y++) s += t[Math.min(h - 1, Math.max(0, y)) * w + x];
    for (let y = 0; y < h; y++) { o[y * w + x] = s / (2 * r + 1); s += t[Math.min(h - 1, y + r + 1) * w + x] - t[Math.max(0, y - r) * w + x]; }
  }
  return o;
}
function otsu(g) {
  const hist = new Array(256).fill(0);
  for (let i = 0; i < g.length; i++) hist[Math.max(0, Math.min(255, g[i] | 0))]++;
  let sum = 0; for (let i = 0; i < 256; i++) sum += i * hist[i];
  let sB = 0, wB = 0, best = 0, thr = 127; const tot = g.length;
  for (let i = 0; i < 256; i++) {
    wB += hist[i]; if (!wB) continue; const wF = tot - wB; if (!wF) break;
    sB += i * hist[i]; const mB = sB / wB, mF = (sum - sB) / wF, v = wB * wF * (mB - mF) * (mB - mF);
    if (v > best) { best = v; thr = i; }
  }
  return thr;
}
function quadOK(p) {
  let s = 0;
  for (let i = 0; i < 4; i++) {
    const a = p[i], b = p[(i + 1) % 4], c = p[(i + 2) % 4];
    const cr = (b[0] - a[0]) * (c[1] - b[1]) - (b[1] - a[1]) * (c[0] - b[0]);
    if (Math.abs(cr) < 1e-6) return false;
    const sg = cr > 0 ? 1 : -1;
    if (s && sg !== s) return false; s = sg;
  }
  return true;
}
function scanDetect(img) {
  const r = scanGray(img, 420), w = r.w, h = r.h;
  const b = boxBlur(r.g, w, h, 3);
  const t = otsu(b);
  const mask = new Uint8Array(w * h); let cnt = 0;
  for (let i = 0; i < w * h; i++) if (b[i] > t) { mask[i] = 1; cnt++; }
  const ratio = cnt / (w * h);
  if (ratio < 0.12 || ratio > 0.96) return null;
  const lab = new Int32Array(w * h).fill(-1), stack = [];
  let bestSz = 0, bestId = -1, id = 0;
  for (let s = 0; s < w * h; s++) {
    if (!mask[s] || lab[s] >= 0) continue;
    let sz = 0; stack.length = 0; stack.push(s); lab[s] = id;
    while (stack.length) {
      const p = stack.pop(); sz++; const x = p % w, y = (p / w) | 0;
      if (x > 0 && mask[p - 1] && lab[p - 1] < 0) { lab[p - 1] = id; stack.push(p - 1); }
      if (x < w - 1 && mask[p + 1] && lab[p + 1] < 0) { lab[p + 1] = id; stack.push(p + 1); }
      if (y > 0 && mask[p - w] && lab[p - w] < 0) { lab[p - w] = id; stack.push(p - w); }
      if (y < h - 1 && mask[p + w] && lab[p + w] < 0) { lab[p + w] = id; stack.push(p + w); }
    }
    if (sz > bestSz) { bestSz = sz; bestId = id; } id++;
  }
  if (bestSz / (w * h) < 0.12) return null;
  let tl, tr, br, bl, s1 = 1e18, s2 = -1e18, d1 = 1e18, d2 = -1e18;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    if (lab[y * w + x] !== bestId) continue;
    const a = x + y, dd = x - y;
    if (a < s1) { s1 = a; tl = [x, y]; } if (a > s2) { s2 = a; br = [x, y]; }
    if (dd < d1) { d1 = dd; bl = [x, y]; } if (dd > d2) { d2 = dd; tr = [x, y]; }
  }
  const diag = Math.hypot(w, h), pts = [tl, tr, br, bl];
  for (let i = 0; i < 4; i++) for (let j = i + 1; j < 4; j++)
    if (Math.hypot(pts[i][0] - pts[j][0], pts[i][1] - pts[j][1]) < diag * 0.04) return null;
  if (!quadOK(pts)) return null;
  const k = img.width / w;
  return pts.map(p => [p[0] * k, p[1] * k]);
}
function homography(dst, src) {
  const A = [], B = [];
  for (let i = 0; i < 4; i++) {
    const u = dst[i][0], v = dst[i][1], x = src[i][0], y = src[i][1];
    A.push([u, v, 1, 0, 0, 0, -u * x, -v * x]); B.push(x);
    A.push([0, 0, 0, u, v, 1, -u * y, -v * y]); B.push(y);
  }
  const n = 8;
  for (let c = 0; c < n; c++) {
    let p = c;
    for (let r2 = c + 1; r2 < n; r2++) if (Math.abs(A[r2][c]) > Math.abs(A[p][c])) p = r2;
    const ta = A[c]; A[c] = A[p]; A[p] = ta; const tb = B[c]; B[c] = B[p]; B[p] = tb;
    if (!A[c][c]) return null;
    for (let r2 = 0; r2 < n; r2++) {
      if (r2 === c) continue;
      const f = A[r2][c] / A[c][c];
      for (let k = c; k < n; k++) A[r2][k] -= f * A[c][k];
      B[r2] -= f * B[c];
    }
  }
  return B.map((b2, i) => b2 / A[i][i]);
}
function scanWarp(img, quad, maxDim) {
  const tl = quad[0], tr = quad[1], br = quad[2], bl = quad[3];
  const wTop = Math.hypot(tr[0] - tl[0], tr[1] - tl[1]), wBot = Math.hypot(br[0] - bl[0], br[1] - bl[1]);
  const hL = Math.hypot(bl[0] - tl[0], bl[1] - tl[1]), hR = Math.hypot(br[0] - tr[0], br[1] - tr[1]);
  let W = Math.round(Math.max(wTop, wBot)), H = Math.round(Math.max(hL, hR));
  if (W < 200 || H < 200) return null;
  const sc = Math.min(1, maxDim / Math.max(W, H)); W = Math.round(W * sc); H = Math.round(H * sc);
  const H8 = homography([[0, 0], [W, 0], [W, H], [0, H]], [tl, tr, br, bl]);
  if (!H8) return null;
  const scv = document.createElement('canvas'); scv.width = img.width; scv.height = img.height;
  const sx = scv.getContext('2d', { willReadFrequently: true }); sx.drawImage(img, 0, 0);
  const sd = sx.getImageData(0, 0, img.width, img.height).data, iw = img.width, ih = img.height;
  const oc = document.createElement('canvas'); oc.width = W; oc.height = H;
  const ox = oc.getContext('2d'); const od = ox.createImageData(W, H), o = od.data;
  const a = H8[0], b = H8[1], c = H8[2], d = H8[3], e = H8[4], f = H8[5], g2 = H8[6], h2 = H8[7];
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const den = g2 * x + h2 * y + 1; if (!den) continue;
    const fx = (a * x + b * y + c) / den, fy = (d * x + e * y + f) / den;
    const x0 = Math.floor(fx), y0 = Math.floor(fy), dx = fx - x0, dy = fy - y0;
    const xa = Math.min(iw - 1, Math.max(0, x0)), xb = Math.min(iw - 1, Math.max(0, x0 + 1));
    const ya = Math.min(ih - 1, Math.max(0, y0)), yb = Math.min(ih - 1, Math.max(0, y0 + 1));
    const o4 = (y * W + x) * 4;
    for (let ch = 0; ch < 3; ch++) {
      const i00 = (ya * iw + xa) * 4 + ch, i10 = (ya * iw + xb) * 4 + ch, i01 = (yb * iw + xa) * 4 + ch, i11 = (yb * iw + xb) * 4 + ch;
      o[o4 + ch] = sd[i00] * (1 - dx) * (1 - dy) + sd[i10] * dx * (1 - dy) + sd[i01] * (1 - dx) * dy + sd[i11] * dx * dy;
    }
    o[o4 + 3] = 255;
  }
  ox.putImageData(od, 0, 0);
  return oc;
}
function illuMap(cnv) {
  const w = cnv.width, h = cnv.height;
  const gw = Math.max(4, Math.round(w / 14)), gh = Math.max(4, Math.round(h / 14));
  const t = document.createElement('canvas'); t.width = gw; t.height = gh;
  const x = t.getContext('2d');
  try { x.filter = 'grayscale(1) blur(2px)'; } catch (e) { }
  x.drawImage(cnv, 0, 0, gw, gh);
  const d = x.getImageData(0, 0, gw, gh).data, m = new Float32Array(gw * gh);
  for (let i = 0; i < gw * gh; i++) m[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  return { m, gw, gh };
}
function mapAt(M, fx, fy) {
  const gx = Math.max(0, Math.min(M.gw - 1, fx * (M.gw - 1))), gy = Math.max(0, Math.min(M.gh - 1, fy * (M.gh - 1)));
  const x0 = Math.floor(gx), y0 = Math.floor(gy), dx = gx - x0, dy = gy - y0;
  const x1 = Math.min(M.gw - 1, x0 + 1), y1 = Math.min(M.gh - 1, y0 + 1), m = M.m;
  return m[y0 * M.gw + x0] * (1 - dx) * (1 - dy) + m[y0 * M.gw + x1] * dx * (1 - dy) + m[y1 * M.gw + x0] * (1 - dx) * dy + m[y1 * M.gw + x1] * dx * dy;
}
function scanEnhance(cnv, mode) {
  const w = cnv.width, h = cnv.height, x = cnv.getContext('2d');
  const id = x.getImageData(0, 0, w, h), d = id.data, n = w * h;
  const M = illuMap(cnv);
  const g = new Float32Array(n);
  for (let i = 0; i < n; i++) g[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  const TARGET = 205;
  if (mode === 'bw') {
    const gn = new Float32Array(n);
    for (let i = 0; i < n; i++) { const px = i % w, py = (i / w) | 0; gn[i] = g[i] * TARGET / Math.max(24, mapAt(M, px / Math.max(1, w - 1), py / Math.max(1, h - 1))); }
    const t = Math.max(110, Math.min(190, otsu(gn)));
    for (let i = 0; i < n; i++) { const v = gn[i] > t ? 255 : 0, o = i * 4; d[o] = d[o + 1] = d[o + 2] = v; }
  } else {
    for (let i = 0; i < n; i++) {
      const px = i % w, py = (i / w) | 0;
      const f = TARGET / Math.max(24, mapAt(M, px / Math.max(1, w - 1), py / Math.max(1, h - 1))), o = i * 4;
      d[o] = Math.min(255, d[o] * f); d[o + 1] = Math.min(255, d[o + 1] * f); d[o + 2] = Math.min(255, d[o + 2] * f);
    }
    const hist = new Array(256).fill(0);
    for (let i = 0; i < n; i++) { const o = i * 4; hist[Math.max(0, Math.min(255, (d[o] * .3 + d[o + 1] * .59 + d[o + 2] * .11) | 0))]++; }
    let lo = 0, hi = 255, acc = 0;
    for (let i = 0; i < 256; i++) { acc += hist[i]; if (acc >= n * .02) { lo = i; break; } }
    acc = 0;
    for (let i = 255; i >= 0; i--) { acc += hist[i]; if (acc >= n * .02) { hi = i; break; } }
    if (hi > lo + 20) { const k = 255 / (hi - lo); for (let i = 0; i < n; i++) { const o = i * 4; for (let ch = 0; ch < 3; ch++) d[o + ch] = Math.max(0, Math.min(255, (d[o + ch] - lo) * k)); } }
  }
  x.putImageData(id, 0, 0);
  return cnv;
}
async function scanShot(shot, mode) {
  const img = await loadImg(new Blob([shot.buf], { type: 'image/jpeg' }));
  let c, cropped = null;
  if (mode === 'orig') {
    c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
    c.getContext('2d').drawImage(img, 0, 0);
  } else {
    cropped = false;
    let qd = null;
    try { qd = scanDetect(img); } catch (e) { console.warn('scanDetect', e); }
    if (qd) {
      let area = 0; for (let i = 0; i < 4; i++) { const a2 = qd[i], b2 = qd[(i + 1) % 4]; area += a2[0] * b2[1] - b2[0] * a2[1]; }
      if (Math.abs(area) / 2 < img.width * img.height * 0.93) { const w2 = scanWarp(img, qd, 1800); if (w2) { c = w2; cropped = true; } }
    }
    if (!cropped) { c = document.createElement('canvas'); c.width = img.width; c.height = img.height; c.getContext('2d').drawImage(img, 0, 0); }
    scanEnhance(c, mode === 'bw' ? 'bw' : 'color');
  }
  const blob = await toBlob(c, .85);
  const th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height);
  th.width = Math.max(1, Math.round(c.width * ts)); th.height = Math.max(1, Math.round(c.height * ts));
  th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
  return { buf: await blob.arrayBuffer(), w: c.width, h: c.height, hash: dHash(c, c.width, c.height), thumb: th.toDataURL('image/jpeg', .6), cropped };
}
function scanSheet(res) {
  const n = res.shots.length;
  const st = res.shots.map(s => ({ shot: s, mode: res.card ? 'orig' : 'color', proc: {}, url: URL.createObjectURL(new Blob([s.buf], { type: 'image/jpeg' })) }));
  let cur = 0, busy = false;
  const sh = sheet(`<h2>📄 تحسين المسح</h2>
  <div style="text-align:center;background:#334155;border-radius:10px;padding:6px"><img id="sp" style="max-height:44vh;max-width:100%;border-radius:8px" alt=""></div>
  ${n > 1 ? '<div class="row" style="justify-content:center;margin-top:6px"><button class="btn sec" id="pv">‹ السابقة</button><span id="pg" class="muted" style="align-self:center"></span><button class="btn sec" id="nx">التالية ›</button></div>' : ''}
  <div class="row" id="mm" style="justify-content:center;gap:6px;margin-top:8px;flex-wrap:wrap">
    <button class="btn sec" data-m="orig">الأصلية</button><button class="btn sec" data-m="color">✨ قص وتحسين</button><button class="btn sec" data-m="bw">⬛ أبيض وأسود</button>
  </div>
  <p id="ss" class="muted" style="text-align:center;min-height:20px"></p>
  <button class="btn block" id="ok">✔ احفظ وكمّل</button>
  <button class="btn sec block" id="cc">إلغاء</button>`, 'full');
  const q = s => sh.querySelector(s), img = q('#sp');
  const cleanup = () => { st.forEach(s => { URL.revokeObjectURL(s.url); Object.values(s.proc).forEach(p => { if (p.url) URL.revokeObjectURL(p.url); }); }); };
  const show = async () => {
    const s = st[cur];
    q('#mm').querySelectorAll('button').forEach(b => { const on = b.dataset.m === s.mode; b.style.outline = on ? '3px solid #0f3d3e' : 'none'; b.style.background = on ? '#dcebe8' : ''; });
    if (q('#pg')) q('#pg').textContent = (cur + 1) + ' / ' + n;
    let item = s.proc[s.mode];
    if (!item) {
      if (s.mode === 'orig') { item = s.proc.orig = { shot: s.shot, url: s.url, cropped: null }; }
      else {
        if (busy) return; busy = true;
        q('#ss').textContent = 'جاري التحسين…';
        try { const r2 = await scanShot(s.shot, s.mode); item = s.proc[s.mode] = { shot: r2, url: URL.createObjectURL(new Blob([r2.buf], { type: 'image/jpeg' })), cropped: r2.cropped }; }
        catch (e) { console.warn('scan', e); q('#ss').textContent = '⚠️ التحسين ما اشتغلش، الصورة الأصلية زي ما هي'; s.mode = 'orig'; busy = false; show(); return; }
        busy = false;
      }
    }
    img.src = item.url;
    q('#ss').textContent = s.mode === 'orig' ? 'الصورة زي ما اتصورت' : (item.cropped === false ? 'مش واضحة حواف الورقة، فظبطت الإضاءة بس' : '✂️ اتقصت الحواف واتظبطت الإضاءة');
  };
  q('#mm').onclick = e => { const m = e.target.dataset && e.target.dataset.m; if (!m) return; st[cur].mode = m; show(); };
  if (q('#pv')) q('#pv').onclick = () => { cur = (cur - 1 + n) % n; show(); };
  if (q('#nx')) q('#nx').onclick = () => { cur = (cur + 1) % n; show(); };
  q('#cc').onclick = () => { cleanup(); closeSheet(q('#cc')); };
  q('#ok').onclick = () => {
    const shots = st.map(s => (s.proc[s.mode] ? s.proc[s.mode].shot : s.shot));
    cleanup(); closeSheet(q('#ok'));
    saveShots({ shots, card: res.card });
  };
  show();
}

/* ---------- OCR ---------- */
const OCR = { worker: null, q: [], busy: false, loading: false };
/* wake lock + paused banner: web apps cannot read in the background, so keep the screen on while work is pending and say so */
let WL = null;
async function syncWake() {
  const pend = KEY && S.docs.some(d => !d.ocrDone && !d.ocrFail);
  const active = !document.hidden && (OCR.busy || OCR.pause || pend);
  try {
    if (active && !WL && navigator.wakeLock) { WL = await navigator.wakeLock.request('screen'); WL.addEventListener('release', () => { WL = null; }); }
    else if (!active && WL) { await WL.release(); WL = null; }
  } catch (e) { WL = null; }
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { syncWake(); kickOCR(); } });
function ocrBanner() {
  let b = document.getElementById('ocrbn'); const n = KEY ? S.docs.filter(d => !d.ocrDone && !d.ocrFail).length : 0;
  if (!b) { const t = document.getElementById('top'); if (!t) return; b = document.createElement('div'); b.id = 'ocrbn'; b.style.cssText = 'background:#fef3c7;color:#78350f;font-size:13px;padding:6px 12px;text-align:center'; t.after(b); }
  b.style.display = n ? '' : 'none';
  if (n) b.textContent = '⏳ باقي ' + n + ' ورقة تتقرا. القراءة بتشتغل والتطبيق مفتوح بس، ولو قفلته بتقف وتكمل لوحدها لما تفتحه تاني. سيب الشاشة مفتوحة.';
}
function ocrStatus() { const e = $('#ocrstat'); if (!e) { try { ocrBanner(); syncWake(); } catch (x) { } return; } const n = S.docs.filter(d => !d.ocrDone).length; e.textContent = OCR.busy ? '🔎 جاري قراءة النص… (' + n + ')' : (n ? '⏸ ' + n + ' ورقة مستنية القراءة' : '');  try { ocrBanner(); syncWake(); } catch (e) { } }
async function getWorker() {
  if (OCR.worker) return OCR.worker;
  OCR.worker = await Tesseract.createWorker('ara+eng', 1, { workerPath: BASE + 'worker.min.js', corePath: BASE.replace(/\/$/, ''), langPath: BASE.replace(/\/$/, ''), gzip: true, cacheMethod: 'none' });
  return OCR.worker;
}
async function ocrBuf(buf) {
  const img = await loadImg(new Blob([buf], { type: 'image/jpeg' }));
  const sc = Math.min(1, 1600 / Math.max(img.width, img.height)); const c = document.createElement('canvas'); c.width = Math.round(img.width * sc); c.height = Math.round(img.height * sc);
  const x = c.getContext('2d'); x.filter = 'grayscale(1) contrast(1.25)'; x.drawImage(img, 0, 0, c.width, c.height);
  const w = await getWorker(); const r = await w.recognize(c); return r.data.text || '';
}
async function kickOCR() {
  if (OCR.busy || OCR.pause || !KEY || document.hidden) return;
  const d = S.docs.find(x => !x.ocrDone && !x.ocrFail); if (!d) return ocrStatus();
  OCR.busy = true; ocrStatus();
  try {
    let text = '';
    for (const p of d.pages) { const b = await getBlob(p.bid); if (b) text += '\n' + await ocrBuf(b); }
    d.ocr = text.trim(); d.ocrDone = true;
    if (!d.manual) { const f = classify(d.ocr + ' ' + (d.title || ''), d.card); applyClientTarget(d, f); }
    await saveRec('d', d);
  } catch (e) { console.warn('ocr', e); d.ocrFail = (d.ocrFail || 0) + 1; if (d.ocrFail >= 1) { try { await saveRec('d', d); } catch (_) { } } toast('تعذر قراءة النص (محتاج نت أول مرة لتحميل ملفات القراءة)'); OCR.worker = null; }
  OCR.busy = false; ocrStatus(); if (view.n === 'home' || view.n === 'folder') render(); if (d.ocrDone) setTimeout(kickOCR, 200); else if (S.docs.some(x => !x.ocrDone && !x.ocrFail)) setTimeout(kickOCR, 500);
}

/* ---------- save captured docs ---------- */
async function saveShots(res) {
  const id = uid('d'); const pages = [];
  for (let i = 0; i < res.shots.length; i++) { const s = res.shots[i]; await putBlob(id + '_' + i, s.buf); pages.push({ bid: id + '_' + i, w: s.w, h: s.h, hash: s.hash }); }
  const now = new Date();
  const doc = { id, ts: Date.now(), title: (res.card ? 'بطاقة ' : 'ورقة ') + now.toLocaleDateString('ar-EG') + ' ' + now.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' }), folder: res.card ? 'f_ids' : 'f_oth', card: !!res.card, client: '', caseNo: '', pages, thumb: res.shots[0].thumb, ocr: '', ocrDone: false, auto: false, manual: false };
  S.docs.unshift(doc); await saveRec('d', doc); kickOCR(); render();
  const sh = sheet(`<h2>✅ اتحفظت (${pages.length} صفحة)</h2><p class="muted">القراءة والتصنيف التلقائي شغالين في الخلفية. تقدر تكمل بيانات الورقة دلوقتي أو بعدين.</p>
  <label>العميل</label><input id="c1" list="clients" value=""><label>رقم القضية</label><input id="c2" value="">
  <label>العنوان</label><input id="c3" value="${esc(doc.title)}"><label>المجلد</label><select id="c4"><option value="">تلقائي (حسب محتوى الورقة)</option>${S.folders.map(f => `<option value="${f.id}">${esc(f.name)}</option>`).join('')}</select>
  ${clientsList()}<button class="btn block" id="sv">حفظ</button><button class="btn sec block" id="sk">تخطي</button>`);
  sh.querySelector('#sk').onclick = () => closeSheet(sh.firstChild);
  sh.querySelector('#sv').onclick = async () => {
    doc.client = sh.querySelector('#c1').value.trim(); doc.caseNo = sh.querySelector('#c2').value.trim(); doc.title = sh.querySelector('#c3').value.trim() || doc.title;
    const f = sh.querySelector('#c4').value; if (f) { doc.folder = f; doc.manual = true; }
    await saveRec('d', doc); closeSheet(sh.firstChild); render(); toast('تم');
  };
}
const clientsList = () => '<datalist id="clients">' + [...new Set([...S.docs.map(d => d.client), ...S.sessions.map(s => s.client)].filter(Boolean))].map(c => `<option value="${esc(c)}">`).join('') + '</datalist>';


/* ---------- bulk import (user-picked photos) ---------- */
async function bulkImport(files, fid) {
  files = [...files].filter(f => /^image\//.test(f.type) || /\.(jpe?g|png|webp|heic)$/i.test(f.name));
  if (!files.length) return toast('مفيش صور في اللي اخترته');
  const sh = sheet(`<h2>📥 استيراد ${files.length} صورة</h2><div id="bp" style="height:10px;background:#dde;border-radius:6px;overflow:hidden"><div id="bpf" style="height:100%;width:0;background:#0f3d3e"></div></div><p id="bt" class="muted">جاري الحفظ…</p><p id="bo" class="muted"></p><div id="be" class="muted" style="max-height:120px;overflow:auto;font-size:13px"></div><button class="btn block" id="bx" disabled>تم</button>`, 'full');
  const q = x => sh.querySelector(x); q('#bx').onclick = () => { clearInterval(tm); closeSheet(q('#bx')); render(); };
  const ids = new Set(); let ok = 0, bad = 0;
  const tm = setInterval(() => { const left = S.docs.filter(d => ids.has(d.id) && !d.ocrDone && !d.ocrFail).length; const fail = S.docs.filter(d => ids.has(d.id) && d.ocrFail).length; if (q('#bo')) q('#bo').textContent = ok ? (left ? '🔎 القراءة والتصنيف: ' + (ok - left - fail) + ' من ' + ok : '✅ القراءة والتصنيف خلصوا' + (fail ? ' (' + fail + ' ما اتقرتش)' : '')) : ''; }, 700);
  for (let i = 0; i < files.length; i++) {
    const f = files[i]; let img = null, c = null, th = null;
    try {
      img = await loadImg(f);
      const sc = Math.min(1, 1800 / Math.max(img.width, img.height));
      c = document.createElement('canvas'); c.width = Math.max(1, Math.round(img.width * sc)); c.height = Math.max(1, Math.round(img.height * sc));
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      const blob = await toBlob(c); if (!blob) throw new Error('blob');
      th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height); th.width = Math.max(1, Math.round(c.width * ts)); th.height = Math.max(1, Math.round(c.height * ts));
      th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
      const hash = dHash(c, c.width, c.height), thumb = th.toDataURL('image/jpeg', .6), w = c.width, h = c.height;
      const id = uid('d'); await putBlob(id + '_0', await blob.arrayBuffer());
      const when = f.lastModified ? new Date(f.lastModified) : new Date();
      const doc = { id, ts: Date.now() + i, title: 'صورة ' + when.toLocaleDateString('ar-EG') + ' ' + when.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' }), folder: fid || 'f_oth', card: false, client: '', caseNo: '', pages: [{ bid: id + '_0', w, h, hash }], thumb, ocr: '', ocrDone: false, auto: false, manual: !!fid };
      S.docs.unshift(doc); await saveRec('d', doc); ids.add(id); ok++; kickOCR();
    } catch (e) { bad++; console.warn('bulk', f.name, e); const li = document.createElement('div'); li.textContent = '⚠️ ما اتحفظتش: ' + f.name; q('#be') && q('#be').appendChild(li); }
    finally { if (c) { c.width = c.height = 0; } if (th) { th.width = th.height = 0; } img = c = th = null; }
    if (q('#bpf')) { q('#bpf').style.width = Math.round((i + 1) / files.length * 100) + '%'; q('#bt').textContent = 'اتحفظ ' + ok + ' من ' + files.length + (bad ? ' • فشل ' + bad : ''); }
    await new Promise(r => setTimeout(r, 30));
  }
  if (q('#bt')) { q('#bt').textContent = 'اتحفظ ' + ok + ' من ' + files.length + (bad ? ' • فشل ' + bad : '') + ' — الأوراق دلوقتي في المجلدات والتصنيف شغال'; q('#bx').disabled = false; }
  render();
  try { const g = await dupScan(); if (g.length && q('#bt')) { const b = document.createElement('button'); b.className = 'btn sec block'; b.textContent = '🔍 لقيت ' + g.length + ' مجموعة أوراق مكررة، راجعها'; b.onclick = () => { closeSheet(b); clearInterval(tm); dupSheet(); }; q('#bx').before(b); } } catch (e) { console.warn('dup', e); }
}
function pickBulk(d) { const fid = d && d.id; const i = document.createElement('input'); i.type = 'file'; i.multiple = true; i.accept = 'image/*'; i.onchange = () => { if (i.files && i.files.length) bulkImport(i.files, fid); }; i.click(); }

/* ---------- export (decrypt only at export time) ---------- */
const CRCT = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = u => { let c = 0xFFFFFFFF; for (let i = 0; i < u.length; i++) c = CRCT[(c ^ u[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
function makeZip(files) {
  const parts = [], cen = []; let off = 0;
  const u16 = n => [n & 255, (n >> 8) & 255], u32 = n => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
  for (const f of files) {
    const nm = enc.encode(f.name), crc = crc32(f.data), sz = f.data.length;
    parts.push(new Uint8Array([0x50, 0x4b, 3, 4, 20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0, ...u32(crc), ...u32(sz), ...u32(sz), ...u16(nm.length), 0, 0]), nm, f.data);
    cen.push(new Uint8Array([0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0, ...u32(crc), ...u32(sz), ...u32(sz), ...u16(nm.length), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32(off)]), nm);
    off += 30 + nm.length + sz;
  }
  const cs = cen.reduce((a, b) => a + b.length, 0);
  return new Blob([...parts, ...cen, new Uint8Array([0x50, 0x4b, 5, 6, 0, 0, 0, 0, ...u16(files.length), ...u16(files.length), ...u32(cs), ...u32(off), 0, 0])], { type: 'application/zip' });
}
const safeName = s => (s || 'ورقة').replace(/[\\/:*?"<>|\n\r]/g, '_').trim().slice(0, 60) || 'ورقة';
function exportSheet(docs, title) {
  const sh = sheet(`<h2>📤 ${esc(title)}</h2><label>الشكل</label><select id="x1"><option value="img">الصور الأصلية (JPG)</option><option value="pdf">ملف PDF واحد</option></select>
  <div id="xl" style="max-height:34vh;overflow:auto;margin:8px 0">${docs.map(d => `<label style="display:flex;gap:8px;align-items:center;padding:4px 0"><input type="checkbox" style="width:auto" value="${d.id}" checked><span>${esc(d.title)} <small class="muted">(${d.pages.length} صفحة)</small></span></label>`).join('')}</div>
  <div class="row"><button class="btn sec" id="xall">تحديد الكل</button><button class="btn sec" id="xnone">إلغاء التحديد</button></div>
  <button class="btn block" id="x-share">📤 مشاركة / حفظ (قايمة أندرويد)</button><button class="btn sec block" id="x-dl">⬇️ تنزيل على الموبايل</button><div id="xs" class="muted"></div>
  <p class="muted">الملفات بتتفك تشفيرها لحظة التصدير بس، وبعد ما تخرج من التطبيق بتبقى ملفات عادية غير محمية. اختار مكان آمن.</p><button class="btn sec block" data-a="close">إغلاق</button>`);
  const q = i => sh.querySelector(i);
  q('#xall').onclick = () => sh.querySelectorAll('#xl input').forEach(i => i.checked = true); q('#xnone').onclick = () => sh.querySelectorAll('#xl input').forEach(i => i.checked = false);
  const build = async () => {
    const ds = [...sh.querySelectorAll('#xl input:checked')].map(i => S.docs.find(d => d.id === i.value)).filter(Boolean); if (!ds.length) { toast('اختار ورقة'); return null; }
    const out = [];
    if (q('#x1').value === 'pdf') { q('#xs').textContent = 'جاري تجهيز الـ PDF…'; const b = await makePDF(ds); out.push({ name: safeName(ds.length === 1 ? ds[0].title : title) + '.pdf', blob: b, type: 'application/pdf' }); }
    else { const used = {}; let k = 0; for (const d of ds) for (let i = 0; i < d.pages.length; i++) { q('#xs').textContent = 'جاري التجهيز ' + (++k); const b = await getBlob(d.pages[i].bid); if (!b) continue; let n = safeName(d.title) + (d.pages.length > 1 ? '_' + (i + 1) : ''); used[n] = (used[n] || 0) + 1; if (used[n] > 1) n += '_' + used[n]; out.push({ name: n + '.jpg', blob: new Blob([b], { type: 'image/jpeg' }), type: 'image/jpeg' }); } }
    q('#xs').textContent = ''; return out.length ? out : null;
  };
  const dl = async out => {
    if (out.length === 1) { download(out[0].blob, out[0].name); return toast('اتنزل في التنزيلات'); }
    const fs = []; for (const o of out) fs.push({ name: o.name, data: new Uint8Array(await o.blob.arrayBuffer()) });
    download(makeZip(fs), safeName(title) + '.zip'); toast('اتنزل ملف ZIP في التنزيلات');
  };
  q('#x-share').onclick = async () => {
    try {
      const out = await build(); if (!out) return; const files = out.map(o => new File([o.blob], o.name, { type: o.type }));
      if (navigator.canShare && navigator.canShare({ files })) { try { await navigator.share({ files, title: safeName(title) }); return; } catch (e) { if (e.name === 'AbortError') return; } }
      await dl(out); toast('المشاركة مش متاحة هنا، اتنزلت بدل كده');
    } catch (e) { console.warn(e); q('#xs').textContent = ''; toast('تعذر التصدير'); }
  };
  q('#x-dl').onclick = async () => { try { const out = await build(); if (out) await dl(out); } catch (e) { console.warn(e); q('#xs').textContent = ''; toast('تعذر التصدير'); } };
}

/* ---------- re-sort stored papers ---------- */
const lastResort = () => { try { return JSON.parse(localStorage.getItem('mk_lastresort') || 'null'); } catch (e) { return null; } };
function resortSheet() {
  const last = lastResort();
  const sh = sheet(`<h2>🔄 إعادة ترتيب الأوراق</h2><p class="muted">بيقرا الأوراق المحفوظة تاني ويحط كل ورقة في مجلدها (بطاقات، محاضر وجلسات، توكيلات، أحكام). اللي مش واضح بيفضل زي ما هو. أول مرة ممكن تاخد وقت لو الأوراق كتير، سيب التطبيق مفتوح.</p>
  <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="rs" value="u" checked style="width:auto"> الأوراق اللي ما رتبتهاش بإيدي بس</label>
  <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="rs" value="a" style="width:auto"> كل الأوراق (حتى اللي حطيتها بإيدي في مجلد)</label>
  <button class="btn block" id="rs-go">ابدأ</button><div id="rsp" class="muted" style="margin-top:8px"></div>
  ${last && last.moves && last.moves.length ? `<button class="btn sec block" id="rs-undo">↩️ تراجع عن آخر ترتيب (${last.moves.length} ورقة)</button>` : ''}<button class="btn sec block" data-a="close">إغلاق</button>`);
  const q = i => sh.querySelector(i);
  if (q('#rs-undo')) q('#rs-undo').onclick = async () => {
    const l = lastResort(); let n = 0; for (const m of l.moves) { const d = S.docs.find(x => x.id === m.id); if (!d) continue; d.folder = m.from; d.manual = m.fm; d.auto = m.fa; await saveRec('d', d); n++; }
    localStorage.removeItem('mk_lastresort'); render(); q('#rsp').textContent = 'رجّعت ' + n + ' ورقة مكانها'; q('#rs-undo').remove();
  };
  q('#rs-go').onclick = async () => {
    const all = sh.querySelector('input[name=rs]:checked').value === 'a'; q('#rs-go').disabled = true; q('#rsp').textContent = 'جاري التحضير…';
    const moves = []; let fail = 0, ocrN = 0, total = 0;
    try {
      OCR.pause = true;
      for (let i = 0; i < 300 && OCR.busy; i++) { if (i % 3 === 0) q('#rsp').textContent = 'بستنى القراءة الجارية تخلص وبعدين أبدأ… (' + Math.round(i * .3) + ' ث)'; await new Promise(r => setTimeout(r, 300)); }
      if (OCR.busy) throw new Error('القراءة الجارية واقفة، جرب تاني بعد دقيقة');
      OCR.busy = true;
      const ds = S.docs.filter(d => d.folder !== 'f_trash' && (all || !d.manual)); total = ds.length;
      if (!total) q('#rsp').textContent = 'مفيش أوراق تتفحص.';
      for (let i = 0; i < ds.length; i++) {
        const d = ds[i]; q('#rsp').textContent = 'جاري الترتيب ' + (i + 1) + ' من ' + total + (fail ? ' • تعذر ' + fail : '');
        try {
          if (!d.ocrDone || !d.ocr) { let t = ''; for (const p of d.pages) { const b = await getBlob(p.bid); if (b) t += '\n' + await ocrBuf(b); } d.ocr = t.trim(); d.ocrDone = true; d.ocrFail = 0; ocrN++; await saveRec('d', d); }
          const f = classify(d.ocr + ' ' + (d.title || ''), d.card);
          const prevF = d.folder, pm = !!d.manual, pa = !!d.auto; d.manual = false; const nf = applyClientTarget(d, f); if (nf !== prevF) { moves.push({ id: d.id, from: prevF, fm: pm, fa: pa, to: nf }); } else { d.manual = pm; d.auto = pa; } await saveRec('d', d);
        } catch (e) { console.warn('resort', e); fail++; OCR.worker = null; }
        await new Promise(r => setTimeout(r, 20));
      }
    } catch (e) { console.warn('resort', e); q('#rsp').innerHTML = '⚠️ ' + esc((e && e.message) || 'حصلت مشكلة') + (moves.length ? '<br>اللي اتنقل لحد دلوقتي (' + moves.length + ') اتحفظ.' : ''); }
    finally { OCR.busy = false; OCR.pause = false; ocrStatus(); }
    if (moves.length) localStorage.setItem('mk_lastresort', JSON.stringify({ at: Date.now(), moves }));
    const by = {}; moves.forEach(m => by[m.to] = (by[m.to] || 0) + 1);
    q('#rsp').innerHTML = `<b>خلص.</b> فُحصت ${total} ورقة، اتنقل ${moves.length}${ocrN ? '، اتقرا نصها ' + ocrN : ''}${fail ? '، تعذر ' + fail : ''}.<br>${Object.keys(by).map(k => esc(folderName(k)) + ': ' + by[k]).join('<br>')}${total - moves.length - fail ? '<br>فضلت زي ما هي (مش واضحة أو في مكانها الصح): ' + (total - moves.length - fail) : ''}`;
    render(); kickOCR();
    if (moves.length && !q('#rs-undo')) { const b = document.createElement('button'); b.className = 'btn sec block'; b.textContent = '↩️ تراجع عن الترتيب ده'; b.onclick = () => { closeSheet(b); resortSheet(); setTimeout(() => document.querySelector('#rs-undo') && document.querySelector('#rs-undo').click(), 50); }; q('#rsp').after(b); }
  };
}

/* ---------- move papers between folders ---------- */
function movePicker(ids, after) {
  const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean); if (!ds.length) return toast('اختار ورقة');
  const sh = sheet(`<h2>📂 نقل ${ds.length} ${ds.length === 1 ? 'ورقة' : 'ورقة'} إلى…</h2><div id="mvl">${S.folders.map(f => `<button class="btn sec block" data-fid="${f.id}">${f.icon || '👤'} ${esc(f.name)}</button>`).join('')}</div><button class="btn block" id="mv-new">➕ مجلد جديد (وانقل ليه)</button><button class="btn sec block" data-a="close">إلغاء</button>`);
  const go = async fid => { for (const d of ds) { d.folder = fid; d.manual = true; d.auto = false; await saveRec('d', d); } closeSheet(sh.firstChild); if (after) after(); render(); toast('اتنقلت ' + ds.length + ' ورقة إلى «' + folderName(fid) + '»'); };
  sh.querySelectorAll('[data-fid]').forEach(b => b.onclick = () => go(b.dataset.fid));
  sh.querySelector('#mv-new').onclick = async () => { const n = prompt('اسم المجلد الجديد (مثلاً اسم العميل)'); if (!n || !n.trim()) return; const f = { id: uid('f_'), name: n.trim(), icon: '👤' }; S.folders.push(f); await saveRec('f', f); go(f.id); };
}
const selCard = d => `<button class="card doc" data-a="seltog" data-id="${d.id}" style="${view.sel.has(d.id) ? 'outline:3px solid #0f3d3e;background:#dff0ec' : ''}"><img src="${d.thumb}" alt=""><div>${view.sel.has(d.id) ? '✅' : '⬜'} ${esc(d.title)}<small>${isClientF(S.folders.find(x => x.id === d.folder)) && d.type && d.type !== 'f_oth' ? '🏷️ ' + esc(folderName(d.type)) : esc(d.client || folderName(d.folder))}</small></div></button>`;

/* ---------- duplicate finder (never deletes without asking) ---------- */
async function docSha(d) {
  if (d.sha) return d.sha; const p = d.pages[0]; const b = p && await getBlob(p.bid); if (!b) return '';
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', b)); let s = ''; for (let i = 0; i < 8; i++) s += h[i].toString(16).padStart(2, '0');
  d.sha = s; try { await saveRec('d', d); } catch (e) { } return s;
}
const tokSet = t => new Set(norm(t || '').split(/\s+/).filter(w => w.length > 2));
function jacc(a, b) { if (!a.size || !b.size) return 0; let i = 0; for (const x of a) if (b.has(x)) i++; return i / (a.size + b.size - i); }
async function dupScan(onProg) {
  const ds = S.docs.slice(); for (let i = 0; i < ds.length; i++) { if (onProg && i % 5 === 0) onProg(i, ds.length); await docSha(ds[i]); }
  const par = ds.map((_, i) => i), find = i => par[i] === i ? i : (par[i] = find(par[i])), uni = (a, b) => { par[find(a)] = find(b); };
  const kind = {}; const toks = ds.map(d => (d.ocr && d.ocr.length >= 60) ? tokSet(d.ocr) : null);
  for (let i = 0; i < ds.length; i++) for (let j = i + 1; j < ds.length; j++) {
    const a = ds[i], b = ds[j]; let k = null;
    if (a.sha && a.sha === b.sha) k = 'same';
    else if (a.pages[0] && b.pages[0] && a.pages[0].hash && b.pages[0].hash && hamm(a.pages[0].hash, b.pages[0].hash) <= 4) k = 'similar';
    else if (toks[i] && toks[j] && jacc(toks[i], toks[j]) >= .9) k = 'similar';
    if (k) { uni(i, j); const r = find(i); kind[r] = kind[r] === 'similar' || k === 'similar' ? 'similar' : 'same'; }
  }
  const groups = {}; ds.forEach((d, i) => { (groups[find(i)] = groups[find(i)] || []).push(d); });
  // recompute kind per final root: any non-same pair makes the group "similar"
  return Object.values(groups).filter(g => g.length > 1).map(g => {
    let same = true; for (let i = 0; i < g.length && same; i++) for (let j = i + 1; j < g.length; j++) if (!(g[i].sha && g[i].sha === g[j].sha)) { same = false; break; }
    const keep = g.slice().sort((a, b) => ((b.manual ? 4 : 0) + (b.client || b.caseNo ? 2 : 0) + (b.ocrDone ? 1 : 0)) - ((a.manual ? 4 : 0) + (a.client || a.caseNo ? 2 : 0) + (a.ocrDone ? 1 : 0)) || a.ts - b.ts)[0];
    return { docs: g.slice().sort((a, b) => a.ts - b.ts), same, keep: keep.id };
  }).sort((a, b) => (b.same - a.same));
}
async function dupSheet() {
  const sh = sheet('<h2>🔍 البحث عن أوراق مكررة</h2><p id="dp" class="muted">جاري الفحص…</p><div id="dg"></div>'); const q = i => sh.querySelector(i);
  let groups; try { groups = await dupScan((i, n) => { q('#dp').textContent = 'جاري الفحص ' + i + ' من ' + n; }); } catch (e) { console.warn(e); q('#dp').textContent = '⚠️ تعذر الفحص: ' + ((e && e.message) || ''); sh.firstChild.insertAdjacentHTML('beforeend', '<button class="btn sec block" data-a="close">إغلاق</button>'); return; }
  if (!groups.length) { q('#dp').textContent = '✅ مفيش أوراق مكررة.'; sh.firstChild.insertAdjacentHTML('beforeend', '<button class="btn sec block" data-a="close">إغلاق</button>'); return; }
  q('#dp').innerHTML = `لقيت <b>${groups.length}</b> مجموعة. الأوراق الزيادة متعلّم عليها مسبقًا، وانت اللي بتقرر. <b>مفيش حاجة بتتمسح غير لما تضغط "حذف المحدد" وتأكد.</b>`;
  q('#dg').innerHTML = groups.map((g, gi) => `<div class="card" style="margin:8px 0" data-g="${gi}"><div class="badge" style="display:inline-block;margin-bottom:6px">${g.same ? 'نفس الصورة بالظبط' : 'متشابهة'}</div><div style="display:flex;gap:8px;overflow-x:auto">${g.docs.map(d => `<label style="flex:0 0 120px;font-size:12px"><img src="${d.thumb}" style="width:120px;height:120px;object-fit:cover;border-radius:8px;display:block"><input type="checkbox" style="width:auto" value="${d.id}" ${d.id === g.keep ? '' : 'checked'}> ${d.id === g.keep ? 'هتفضل' : 'حذف'}<br>${esc(d.title)}<br><small class="muted">${esc(folderName(d.folder))}</small></label>`).join('')}</div></div>`).join('') +
    '<button class="btn red block" id="dd">🗑️ حذف المحدد</button><button class="btn sec block" data-a="close">إغلاق (من غير حذف)</button>';
  const upd = () => { const n = sh.querySelectorAll('#dg input:checked').length; q('#dd').textContent = '🗑️ حذف المحدد (' + n + ')'; q('#dd').disabled = !n; };
  sh.querySelectorAll('#dg input').forEach(i => i.onchange = upd); upd();
  q('#dd').onclick = async () => {
    for (const c of sh.querySelectorAll('[data-g]')) { const all = c.querySelectorAll('input'), sel = c.querySelectorAll('input:checked'); if (all.length === sel.length) return toast('سيب نسخة واحدة على الأقل من كل مجموعة'); }
    const ids = [...sh.querySelectorAll('#dg input:checked')].map(i => i.value); if (!ids.length) return;
    if (!confirm('هتحذف ' + ids.length + ' ورقة نهائيًا. تأكيد؟')) return;
    let n = 0; for (const id of ids) { const d = S.docs.find(x => x.id === id); if (!d) continue; for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); S.docs = S.docs.filter(x => x !== d); n++; }
    closeSheet(q('#dd')); render(); toast('اتحذفت ' + n + ' ورقة مكررة');
  };
}

/* ---------- views ---------- */
function render() {
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('on', b.dataset.v === (view.n === 'folder' ? 'home' : view.n)));
  $('#fab').style.display = ['home', 'folder'].includes(view.n) && !view.sel ? '' : 'none';
  const m = $('#main'); $('#ttl').textContent = 'مكتبي';
  ({ home: vHome, all: vAll, folder: vFolder, search: vSearch, agenda: vAgenda, more: vMore }[view.n] || vHome)(m);
  ocrStatus();
}
function upcomingBanner() {
  const items = S.sessions.filter(s => { const d = dayDiff(s.date); return d === 0 || d === 1; }).sort((a, b) => (a.date + a.time).localeCompare(b.date + b.time));
  return items.map(s => `<div class="banner ${dayDiff(s.date) === 0 ? 'red' : ''}">${dayDiff(s.date) === 0 ? '🔴 النهارده' : '🟠 بكرة'}: <b>${esc(s.title)}</b> ${fmtT(s.time)} ${s.court ? '– ' + esc(s.court) : ''} ${s.caseNo ? '(قضية ' + esc(s.caseNo) + ')' : ''}</div>`).join('');
}
async function backupBanner() {
  const lb = await getMeta('lastBackup'); const last = lb ? (lb.v.v || lb.v.since || 0) : 0; const el = $('#bb');
  if (el && S.docs.length && Date.now() - last > 14 * 864e5) el.innerHTML = '<div class="banner">💾 مفيش نسخة احتياطية حديثة. لو الموبايل ضاع أو اتمسح Chrome، الأوراق بتضيع. اعمل نسخة من "المزيد".</div>';
}
function vHome(m) {
  const cnt = id => S.docs.filter(d => d.folder === id).length;
  const order = [...S.folders.filter(f => f.builtin && !f.trash), ...S.folders.filter(f => !f.builtin), ...S.folders.filter(f => f.trash)];
  m.innerHTML = `<div id="bb"></div>${upcomingBanner()}<div class="grid">${order.map(f => `<button class="card fold" data-a="folder" data-id="${f.id}"><span style="font-size:26px">${f.icon || '👤'}</span><b>${esc(f.name)}</b><small>${cnt(f.id)} ورقة</small></button>`).join('')}
  <button class="card fold" data-a="newfolder" style="background:#e1ecea"><span style="font-size:26px">➕</span><b>مجلد جديد</b><small>اسم عميل + أسماء بديلة</small></button></div>${suggDocs().length ? `<button class="btn block" data-a="sugg" style="background:#b45309">💡 ${suggDocs().length} ورقة مقترحة لعملاء، راجعها</button>` : ''}
  <button class="btn sec block" data-a="bulk">🖼️ استيراد صور من المعرض (اختار كذا صورة)</button><button class="btn sec block" data-a="resort">🔄 إعادة ترتيب الأوراق المحفوظة</button><div class="row" style="margin-top:10px"><h3 style="margin:0;flex:1">آخر الأوراق</h3><button class="btn sec" data-a="allview" data-flt="">📋 كل الأوراق وتحديد</button></div>${S.docs.length ? `<div class="grid">${S.docs.slice(0, 8).map(docCard).join('')}</div>` : '<p class="muted">لسه مفيش أوراق. اضغط 📷 لتصوير أول ورقة.</p>'}`;
  backupBanner();
}
const docCard = d => `<button class="card doc" data-a="doc" data-id="${d.id}"><img src="${d.thumb}" alt=""><div>${esc(d.title)}${d.auto ? ' <span class="badge">تلقائي</span>' : ''}<small>${isClientF(S.folders.find(x => x.id === d.folder)) && d.type && d.type !== 'f_oth' ? '🏷️ ' + esc(folderName(d.type)) : esc(d.client || folderName(d.folder))}${d.caseNo ? ' • ' + esc(d.caseNo) : ''}</small></div></button>`;
function vAll(m) {
  const flt = view.flt || ''; const lim = view.lim || 120;
  const all = S.docs.filter(d => d.folder !== 'f_trash' && (!flt || d.folder === flt));
  const ds = all.slice(0, lim);
  m.innerHTML = `<div class="row"><button class="btn sec" data-a="nav" data-v="home">← رجوع</button><h3 style="margin:0;flex:1">كل الأوراق (${all.length})</h3>${all.length && !view.sel ? '<button class="btn sec" data-a="selstart">☑️ تحديد</button>' : ''}</div>
  <div class="row" style="margin:6px 0"><button class="btn ${flt ? 'sec' : ''}" data-a="allview" data-flt="">الكل</button><button class="btn ${flt === 'f_oth' ? '' : 'sec'}" data-a="allview" data-flt="f_oth">غير مصنف</button></div>
  ${view.sel ? `<div class="muted" style="margin:6px 0">اضغط على الأوراق لتحديدها (${view.sel.size} محددة)</div>` : ''}${ds.length ? `<div class="grid">${ds.map(view.sel ? selCard : docCard).join('')}</div>` : '<p class="muted">مفيش أوراق.</p>'}${all.length > lim ? '<button class="btn sec block" data-a="allmore">عرض أكتر</button>' : ''}${view.sel ? `<div style="height:70px"></div><div style="position:fixed;left:0;right:0;bottom:62px;background:#fff;padding:8px;display:flex;gap:6px;z-index:9;box-shadow:0 -2px 8px #0003"><button class="btn" data-a="selmove" style="flex:2">📂 نقل (${view.sel.size})</button><button class="btn sec" data-a="selhide" style="color:#b91c1c">🗑️ حذف</button><button class="btn sec" data-a="selall">الكل</button><button class="btn sec" data-a="selcancel">إلغاء</button></div>` : ''}`;
}
function vFolder(m) {
  const f = S.folders.find(x => x.id === view.id); if (!f) { view = { n: 'home' }; return render(); }
  const ds = S.docs.filter(d => d.folder === f.id);
  m.innerHTML = `<div class="row"><button class="btn sec" data-a="nav" data-v="home">← رجوع</button><h3 style="margin:0;flex:1">${esc(f.name)}</h3><button class="btn" data-a="bulk" data-id="${f.id}" aria-label="إضافة صور من المعرض">➕ صور</button>${ds.length && !view.sel ? `<button class="btn sec" data-a="selstart" data-id="${f.id}">☑️ تحديد</button>` : ''}${ds.length ? `<button class="btn sec" data-a="expfolder" data-id="${f.id}" aria-label="تصدير">📤</button>` : ''}${f.builtin ? '' : `<button class="btn sec" data-a="renfolder" data-id="${f.id}">✏️</button>`}</div>
  ${view.sel ? `<div class="muted" style="margin:6px 0">اضغط على الأوراق لتحديدها (${view.sel.size} محددة)</div>` : ''}${ds.length ? `<div class="grid">${ds.map(view.sel ? selCard : docCard).join('')}</div>` : '<p class="muted">المجلد فاضي.</p>'}${view.sel ? `<div style="height:70px"></div><div style="position:fixed;left:0;right:0;bottom:62px;background:#fff;padding:8px;display:flex;gap:6px;z-index:9;box-shadow:0 -2px 8px #0003"><button class="btn" data-a="selmove" style="flex:2">📂 نقل (${view.sel.size})</button><button class="btn sec" data-a="selhide" style="color:#b91c1c">${view.id === 'f_trash' ? '🗑️ حذف نهائي' : '🗑️ حذف'}</button><button class="btn sec" data-a="selall">الكل</button><button class="btn sec" data-a="selcancel">إلغاء</button></div>` : ''}
  ${f.trash && ds.length ? `<button class="btn block" data-a="restoreall">↩️ استرجاع الكل</button><button class="btn red block" data-a="emptytrash">🗑️ إفراغ المحذوفات نهائيًا</button>` : ''}${isClientF(f) ? `<button class="btn sec block" data-a="clientedit" data-id="${f.id}">✏️ تعديل الاسم والأسماء البديلة</button>` : ''}${f.builtin ? '' : `<button class="btn red block" data-a="delfolder" data-id="${f.id}">حذف المجلد (الأوراق بترجع "غير مصنف")</button>`}`;
}

/* search */
function snippet(text, words) {
  const n = norm(text); let i = -1; for (const w of words) { i = n.indexOf(w); if (i >= 0) break; }
  if (i < 0) return ''; const raw = text.replace(/\s+/g, ' '); const s = Math.max(0, i - 25); return '…' + raw.slice(s, s + 90) + '…';
}
function vSearch(m) {
  m.innerHTML = `<div class="row"><input id="q" placeholder="ابحث باسم عميل، رقم قضية، كلمة داخل الورقة…" value="${esc(view.q || '')}" style="margin:0"><button class="btn" data-a="mic" title="بحث بالصوت">🎤</button><button class="btn sec" data-a="imgsearch" title="بحث بالصورة">📷</button></div>
  <p class="muted">🎤 الصوت محتاج نت (Chrome بيبعت الصوت لجوجل للتحويل لنص). 📷 بالصورة: صوّر ورقة والتطبيق يدور على الورقة الشبيهة ليها أو اللي فيها نفس الكلام.</p><div id="res"></div>`;
  const q = $('#q'); q.oninput = () => { view.q = q.value; doSearch(); }; doSearch();
}
function doSearch() {
  const r = $('#res'); if (!r) return; const words = norm(view.q || '').split(' ').filter(Boolean);
  if (view.imgRes) { r.innerHTML = '<h3>نتايج البحث بالصورة</h3>' + (view.imgRes.length ? view.imgRes.map(x => resItem(x.d, '', x.note)).join('') : '<p class="muted">مفيش ورقة شبيهة. (لو الصورة مش واضحة جرب تصوّر أقرب.)</p>') + '<button class="btn sec block" data-a="clearimg">مسح نتايج الصورة</button>'; return; }
  if (!words.length) { r.innerHTML = '<p class="muted">اكتب للبحث. البحث بيشمل العنوان والعميل ورقم القضية والنص المقروء من الورقة.</p>'; return; }
  const out = [];
  for (const d of S.docs) {
    const hay = norm([d.title, d.client, d.caseNo, folderName(d.folder), d.ocr].join(' '));
    if (words.every(w => hay.includes(w))) out.push({ d, sc: words.reduce((a, w) => a + hay.split(w).length - 1, 0) + (norm(d.client + ' ' + d.caseNo + ' ' + d.title).includes(words[0]) ? 5 : 0) });
  }
  out.sort((a, b) => b.sc - a.sc);
  const ses = S.sessions.filter(s => { const h = norm([s.title, s.client, s.caseNo, s.court, s.notes].join(' ')); return words.every(w => h.includes(w)); });
  r.innerHTML = (ses.length ? '<h3>مواعيد</h3>' + ses.map(s => `<button class="card" data-a="ses" data-id="${s.id}" style="margin:6px 0"><b>${esc(s.title)}</b><div class="muted">${fmtD(s.date)} ${fmtT(s.time)}</div></button>`).join('') : '') +
    '<h3>أوراق (' + out.length + ')</h3>' + (out.map(x => resItem(x.d, snippet(x.d.ocr || '', words))).join('') || '<p class="muted">مفيش نتايج. لو الورقة لسه متقرتش، استنى شوية (الحالة فوق).</p>');
}
const resItem = (d, sn, note) => `<button class="card item" data-a="doc" data-id="${d.id}" style="margin:6px 0"><img src="${d.thumb}" style="width:64px;height:64px;object-fit:cover;border-radius:8px"><div style="flex:1"><b>${esc(d.title)}</b><div class="muted">${esc(folderName(d.folder))}${d.client ? ' • ' + esc(d.client) : ''}${d.caseNo ? ' • ' + esc(d.caseNo) : ''}</div>${note ? `<div class="muted">${esc(note)}</div>` : ''}${sn ? `<div class="snip">${esc(sn)}</div>` : ''}</div></button>`;
function startMic() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition; if (!SR) return toast('المتصفح ده مش بيدعم البحث الصوتي');
  const r = new SR(); r.lang = 'ar-EG'; r.interimResults = false; toast('اتكلم دلوقتي…', 5000);
  r.onresult = e => { view.q = e.results[0][0].transcript; view.imgRes = null; render(); toast('«' + view.q + '»'); };
  r.onerror = e => toast(e.error === 'not-allowed' ? 'اسمح بالميكروفون' : e.error === 'network' ? 'البحث الصوتي محتاج نت' : 'ماسمعتش، جرب تاني');
  try { r.start(); } catch (e) { }
}
async function imageSearch() {
  const res = await openCamera('search'); if (!res) return; const s = res.shots[0];
  toast('جاري المقارنة…', 8000); let text = ''; try { text = await ocrBuf(s.buf); } catch (e) { }
  const words = [...new Set(norm(text).split(' ').filter(w => w.length > 2))]; const out = [];
  for (const d of S.docs) {
    const hs = d.pages.map(p => hamm(p.hash || '0'.repeat(64), s.hash)); const hd = Math.min(...hs);
    let ov = 0; if (words.length && d.ocr) { const set = new Set(norm(d.ocr).split(' ')); ov = words.filter(w => set.has(w)).length / words.length; }
    const sc = Math.max(ov, hd <= 14 ? 1 - hd / 32 : 0); if (sc >= .25) out.push({ d, sc, note: ov >= .25 ? 'تشابه في النص ' + Math.round(ov * 100) + '%' : 'تشابه في الشكل' });
  }
  out.sort((a, b) => b.sc - a.sc); view = { n: 'search', imgRes: out.slice(0, 15) }; render(); $('#toast').style.display = 'none';
}

/* doc viewer */
async function openDoc(id) {
  const d = S.docs.find(x => x.id === id); if (!d) return;
  const sh = sheet('<p>جاري الفتح…</p>', 'full'); const bx = sh.firstChild;
  let imgs = ''; for (const p of d.pages) { const b = await getBlob(p.bid); if (b) { const u = URL.createObjectURL(new Blob([b], { type: 'image/jpeg' })); imgs += `<img class="pg" data-url="${u}" src="${u}">`; } }
  const fo = id => S.folders.map(f => `<option value="${f.id}" ${f.id === id ? 'selected' : ''}>${esc(f.name)}</option>`).join('');
  bx.innerHTML = `<div class="row"><button class="btn sec" data-a="close">← رجوع</button><b style="flex:1">${esc(d.title)}</b></div>${imgs}
  <label>العنوان</label><input id="e1" value="${esc(d.title)}"><label>العميل</label><input id="e2" list="clients" value="${esc(d.client)}"><label>رقم القضية</label><input id="e3" value="${esc(d.caseNo)}">
  <label>المجلد ${d.auto && !d.manual ? '<span class="badge">اتصنف تلقائي</span>' : ''} (غيّره لو التصنيف غلط)</label><select id="e4">${fo(d.folder)}</select>${clientsList()}
  <label>النص المقروء ${d.ocrDone ? '' : '(لسه بيتقرا…)'} - تقدر تصححه</label><textarea id="e5">${esc(d.ocr)}</textarea>
  <button class="btn block" id="e-save">حفظ التعديلات</button><button class="btn block" id="e-mv">📂 نقل إلى مجلد</button><button class="btn sec block" id="e-share">مشاركة PDF</button><button class="btn sec block" id="e-exp">📤 تصدير الصورة الأصلية / حفظ</button><button class="btn sec block" id="e-re">إعادة قراءة النص والتصنيف</button><button class="btn red block" id="e-del">حذف</button>`;
  bx.querySelector('#e-save').onclick = async () => {
    d.title = bx.querySelector('#e1').value.trim() || d.title; d.client = bx.querySelector('#e2').value.trim(); d.caseNo = bx.querySelector('#e3').value.trim(); d.ocr = bx.querySelector('#e5').value;
    const f = bx.querySelector('#e4').value; if (f !== d.folder) { d.folder = f; d.manual = true; d.auto = false; }
    await saveRec('d', d); closeSheet(bx); render(); toast('اتحفظ');
  };
  bx.querySelector('#e-share').onclick = () => sharePDF([d], d.title);
  bx.querySelector('#e-mv').onclick = () => movePicker([d.id], () => closeSheet(bx));
  bx.querySelector('#e-exp').onclick = () => exportSheet([d], d.title);
  bx.querySelector('#e-re').onclick = async () => { d.ocrDone = false; d.ocrFail = 0; d.manual = false; await saveRec('d', d); closeSheet(bx); kickOCR(); toast('اتحطت في الدور'); render(); };
  bx.querySelector('#e-del').onclick = async () => { if (d.folder !== 'f_trash') { if (!confirm('تنقل الورقة للمحذوفات؟ (تقدر ترجعها)')) return; closeSheet(bx); await trashDocs([d.id]); return; } if (!confirm('تحذف الورقة نهائيًا؟')) return; for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); S.docs = S.docs.filter(x => x !== d); closeSheet(bx); render(); toast('اتحذفت'); };
}

/* ---------- agenda ---------- */
function vAgenda(m) {
  const all = [...S.sessions].sort((a, b) => (a.date + (a.time || '')).localeCompare(b.date + (b.time || '')));
  const up = all.filter(s => dayDiff(s.date) >= 0), past = all.filter(s => dayDiff(s.date) < 0).reverse();
  const it = s => { const d = dayDiff(s.date); return `<button class="card ${d === 0 ? 'today' : d === 1 ? 'tmrw' : ''}" data-a="ses" data-id="${s.id}" style="margin:6px 0"><b>${esc(s.title)}</b><div class="muted">${fmtD(s.date)} ${fmtT(s.time)} ${d === 0 ? '• النهارده' : d === 1 ? '• بكرة' : d > 1 ? '• بعد ' + d + ' يوم' : ''}</div><div class="muted">${[s.court, s.caseNo && 'قضية ' + s.caseNo, s.client].filter(Boolean).map(esc).join(' • ')}</div></button>`; };
  m.innerHTML = `<div class="row"><button class="btn" data-a="newses" style="flex:1">➕ جلسة / ميعاد</button><button class="btn sec" data-a="deadline" style="flex:1">⏳ ميعاد الطعن</button></div>
  <div class="row"><button class="btn sec" data-a="ics" style="flex:1">📲 تصدير للتقويم (تنبيه قبلها بيوم)</button></div>
  <p class="muted">التنبيه بيظهر لك قبل الميعاد بيوم الساعة ٦ مساءً. اقرأ "المزيد ← حدود التنبيهات" عشان تعرف الضمان الحقيقي.</p>
  <h3>القادمة (${up.length})</h3>${up.map(it).join('') || '<p class="muted">مفيش مواعيد قادمة.</p>'}${past.length ? `<h3>فاتت</h3>${past.slice(0, 15).map(it).join('')}` : ''}`;
}
function sesForm(s) {
  const n = !s; s = s || { id: uid('s'), title: '', date: ymd(new Date(Date.now() + 864e5)), time: '09:00', court: '', caseNo: '', client: '', notes: '' };
  const sh = sheet(`<h2>${n ? 'جلسة / ميعاد جديد' : 'تعديل'}</h2><label>العنوان (مثلاً: جلسة قضية ...)</label><input id="s1" value="${esc(s.title)}"><label>التاريخ</label><input type="date" id="s2" value="${s.date}"><label>الساعة</label><input type="time" id="s3" value="${s.time || ''}">
  <label>المحكمة / المكان</label><input id="s4" value="${esc(s.court)}"><label>رقم القضية</label><input id="s5" value="${esc(s.caseNo)}"><label>العميل</label><input id="s6" list="clients" value="${esc(s.client)}"><label>ملاحظات</label><textarea id="s7">${esc(s.notes)}</textarea>${clientsList()}
  <button class="btn block" id="s-save">حفظ</button>${n ? '' : '<button class="btn sec block" id="s-ics">تصدير للتقويم</button><button class="btn red block" id="s-del">حذف</button>'}`);
  const q = i => sh.querySelector(i);
  q('#s-save').onclick = async () => {
    s.title = q('#s1').value.trim(); s.date = q('#s2').value; s.time = q('#s3').value; s.court = q('#s4').value.trim(); s.caseNo = q('#s5').value.trim(); s.client = q('#s6').value.trim(); s.notes = q('#s7').value;
    if (!s.title || !s.date) return toast('اكتب العنوان والتاريخ');
    await saveRec('s', s); if (!S.sessions.includes(s)) S.sessions.push(s); await syncReminders(); closeSheet(q('#s-save')); render(); toast('اتحفظ'); askNotif();
  };
  if (!n) { q('#s-del').onclick = async () => { if (!confirm('تحذف الميعاد؟')) return; await delRec(s.id); S.sessions = S.sessions.filter(x => x !== s); await syncReminders(); closeSheet(q('#s-del')); render(); }; q('#s-ics').onclick = () => exportICS([s]); }
}
async function syncReminders() {
  const keep = new Set();
  for (const s of S.sessions) {
    if (!s.date) continue; const [y, m, d] = s.date.split('-').map(Number); const fire = new Date(y, m - 1, d - 1, 18, 0).getTime();
    const id = 'r_' + s.id; keep.add(id); const old = await idb('rem', 'readonly', st => st.get(id));
    if (!old || old.fireAt !== fire) await idb('rem', 'readwrite', st => st.put({ id, fireAt: fire, text: 'عندك جلسة/ميعاد بكرة' + (s.time ? ' الساعة ' + fmtT(s.time) : '') + ' - افتح مكتبي للتفاصيل', done: old && old.fireAt === fire ? old.done : false }));
  }
  const all = await idb('rem', 'readonly', st => st.getAll()); for (const r of all) if (!keep.has(r.id)) await idb('rem', 'readwrite', st => st.delete(r.id));
  try { const reg = await navigator.serviceWorker.ready; if (reg.periodicSync) await reg.periodicSync.register('agenda', { minInterval: 3 * 3600 * 1000 }); } catch (e) { }
}
async function askNotif() { if ('Notification' in window && Notification.permission === 'default') { try { await Notification.requestPermission(); } catch (e) { } } }
async function checkDueNow() {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  const all = await idb('rem', 'readonly', st => st.getAll()); const reg = await navigator.serviceWorker.ready.catch(() => null); if (!reg) return;
  for (const r of all) if (!r.done && r.fireAt <= Date.now() && Date.now() - r.fireAt < 2 * 864e5) { await reg.showNotification('مكتبي - تذكير', { body: r.text, icon: 'icon-192.png', tag: r.id, dir: 'rtl', lang: 'ar' }); r.done = true; await idb('rem', 'readwrite', st => st.put(r)); }
}
function exportICS(list) {
  const L = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//awraq//AR', 'CALSCALE:GREGORIAN'];
  const ics = s => s.replace(/[\\;,]/g, m => '\\' + m).replace(/\n/g, '\\n');
  for (const s of list) {
    const [y, m, d] = s.date.split('-'); const [hh, mm] = (s.time || '09:00').split(':'); const st = y + m + d + 'T' + hh + mm + '00'; const en = new Date(+y, +m - 1, +d, +hh + 1, +mm); const e = en.getFullYear() + pad(en.getMonth() + 1) + pad(en.getDate()) + 'T' + pad(en.getHours()) + pad(en.getMinutes()) + '00';
    L.push('BEGIN:VEVENT', 'UID:' + s.id + '@awraq', 'DTSTAMP:' + new Date().toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z', 'DTSTART:' + st, 'DTEND:' + e, 'SUMMARY:' + ics(s.title), 'LOCATION:' + ics(s.court || ''), 'DESCRIPTION:' + ics([s.caseNo && 'قضية ' + s.caseNo, s.client, s.notes].filter(Boolean).join(' - ')),
      'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:تذكير', 'TRIGGER:-P1D', 'END:VALARM', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:تذكير', 'TRIGGER:-PT2H', 'END:VALARM', 'END:VEVENT');
  }
  L.push('END:VCALENDAR'); const blob = new Blob([L.join('\r\n')], { type: 'text/calendar' });
  const f = new File([blob], 'awraq-sessions.ics', { type: 'text/calendar' });
  if (navigator.canShare && navigator.canShare({ files: [f] })) navigator.share({ files: [f] }).catch(() => { }); else download(blob, 'awraq-sessions.ics');
  toast('افتح الملف بتطبيق التقويم (جوجل كاليندر) عشان التنبيه يشتغل حتى والتطبيق مقفول', 5000);
}
function download(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 4000); }

/* appeal deadlines */
const PRESETS = [
  ['استئناف حكم مدني / تجاري (٤٠ يوم)', 40], ['استئناف في مسألة مستعجلة (١٥ يوم)', 15], ['استئناف أحوال شخصية (٤٠ يوم)', 40], ['نقض مدني (٦٠ يوم)', 60],
  ['استئناف حكم جنح (١٠ أيام)', 10], ['معارضة في حكم جنحة غيابي (١٠ أيام من الإعلان)', 10], ['نقض جنائي (٦٠ يوم)', 60], ['طعن أمام مجلس الدولة (٦٠ يوم)', 60], ['مدة أخرى بالأيام', 0]
];
function deadlineSheet() {
  const sh = sheet(`<h2>⏳ حاسبة ميعاد الطعن</h2><label>نوع الطعن</label><select id="k1">${PRESETS.map((p, i) => `<option value="${i}">${p[0]}</option>`).join('')}</select>
  <div id="kc" hidden><label>عدد الأيام</label><input type="number" id="k4" value="30"></div><label>تاريخ صدور الحكم (أو الإعلان لو الميعاد بيبدأ منه)</label><input type="date" id="k2" value="${ymd(new Date())}">
  <div id="kr" class="banner" style="margin-top:10px"></div><button class="btn block" id="k-add">➕ أضفه للأجندة بتنبيه</button>
  <p class="muted">⚠️ أداة مساعدة تقديرية: اليوم الأول بيتحسب من اليوم التالي للتاريخ. المدد المسجلة هنا عامة وممكن تختلف حسب نوع الدعوى أو التعديلات أو المواعيد المسافة، راجعها بنفسك في النص القانوني قبل الاعتماد.</p>`);
  const q = i => sh.querySelector(i); let end = null;
  const calc = () => {
    const p = PRESETS[+q('#k1').value]; q('#kc').hidden = p[1] !== 0; const days = p[1] || +q('#k4').value || 0; const v = q('#k2').value; if (!v) return;
    const [y, m, d] = v.split('-').map(Number); end = new Date(y, m - 1, d + days); const wd = end.getDay(); let note = '';
    let eff = new Date(end); if (wd === 5) { eff.setDate(eff.getDate() + 2); note = '<br>آخر يوم بيوافق جمعة (إجازة). لو اتأجل لأول يوم عمل يبقى: <b>' + eff.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long' }) + '</b>. الأحوط تقدم قبل الجمعة.'; } else if (wd === 6) { eff.setDate(eff.getDate() + 1); note = '<br>آخر يوم بيوافق سبت. راجع إذا كان بيترحّل (إجازة رسمية/عطلة). الأحوط تقدم قبله.'; }
    q('#kr').innerHTML = `آخر يوم: <b>${end.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })}</b> (باقي ${dayDiff(ymd(end))} يوم من النهارده)${note}`;
  };
  ['#k1', '#k2', '#k4'].forEach(i => q(i).oninput = calc); calc();
  q('#k-add').onclick = async () => { if (!end) return; const p = PRESETS[+q('#k1').value]; const s = { id: uid('s'), title: 'آخر ميعاد: ' + p[0].replace(/ \(.*\)/, ''), date: ymd(end), time: '', court: '', caseNo: '', client: '', notes: 'حكم بتاريخ ' + q('#k2').value }; await saveRec('s', s); S.sessions.push(s); await syncReminders(); closeSheet(q('#k-add')); view = { n: 'agenda' }; render(); toast('اتضاف. عدّل عليه رقم القضية والعميل'); askNotif(); };
}

/* ---------- PDF ---------- */
async function makePDF(docs) {
  const imgs = []; for (const d of docs) for (const p of d.pages) { const b = await getBlob(p.bid); if (b) imgs.push({ b: new Uint8Array(b), w: p.w, h: p.h }); }
  if (!imgs.length) throw new Error('no pages'); const parts = []; const offs = []; let off = 0;
  const push = s => { const b = typeof s === 'string' ? enc.encode(s) : s; parts.push(b); off += b.length; };
  const obj = (n, body) => { offs[n] = off; push(n + ' 0 obj\n'); if (typeof body === 'string') push(body); else for (const x of body) push(x); push('\nendobj\n'); };
  push('%PDF-1.4\n'); obj(1, '<</Type/Catalog/Pages 2 0 R>>'); obj(2, '<</Type/Pages/Kids[' + imgs.map((_, i) => (5 + i * 3) + ' 0 R').join(' ') + ']/Count ' + imgs.length + '>>');
  imgs.forEach((im, i) => {
    const land = im.w > im.h, PW = land ? 842 : 595, PH = land ? 595 : 842, mg = 24; const sc = Math.min((PW - 2 * mg) / im.w, (PH - 2 * mg) / im.h); const W = im.w * sc, H = im.h * sc, X = (PW - W) / 2, Y = (PH - H) / 2;
    obj(3 + i * 3, ['<</Type/XObject/Subtype/Image/Width ' + im.w + '/Height ' + im.h + '/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length ' + im.b.length + '>>\nstream\n', im.b, '\nendstream']);
    const c = 'q ' + W.toFixed(2) + ' 0 0 ' + H.toFixed(2) + ' ' + X.toFixed(2) + ' ' + Y.toFixed(2) + ' cm /Im0 Do Q'; obj(4 + i * 3, '<</Length ' + c.length + '>>\nstream\n' + c + '\nendstream');
    obj(5 + i * 3, '<</Type/Page/Parent 2 0 R/MediaBox[0 0 ' + PW + ' ' + PH + ']/Resources<</XObject<</Im0 ' + (3 + i * 3) + ' 0 R>>>>/Contents ' + (4 + i * 3) + ' 0 R>>');
  });
  const n = 3 + imgs.length * 3; const xr = off; let x = 'xref\n0 ' + n + '\n0000000000 65535 f \n'; for (let i = 1; i < n; i++) x += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
  push(x + 'trailer\n<</Size ' + n + '/Root 1 0 R>>\nstartxref\n' + xr + '\n%%EOF'); return new Blob(parts, { type: 'application/pdf' });
}
async function sharePDF(docs, name) {
  try {
    toast('جاري تجهيز الـ PDF…'); const blob = await makePDF(docs); const fn = (name || 'awraq').replace(/[\\/:*?"<>|]/g, '_').slice(0, 40) + '.pdf'; const f = new File([blob], fn, { type: 'application/pdf' });
    if (navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f], title: fn }); return; } catch (e) { if (e.name === 'AbortError') return; } }
    download(blob, fn); toast('اتنزل الـ PDF في التنزيلات');
  } catch (e) { toast('تعذر تجهيز الـ PDF'); console.warn(e); }
}
function bundleSheet() {
  const cases = [...new Set(S.docs.map(d => d.caseNo).filter(Boolean))], clients = [...new Set(S.docs.map(d => d.client).filter(Boolean))];
  const sh = sheet(`<h2>📎 تجميع أوراق في PDF واحد</h2><label>اختار قضية</label><select id="b1"><option value="">— الكل —</option>${cases.map(c => `<option value="c:${esc(c)}">قضية ${esc(c)}</option>`).join('')}${clients.map(c => `<option value="k:${esc(c)}">عميل ${esc(c)}</option>`).join('')}${S.folders.map(f => `<option value="f:${f.id}">مجلد ${esc(f.name)}</option>`).join('')}</select>
  <div id="bl"></div><button class="btn block" id="b-go">إنشاء PDF ومشاركته</button><p class="muted">الأوراق المختارة بالترتيب (الأقدم أولًا). بعد المشاركة الملف بيخرج من حماية التطبيق، فاختار المرسل له بعناية.</p>`);
  const q = i => sh.querySelector(i); const list = () => { const v = q('#b1').value; let ds = S.docs.filter(d => !v || (v[0] === 'c' ? d.caseNo === v.slice(2) : v[0] === 'k' ? d.client === v.slice(2) : d.folder === v.slice(2))); ds = ds.slice().reverse(); q('#bl').innerHTML = ds.map(d => `<label style="display:flex;gap:8px;align-items:center;margin:4px 0;font-size:15px;color:inherit"><input type="checkbox" style="width:auto;margin:0" value="${d.id}" checked> <img src="${d.thumb}" style="width:36px;height:36px;object-fit:cover;border-radius:6px"> ${esc(d.title)}</label>`).join('') || '<p class="muted">مفيش أوراق.</p>'; };
  q('#b1').onchange = list; list();
  q('#b-go').onclick = async () => { const ids = [...sh.querySelectorAll('#bl input:checked')].map(i => i.value); const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean); if (!ds.length) return toast('اختار ورقة'); const v = q('#b1').value; await sharePDF(ds, v ? v.slice(2) : 'أوراق'); };
}

/* ---------- backup / PIN ---------- */
async function exportBackup() {
  const pin = prompt('اكتب الرقم السري للتأكيد'); if (!pin) return; const a = (await getMeta('auth')).v;
  let kk; try { kk = await deriveKey(pin, a.salt); await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, kk, a.ct); } catch (e) { return toast('الرقم السري غلط'); }
  toast('جاري التجهيز…', 8000); const recs = await idb('recs', 'readonly', s => s.getAll()); const bl = await idb('blobs', 'readonly', s => s.getAll());
  const j = r => JSON.stringify({ id: r.id, kind: r.kind, iv: b64(r.iv), ct: b64(new Uint8Array(r.ct)) });
  const parts = ['{"v":1,"auth":' + JSON.stringify({ salt: b64(a.salt), iv: b64(a.iv), ct: b64(new Uint8Array(a.ct)) }) + ',"recs":[' + recs.map(j).join(',') + '],"blobs":['];
  bl.forEach((r, i) => parts.push((i ? ',' : '') + j(r)));
  let wpart = ''; try { const w = localStorage.getItem(WKEY); if (w) { const we = await encBuf(enc.encode(w), kk); wpart = ',"wallet":' + JSON.stringify({ iv: b64(we.iv), ct: b64(new Uint8Array(we.ct)) }); } } catch (e) { }
  parts.push(']' + wpart + '}');
  const blob = new Blob(parts, { type: 'application/octet-stream' }); const fn = 'awraq-backup-' + ymd(new Date()) + '.awraq';
  await setMeta('lastBackup', { v: Date.now() });
  const f = new File([blob], fn, { type: 'application/octet-stream' });
  if (navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f] }); return; } catch (e) { if (e.name === 'AbortError') return; } }
  download(blob, fn); toast('اتنزلت النسخة في التنزيلات. ارفعها على Google Drive. النسخة مشفرة بالرقم السري.', 6000);
}
function importBackup() {
  const i = document.createElement('input'); i.type = 'file'; i.onchange = async () => {
    const f = i.files[0]; if (!f) return; let o; try { o = JSON.parse(await f.text()); } catch (e) { return toast('الملف مش نسخة صالحة'); }
    const pin = prompt('اكتب الرقم السري بتاع النسخة دي'); if (!pin) return;
    const a = { salt: unb64(o.auth.salt), iv: unb64(o.auth.iv), ct: unb64(o.auth.ct) }; let k;
    try { k = await deriveKey(pin, a.salt); if (dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct)) !== 'awraq-ok') throw 0; } catch (e) { return toast('الرقم السري غلط'); }
    if (!confirm('الاستيراد هيستبدل كل الأوراق الحالية بالنسخة (' + o.recs.filter(r => r.kind === 'd').length + ' ورقة). تكمل؟')) return;
    let wal = null; if (o.wallet) { try { wal = dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.wallet.iv) }, k, unb64(o.wallet.ct))); const n = JSON.parse(wal).length; if (!confirm('النسخة فيها بيانات تطبيق "محفظتي" (' + n + ' عملية). تستبدل بيانات محفظتي الحالية بيها؟\n(الحالية بتتحفظ احتياطي جوه الموبايل قبل الاستبدال)')) wal = null; } catch (e) { wal = null; } }
    toast('جاري الاستيراد…', 20000);
    for (const st of ['recs', 'blobs', 'rem']) await idb(st, 'readwrite', s => s.clear());
    for (const r of o.recs) await idb('recs', 'readwrite', s => s.put({ id: r.id, kind: r.kind, iv: unb64(r.iv), ct: unb64(r.ct).buffer }));
    for (const r of o.blobs) await idb('blobs', 'readwrite', s => s.put({ id: r.id, iv: unb64(r.iv), ct: unb64(r.ct).buffer }));
    if (wal) { try { const cur = localStorage.getItem(WKEY); if (cur) localStorage.setItem(WKEY + '_before_restore', cur); localStorage.setItem(WKEY, wal); } catch (e) { } }
    await setMeta('auth', { salt: a.salt, iv: a.iv, ct: a.ct.buffer }); KEY = k; await loadAll(); await syncReminders(); view = { n: 'home' }; render(); toast('تم الاستيراد. الرقم السري بقى بتاع النسخة.', 5000); kickOCR();
  }; i.click();
}
async function changePin() {
  const old = prompt('الرقم السري الحالي'); if (!old) return; const a = (await getMeta('auth')).v;
  try { const k = await deriveKey(old, a.salt); await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct); } catch (e) { return toast('الرقم السري غلط'); }
  const n1 = prompt('الرقم السري الجديد (٤ أرقام على الأقل)'); if (!n1 || n1.length < 4) return toast('قصير'); if (prompt('أعد كتابته') !== n1) return toast('مش متطابق');
  toast('جاري إعادة التشفير…', 30000); const salt = crypto.getRandomValues(new Uint8Array(16)); const nk = await deriveKey(n1, salt);
  const recs = await idb('recs', 'readonly', s => s.getAll()); const bl = await idb('blobs', 'readonly', s => s.getAll());
  const nr = [], nb = []; for (const r of recs) { const p = await decBuf(r); const e = await encBuf(p, nk); nr.push({ id: r.id, kind: r.kind, iv: e.iv, ct: e.ct }); }
  for (const r of bl) { const p = await decBuf(r); const e = await encBuf(p, nk); nb.push({ id: r.id, iv: e.iv, ct: e.ct }); }
  const t = await encBuf(enc.encode('awraq-ok'), nk);
  await new Promise((res, rej) => { const tx = db.transaction(['recs', 'blobs', 'meta'], 'readwrite'); nr.forEach(r => tx.objectStore('recs').put(r)); nb.forEach(r => tx.objectStore('blobs').put(r)); tx.objectStore('meta').put({ k: 'auth', v: { salt, iv: t.iv, ct: t.ct } }); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
  KEY = nk; toast('اتغير الرقم السري');
}

function vMore(m) {
  const notif = 'Notification' in window ? Notification.permission : 'unsupported';
  m.innerHTML = `<h3>أدوات</h3><button class="btn block" data-a="bulk">🖼️ استيراد صور من المعرض (اختار كذا صورة)</button><button class="btn sec block" data-a="resort">🔄 إعادة ترتيب الأوراق المحفوظة</button><button class="btn sec block" data-a="dups">🔍 البحث عن أوراق مكررة</button><button class="btn sec block" data-a="expall">📤 تصدير أوراق (صور أو PDF)</button><button class="btn block" data-a="bundle">📎 تجميع أوراق قضية في PDF</button><button class="btn sec block" data-a="deadline">⏳ حاسبة ميعاد الطعن</button>
  <h3>النسخ الاحتياطي</h3><button class="btn sec block" data-a="backup">💾 نسخة احتياطية (مكتبي + محفظتي) ← Google Drive</button><button class="btn sec block" data-a="import">📥 استرجاع من نسخة احتياطية</button>
  <p class="muted">اضغط النسخة الاحتياطية واختار <b>Drive</b> من قايمة المشاركة (واختار حساب ahmedadel188166@gmail.com). الاسترجاع: اضغط 'استرجاع' واختار الملف من Drive. النسخة مشفرة بالرقم السري، وبتشمل بيانات محفظتي لو موجودة.</p>
  <h3>الأمان</h3><button class="btn sec block" data-a="lock">🔒 قفل التطبيق الآن</button><button class="btn sec block" data-a="pin">🔑 تغيير الرقم السري</button>
  <p class="muted">التطبيق بيقفل لوحده بعد ٣٠ ثانية من خروجك منه.</p>
  <h3>التنبيهات</h3><button class="btn sec block" data-a="notif">🔔 تفعيل الإشعارات (الحالة: ${notif === 'granted' ? 'مفعّلة' : notif === 'denied' ? 'مرفوضة' : notif === 'unsupported' ? 'غير مدعومة' : 'غير مفعّلة'})</button>
  <h3>حدود وصراحة</h3><div class="card muted" style="line-height:1.8">• كل الأوراق على موبايلك بس ومشفرة بالرقم السري. مفيش سيرفر ولا حساب. لو مسحت بيانات Chrome أو الموقع، أو نسيت الرقم، الأوراق بتروح. اعمل نسخة احتياطية بانتظام.<br>• مفيش فتح ببصمة الإصبع: متصفح Chrome بيمنع ربط البصمة بتشفير آمن للتطبيقات المثبتة. الحماية بالرقم السري.<br>• قراءة النص (OCR) بتشتغل على الموبايل ومن غير نت بعد أول تحميل. دقتها كويسة في المطبوع وضعيفة في الخط اليدوي، والتصنيف التلقائي تقديري وتقدر تصححه بضغطة.<br>• التنبيه: متصفح أندرويد مبيضمنش إشعار والتطبيق مقفول. استخدم "📲 تصدير للتقويم" عشان جوجل كاليندر ينبهك قبلها بيوم وقبلها بساعتين بضمان أعلى.<br>• البحث الصوتي بيحتاج نت.</div>`;
}

/* ---------- events ---------- */
const A = {
  nav: d => { view = { n: d.v }; render(); window.scrollTo(0, 0); },
  folder: d => { view = { n: 'folder', id: d.id }; render(); },
  bulk: pickBulk, dups: dupSheet, selstart: d => { view.sel = new Set(); render(); }, seltog: d => { view.sel.has(d.id) ? view.sel.delete(d.id) : view.sel.add(d.id); const y = window.scrollY; render(); window.scrollTo(0, y); }, selall: () => { (view.n === 'all' ? S.docs.filter(x => x.folder !== 'f_trash' && (!view.flt || x.folder === view.flt)).slice(0, view.lim || 120) : S.docs.filter(x => x.folder === view.id)).forEach(x => view.sel.add(x.id)); render(); }, allview: d => { view = { n: 'all', flt: d.flt || '', sel: view.sel || null, lim: 120 }; render(); }, allmore: () => { view.lim = (view.lim || 120) + 120; render(); }, selcancel: () => { view.sel = null; render(); }, selmove: () => movePicker([...view.sel], () => { view.sel = null; }), resort: resortSheet, expfolder: d => { const f = S.folders.find(x => x.id === d.id); exportSheet(S.docs.filter(x => x.folder === d.id), 'تصدير: ' + (f ? f.name : '')); }, expall: () => exportSheet(S.docs.slice(), 'تصدير أوراق'),
  cam: async () => { const r = await openCamera('doc'); if (r) scanSheet(r); },
  selhide: async () => { const ids = [...(view.sel || [])]; if (!ids.length) return toast('اختار ورقة الأول'); view.sel = null;
    if (view.id === 'f_trash') { if (!confirm('هتحذف ' + ids.length + ' ورقة نهائيًا ومش هينفع ترجعها. تأكيد؟')) { render(); return; } await purgeDocs(ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean)); render(); toast('اتحذفت نهائيًا'); }
    else { if (!confirm('تنقل ' + ids.length + ' ورقة للمحذوفات؟ (تقدر ترجعها)')) { render(); return; } await trashDocs(ids); } },
  restoreall: async () => { for (const d of S.docs.filter(x => x.folder === 'f_trash')) { d.folder = 'f_oth'; d.manual = false; d.auto = false; await saveRec('d', d); } render(); toast('اترجعت لـ غير مصنف'); },
  emptytrash: async () => { const ds = S.docs.filter(x => x.folder === 'f_trash'); if (!ds.length) return; if (!confirm('هتحذف ' + ds.length + ' ورقة نهائيًا ومش هينفع ترجعها. تأكيد؟')) return; await purgeDocs(ds); render(); toast('اتفضّت المحذوفات'); },
  newfolder: () => clientSheet(), clientedit: d => clientSheet(d.id), sugg: suggSheet,
  renfolder: async d => { const f = S.folders.find(x => x.id === d.id); const n = prompt('الاسم الجديد', f.name); if (!n || !n.trim()) return; f.name = n.trim(); await saveRec('f', f); render(); },
  delfolder: async d => { if (!confirm('تحذف المجلد؟ الأوراق هترجع لـ "غير مصنف"')) return; for (const x of S.docs.filter(x => x.folder === d.id)) { x.folder = 'f_oth'; await saveRec('d', x); } S.folders = S.folders.filter(f => f.id !== d.id); await delRec(d.id); view = { n: 'home' }; render(); },
  doc: d => openDoc(d.id), close: (d, el) => closeSheet(el),
  mic: startMic, imgsearch: imageSearch, clearimg: () => { view.imgRes = null; render(); },
  newses: () => sesForm(), ses: d => sesForm(S.sessions.find(s => s.id === d.id)), ics: () => { const l = S.sessions.filter(s => dayDiff(s.date) >= 0 && s.date); if (!l.length) return toast('مفيش مواعيد قادمة'); exportICS(l); },
  deadline: deadlineSheet, bundle: bundleSheet, backup: exportBackup, import: importBackup, pin: changePin, lock: () => showLock(),
  notif: async () => { await askNotif(); render(); if (Notification.permission === 'granted') { checkDueNow(); toast('اتفعلت. (التنبيه بيوصل لما التطبيق يتفتح أو لما Chrome يشغله في الخلفية)', 5000); } }
};
document.addEventListener('click', e => { const t = e.target.closest('[data-a]'); if (t && A[t.dataset.a]) { e.preventDefault(); A[t.dataset.a](t.dataset, t); } });

/* ---------- boot ---------- */

/* ---------- moved-to-new-address notice (old address only) ---------- */
const NEWURL = 'https://maktabi-ahmed.github.io/';
function moveNotice() {
  const b = document.createElement('div'); b.id = 'mvbar';
  b.style.cssText = 'position:fixed;left:0;right:0;top:0;z-index:50;background:#b45309;color:#fff;padding:10px 12px;text-align:center;font-weight:700;font-size:15px';
  b.innerHTML = '📢 مكتبي انتقل لعنوان جديد. اضغط هنا لتعرف الخطوات';
  b.onclick = () => {
    const sh = sheet(`<h2>📢 مكتبي بقى له عنوان جديد</h2><p>العنوان الجديد (ده اللي هتثبته كتطبيق لوحده):</p><p dir="ltr" style="word-break:break-all"><b>${NEWURL}</b></p>
    <a class="btn block" href="${NEWURL}" style="display:block;text-align:center;text-decoration:none">فتح العنوان الجديد</a>
    <h3>نقل أوراقك (٣ خطوات)</h3><ol style="line-height:2"><li>هنا: افتح المزيد ← "نسخة احتياطية" وشاركها أو احفظها (Drive أو التنزيلات).</li><li>افتح العنوان الجديد واعمل رقم سري (أي رقم).</li><li>في الجديد: المزيد ← "استرجاع من نسخة احتياطية" واختار الملف واكتب الرقم السري بتاع القديم.</li></ol>
    <p class="muted">النسخة القديمة هنا هتفضل شغالة ومحفوظة لحد ما تتأكد إن كل حاجة اتنقلت. ما تمسحش بيانات المتصفح قبل كده.</p><button class="btn sec block" data-a="close">إغلاق</button>`);
  };
  document.body.appendChild(b); const pad = document.createElement('style'); pad.textContent = '#app,#lock{padding-top:44px}'; document.head.appendChild(pad);
}
(async () => {
  try { if (location.hostname === 'mahfazti-ahmed-app.github.io') moveNotice(); } catch (e) { }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { });
  db = await openDB(); showLock();
})();
