// @ts-nocheck
/*
 * মাইক্রো টাস্ক ওয়েবসাইট — Deno Deploy সংস্করণ (এক ফাইলের অ্যাপ)
 * মূল Node.js সংস্করণ (../server.js) থেকে পোর্ট করা।
 * পার্থক্য: node:http-এর বদলে Deno.serve, data.json ফাইলের বদলে Deno KV,
 * scrypt-এর বদলে Web Crypto PBKDF2 দিয়ে পাসওয়ার্ড হ্যাশ।
 * লোকালি চালাতে: deno run --unstable-kv main.ts
 */
const PORT = Number(Deno.env.get("PORT") ?? "8080");

/* ---------- ডেটা সংরক্ষণ (Deno KV) ---------- */
const kv = await Deno.openKv();

function defaultSettings() {
  return {
    bkash: '', nagad: '', rocket: '', binance: '', paypal: '',
    feePercent: 8,
    minDeposit: 1, minWithdraw: 1, minBudget: 1.00, minPayPerWorker: 0.026,
    usdToBdt: 100
  };
}

async function getSettings() {
  const r = await kv.get(["settings"]);
  return r.value ?? defaultSettings();
}
async function saveSettings(s) { await kv.set(["settings"], s); }

/* ক্রমিক নম্বর — KV কী এলোমেলো হলেও তালিকার ক্রম ঠিক রাখতে */
async function nextSeq() {
  const r = await kv.get(["meta", "seq"]);
  const n = (typeof r.value === "number" ? r.value : 0) + 1;
  await kv.set(["meta", "seq"], n);
  return n;
}
async function userCount() {
  const r = await kv.get(["meta", "userCount"]);
  return typeof r.value === "number" ? r.value : 0;
}

/* ----- ব্যবহারকারী ----- */
async function getUserByEmail(email) {
  const r = await kv.get(["users", email]);
  return r.value ?? null;
}
async function getUserById(id) {
  const e = await kv.get(["userId", id]);
  if (!e.value) return null;
  return await getUserByEmail(e.value);
}
async function saveUser(u) {
  await kv.set(["users", u.email], u);
  await kv.set(["userId", u.id], u.email);
}

/* ----- জব / জমা / জমা-অনুরোধ / উত্তোলন ----- */
async function listAll(prefix) {
  const out = [];
  for await (const entry of kv.list({ prefix: [prefix] })) out.push(entry.value);
  out.sort((a, b) => (a._seq ?? 0) - (b._seq ?? 0));
  return out;
}
const getJob = async (id) => (await kv.get(["jobs", id])).value ?? null;
const saveJob = async (j) => { await kv.set(["jobs", j.id], j); };
const getSub = async (id) => (await kv.get(["subs", id])).value ?? null;
const saveSub = async (s) => { await kv.set(["subs", s.id], s); };
const getDep = async (id) => (await kv.get(["deps", id])).value ?? null;
const saveDep = async (d) => { await kv.set(["deps", d.id], d); };
const getWd = async (id) => (await kv.get(["wds", id])).value ?? null;
const saveWd = async (w) => { await kv.set(["wds", w.id], w); };

/* ---------- সাহায্যকারী ফাংশন ---------- */
function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const uid = () => bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
const round2 = n => Math.round((Number(n) + Number.EPSILON) * 100) / 100;

async function hashPassword(password, saltHex) {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(password)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return bytesToHex(salt) + ':' + bytesToHex(new Uint8Array(bits));
}
async function checkPassword(password, stored) {
  const parts = String(stored).split(':');
  if (parts.length !== 2) return false;
  const recomputed = await hashPassword(password, parts[0]);
  const a = recomputed.split(':')[1], b = parts[1];
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function publicUser(u) {
  return { id: u.id, name: u.name, email: u.email, isAdmin: !!u.isAdmin, deposit: u.deposit, earned: u.earned };
}
function parseCookies(req) {
  const out = {};
  (req.headers.get('cookie') || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) { try { out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } catch { /* ignore */ } }
  });
  return out;
}
async function currentUser(req) {
  const token = parseCookies(req).session;
  if (!token) return null;
  const r = await kv.get(["sessions", token]);
  if (!r.value) return null;
  return await getUserById(r.value);
}
async function readBody(req) {
  const text = await req.text();
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw new Error('bad json'); }
}
function send(code, obj, headers) {
  return new Response(JSON.stringify(obj), {
    status: code,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, headers || {})
  });
}
const err = (code, msg) => send(code, { error: msg });

const CATEGORIES = {
  'YouTube': ['চ্যানেল সাবস্ক্রাইব', 'ভিডিও দেখা + সাবস্ক্রাইব', 'লাইক ও কমেন্ট', 'ভিডিও শেয়ার'],
  'Facebook': ['পেজ ফলো', 'পোস্ট লাইক', 'গ্রুপ জয়েন', 'পোস্ট শেয়ার'],
  'Instagram': ['ফলো করা', 'পোস্ট লাইক', 'কমেন্ট'],
  'TikTok': ['ফলো করা', 'ভিডিও লাইক'],
  'ওয়েবসাইট': ['ওয়েবসাইট ভিজিট', 'সাইন আপ করা', 'রিভিউ দেওয়া'],
  'অ্যাপ': ['অ্যাপ ডাউনলোড', 'অ্যাপ রিভিউ'],
  'অন্যান্য': ['ডাটা এন্ট্রি', 'সার্ভে', 'অন্যান্য কাজ']
};
const METHODS = ['bkash', 'nagad', 'rocket', 'binance', 'paypal'];
const METHOD_NAMES = { bkash: 'বিকাশ', nagad: 'নগদ', rocket: 'রকেট', binance: 'Binance', paypal: 'PayPal' };

/* ---------- API ---------- */
async function api(req, url) {
  const p = url.pathname;
  const settings = await getSettings();
  const me = await currentUser(req);

  if (p === '/api/register' && req.method === 'POST') {
    const b = await readBody(req);
    const name = String(b.name || '').trim(), email = String(b.email || '').trim().toLowerCase(), password = String(b.password || '');
    if (!name || !email || password.length < 6) return err(400, 'নাম, ইমেইল আর কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড লাগবে।');
    if (await getUserByEmail(email)) return err(400, 'এই ইমেইল দিয়ে আগেই অ্যাকাউন্ট খোলা আছে।');
    const count = await userCount();
    const user = { id: uid(), name, email, pass: await hashPassword(password), isAdmin: count === 0, deposit: 0, earned: 0 };
    await saveUser(user);
    await kv.set(["meta", "userCount"], count + 1);
    const token = uid() + uid();
    await kv.set(["sessions", token], user.id);
    return send(200, { user: publicUser(user) }, { 'Set-Cookie': 'session=' + token + '; Path=/; HttpOnly; SameSite=Lax' });
  }

  if (p === '/api/login' && req.method === 'POST') {
    const b = await readBody(req);
    const email = String(b.email || '').trim().toLowerCase();
    const user = await getUserByEmail(email);
    if (!user || !(await checkPassword(b.password || '', user.pass))) return err(401, 'ইমেইল বা পাসওয়ার্ড ভুল।');
    const token = uid() + uid();
    await kv.set(["sessions", token], user.id);
    return send(200, { user: publicUser(user) }, { 'Set-Cookie': 'session=' + token + '; Path=/; HttpOnly; SameSite=Lax' });
  }

  if (p === '/api/logout' && req.method === 'POST') {
    const token = parseCookies(req).session;
    if (token) await kv.delete(["sessions", token]);
    return send(200, { ok: true }, { 'Set-Cookie': 'session=; Path=/; Max-Age=0' });
  }

  if (p === '/api/me' && req.method === 'GET') {
    if (!me) return err(401, 'লগইন করা নেই।');
    return send(200, { user: publicUser(me), categories: CATEGORIES, settings });
  }

  if (p === '/api/settings' && req.method === 'GET') {
    return send(200, { settings, categories: CATEGORIES });
  }

  if (p === '/api/settings' && req.method === 'PUT') {
    if (!me || !me.isAdmin) return err(403, 'শুধু অ্যাডমিন সেটিংস বদলাতে পারে।');
    const b = await readBody(req);
    const s = settings;
    ['bkash', 'nagad', 'rocket', 'binance', 'paypal'].forEach(k => { if (b[k] !== undefined) s[k] = String(b[k]).trim(); });
    ['feePercent', 'minDeposit', 'minWithdraw', 'minBudget', 'minPayPerWorker', 'usdToBdt'].forEach(k => {
      if (b[k] !== undefined && !isNaN(Number(b[k]))) s[k] = Number(b[k]);
    });
    await saveSettings(s);
    return send(200, { settings: s });
  }

  /* ----- জব ----- */
  if (p === '/api/jobs' && req.method === 'GET') {
    const all = await listAll('jobs');
    const jobs = [];
    for (const j of all.slice().reverse()) {
      const owner = await getUserById(j.ownerId);
      jobs.push(Object.assign({}, j, { ownerName: owner ? owner.name : '' }));
    }
    return send(200, { jobs });
  }

  if (p === '/api/jobs' && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const b = await readBody(req);
    const s = settings;
    const workers = parseInt(b.workersNeeded, 10);
    const pay = Number(b.payPerWorker);
    if (!b.title || !b.category || !workers || workers < 1) return err(400, 'শিরোনাম, ক্যাটাগরি আর কর্মীর সংখ্যা ঠিকমতো দিন।');
    if (isNaN(pay) || pay < s.minPayPerWorker) return err(400, 'প্রতি কর্মীর মজুরি কমপক্ষে $' + s.minPayPerWorker + ' হতে হবে।');
    const budget = round2(workers * pay);
    const fee = round2(budget * s.feePercent / 100);
    const total = round2(budget + fee);
    if (total < s.minBudget) return err(400, 'মোট বাজেট কমপক্ষে $' + s.minBudget.toFixed(2) + ' হতে হবে।');
    if (me.deposit < total) return err(400, 'Deposit ওয়ালেটে যথেষ্ট ব্যালেন্স নেই। দরকার $' + total.toFixed(2) + ', আছে $' + me.deposit.toFixed(2) + '।');
    me.deposit = round2(me.deposit - total);
    await saveUser(me);
    const job = {
      id: uid(), ownerId: me.id, category: String(b.category), subcategory: String(b.subcategory || ''),
      title: String(b.title).trim(), description: String(b.description || '').trim(), link: String(b.link || '').trim(),
      proofReq: String(b.proofReq || '').trim(), workersNeeded: workers, payPerWorker: pay,
      budget, fee, total, escrow: budget, done: 0, status: 'active', createdAt: new Date().toISOString(), _seq: await nextSeq()
    };
    await saveJob(job);
    return send(200, { job, user: publicUser(me) });
  }

  const jobMatch = p.match(/^\/api\/jobs\/([a-f0-9]+)$/);
  if (jobMatch && req.method === 'GET') {
    const job = await getJob(jobMatch[1]);
    if (!job) return err(404, 'জব পাওয়া যায়নি।');
    const owner = await getUserById(job.ownerId);
    const allSubs = await listAll('subs');
    const mySubmission = me ? allSubs.find(s2 => s2.jobId === job.id && s2.workerId === me.id) : null;
    return send(200, { job: Object.assign({}, job, { ownerName: owner ? owner.name : '' }), mySubmission: mySubmission || null });
  }

  const jobAction = p.match(/^\/api\/jobs\/([a-f0-9]+)\/(pause|resume|close)$/);
  if (jobAction && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const job = await getJob(jobAction[1]);
    if (!job) return err(404, 'জব পাওয়া যায়নি।');
    if (job.ownerId !== me.id && !me.isAdmin) return err(403, 'এটা আপনার জব না।');
    const action = jobAction[2];
    if (action === 'pause') job.status = 'paused';
    if (action === 'resume' && job.status === 'paused') job.status = 'active';
    if (action === 'close' && job.status !== 'closed') {
      const refund = round2(job.escrow);
      if (refund > 0) { const owner = await getUserById(job.ownerId); if (owner) { owner.deposit = round2(owner.deposit + refund); await saveUser(owner); } }
      job.escrow = 0; job.status = 'closed';
    }
    await saveJob(job);
    const freshMe = await getUserById(me.id);
    return send(200, { job, user: publicUser(freshMe || me) });
  }

  /* ----- প্রমাণ জমা ও রিভিউ ----- */
  const submitMatch = p.match(/^\/api\/jobs\/([a-f0-9]+)\/submit$/);
  if (submitMatch && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const job = await getJob(submitMatch[1]);
    if (!job) return err(404, 'জব পাওয়া যায়নি।');
    if (job.status !== 'active') return err(400, 'এই জব এখন চালু নেই।');
    if (job.ownerId === me.id) return err(400, 'নিজের জবে নিজে কাজ করা যাবে না।');
    const allSubs = await listAll('subs');
    if (allSubs.some(s2 => s2.jobId === job.id && s2.workerId === me.id && s2.status !== 'rejected')) return err(400, 'আপনি আগেই এই জবে প্রমাণ জমা দিয়েছেন।');
    const b = await readBody(req);
    if (!String(b.textProof || '').trim()) return err(400, 'লিখিত প্রমাণ দিন।');
    const sub = {
      id: uid(), jobId: job.id, workerId: me.id, workerName: me.name,
      textProof: String(b.textProof).trim(), screenshot: String(b.screenshot || '').trim(),
      status: 'pending', reason: '', createdAt: new Date().toISOString(), _seq: await nextSeq()
    };
    await saveSub(sub);
    return send(200, { submission: sub });
  }

  if (p === '/api/submissions/review' && req.method === 'GET') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const allJobs = await listAll('jobs');
    const myJobIds = allJobs.filter(j => j.ownerId === me.id).map(j => j.id);
    const allSubs = await listAll('subs');
    const subs = allSubs.filter(s2 => myJobIds.includes(s2.jobId)).slice().reverse()
      .map(s2 => Object.assign({}, s2, { jobTitle: (allJobs.find(j => j.id === s2.jobId) || {}).title || '' }));
    return send(200, { submissions: subs });
  }

  if (p === '/api/submissions/mine' && req.method === 'GET') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const allJobs = await listAll('jobs');
    const allSubs = await listAll('subs');
    const subs = allSubs.filter(s2 => s2.workerId === me.id).slice().reverse()
      .map(s2 => Object.assign({}, s2, { jobTitle: (allJobs.find(j => j.id === s2.jobId) || {}).title || '' }));
    return send(200, { submissions: subs });
  }

  const reviewMatch = p.match(/^\/api\/submissions\/([a-f0-9]+)\/(approve|reject)$/);
  if (reviewMatch && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const sub = await getSub(reviewMatch[1]);
    if (!sub) return err(404, 'জমা পাওয়া যায়নি।');
    const job = await getJob(sub.jobId);
    if (!job || (job.ownerId !== me.id && !me.isAdmin)) return err(403, 'এই জবের রিভিউ আপনার কাজ না।');
    if (sub.status !== 'pending') return err(400, 'এটা আগেই নিষ্পত্তি হয়ে গেছে।');
    const b = await readBody(req);
    if (reviewMatch[2] === 'approve') {
      if (job.escrow < job.payPerWorker) return err(400, 'এসক্রোতে যথেষ্ট টাকা নেই।');
      job.escrow = round2(job.escrow - job.payPerWorker);
      job.done += 1;
      const worker = await getUserById(sub.workerId);
      if (worker) { worker.earned = round2(worker.earned + job.payPerWorker); await saveUser(worker); }
      sub.status = 'approved';
      if (job.done >= job.workersNeeded) job.status = 'completed';
      await saveJob(job);
    } else {
      sub.status = 'rejected';
      sub.reason = String(b.reason || '').trim() || 'প্রমাণ যথেষ্ট নয়।';
    }
    await saveSub(sub);
    return send(200, { submission: sub, job });
  }

  /* ----- ওয়ালেট ----- */
  if (p === '/api/deposits' && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const b = await readBody(req);
    const amount = Number(b.amount);
    if (!METHODS.includes(b.method)) return err(400, 'পেমেন্ট মাধ্যম ঠিকমতো বেছে নিন।');
    if (isNaN(amount) || amount < settings.minDeposit) return err(400, 'সর্বনিম্ন জমা $' + settings.minDeposit + '।');
    if (!String(b.trxId || '').trim() || !String(b.sender || '').trim()) return err(400, 'Transaction ID আর প্রেরকের নম্বর/ঠিকানা দিন।');
    const dep = { id: uid(), userId: me.id, userName: me.name, method: b.method, amount, trxId: String(b.trxId).trim(), sender: String(b.sender).trim(), status: 'pending', createdAt: new Date().toISOString(), _seq: await nextSeq() };
    await saveDep(dep);
    return send(200, { deposit: dep });
  }

  if (p === '/api/withdrawals' && req.method === 'POST') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const b = await readBody(req);
    const amount = Number(b.amount);
    if (!METHODS.includes(b.method)) return err(400, 'পেমেন্ট মাধ্যম ঠিকমতো বেছে নিন।');
    if (isNaN(amount) || amount < settings.minWithdraw) return err(400, 'সর্বনিম্ন উত্তোলন $' + settings.minWithdraw + '।');
    if (!String(b.address || '').trim()) return err(400, 'আপনার নম্বর/ঠিকানা দিন।');
    if (me.earned < amount) return err(400, 'Earned ওয়ালেটে যথেষ্ট ব্যালেন্স নেই।');
    me.earned = round2(me.earned - amount);
    await saveUser(me);
    const w = { id: uid(), userId: me.id, userName: me.name, method: b.method, amount, address: String(b.address).trim(), status: 'pending', createdAt: new Date().toISOString(), _seq: await nextSeq() };
    await saveWd(w);
    return send(200, { withdrawal: w, user: publicUser(me) });
  }

  if (p === '/api/wallet' && req.method === 'GET') {
    if (!me) return err(401, 'আগে লগইন করুন।');
    const allDeps = await listAll('deps');
    const allWds = await listAll('wds');
    return send(200, {
      user: publicUser(me),
      deposits: allDeps.filter(d => d.userId === me.id).slice().reverse(),
      withdrawals: allWds.filter(w => w.userId === me.id).slice().reverse()
    });
  }

  /* ----- অ্যাডমিন ----- */
  if (p === '/api/admin/pending' && req.method === 'GET') {
    if (!me || !me.isAdmin) return err(403, 'শুধু অ্যাডমিনের জন্য।');
    const allDeps = await listAll('deps');
    const allWds = await listAll('wds');
    return send(200, {
      deposits: allDeps.filter(d => d.status === 'pending').slice().reverse(),
      withdrawals: allWds.filter(w => w.status === 'pending').slice().reverse(),
      allDeposits: allDeps.slice().reverse(),
      allWithdrawals: allWds.slice().reverse()
    });
  }

  const depAction = p.match(/^\/api\/admin\/deposits\/([a-f0-9]+)\/(approve|reject)$/);
  if (depAction && req.method === 'POST') {
    if (!me || !me.isAdmin) return err(403, 'শুধু অ্যাডমিনের জন্য।');
    const dep = await getDep(depAction[1]);
    if (!dep || dep.status !== 'pending') return err(400, 'অনুরোধ পাওয়া যায়নি বা আগেই নিষ্পত্তি হয়েছে।');
    if (depAction[2] === 'approve') {
      const u = await getUserById(dep.userId);
      if (u) { u.deposit = round2(u.deposit + dep.amount); await saveUser(u); }
      dep.status = 'approved';
    } else dep.status = 'rejected';
    await saveDep(dep);
    return send(200, { deposit: dep });
  }

  const wdAction = p.match(/^\/api\/admin\/withdrawals\/([a-f0-9]+)\/(paid|reject)$/);
  if (wdAction && req.method === 'POST') {
    if (!me || !me.isAdmin) return err(403, 'শুধু অ্যাডমিনের জন্য।');
    const w = await getWd(wdAction[1]);
    if (!w || w.status !== 'pending') return err(400, 'অনুরোধ পাওয়া যায়নি বা আগেই নিষ্পত্তি হয়েছে।');
    if (wdAction[2] === 'paid') w.status = 'paid';
    else {
      const u = await getUserById(w.userId);
      if (u) { u.earned = round2(u.earned + w.amount); await saveUser(u); }
      w.status = 'rejected';
    }
    await saveWd(w);
    return send(200, { withdrawal: w });
  }

  return err(404, 'পাওয়া যায়নি।');
}

/* ---------- ফ্রন্টএন্ড (এক পেজের অ্যাপ) ---------- */
const PAGE = `<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>মাইক্রো টাস্ক — ছোট কাজ করে আয়</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: sans-serif; margin: 0; background: #f2f5f9; color: #1c2733; }
  header { background: #0b6e4f; color: #fff; padding: 12px 16px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
  header h1 { font-size: 20px; margin: 0; }
  header .who { font-size: 13px; }
  header button { background: #fff; color: #0b6e4f; border: 0; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-weight: bold; }
  nav { display: flex; gap: 6px; padding: 10px 12px 0; flex-wrap: wrap; }
  nav button { flex: 1; min-width: 70px; padding: 10px 4px; border: 0; border-radius: 8px 8px 0 0; background: #dbe5ee; cursor: pointer; font-size: 15px; }
  nav button.on { background: #fff; font-weight: bold; color: #0b6e4f; }
  main { background: #fff; margin: 0 12px 16px; padding: 16px; border-radius: 0 0 10px 10px; min-height: 60vh; }
  .card { border: 1px solid #dde5ec; border-radius: 10px; padding: 12px; margin-bottom: 10px; background: #fbfcfd; }
  .card h3 { margin: 0 0 6px; font-size: 16px; }
  .muted { color: #5b6b7a; font-size: 13px; }
  .bar { background: #e4ebf1; height: 8px; border-radius: 4px; overflow: hidden; margin: 6px 0; }
  .bar > div { background: #0b6e4f; height: 100%; }
  input, select, textarea { width: 100%; padding: 9px; margin: 4px 0 10px; border: 1px solid #c4d0db; border-radius: 7px; font-size: 15px; }
  label { font-size: 14px; font-weight: bold; }
  .btn { background: #0b6e4f; color: #fff; border: 0; padding: 10px 16px; border-radius: 7px; cursor: pointer; font-size: 15px; }
  .btn.red { background: #b3372e; } .btn.grey { background: #647687; } .btn.small { padding: 6px 10px; font-size: 13px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; background: #e6f0ea; color: #0b6e4f; }
  .pill.pend { background: #fdf3d8; color: #8a6d00; } .pill.bad { background: #fbe3e1; color: #b3372e; }
  .bal { display: flex; gap: 10px; flex-wrap: wrap; }
  .bal .card { flex: 1; min-width: 140px; text-align: center; }
  .bal .amt { font-size: 24px; font-weight: bold; color: #0b6e4f; }
  .msg { padding: 10px; border-radius: 7px; margin-bottom: 12px; font-size: 14px; }
  .msg.ok { background: #e6f4ec; color: #0b6e4f; } .msg.bad { background: #fbe3e1; color: #b3372e; }
  a.linkbtn { display: inline-block; background: #1458a6; color: #fff; padding: 8px 14px; border-radius: 7px; text-decoration: none; }
  .hidden { display: none; }
  h2 { font-size: 18px; margin-top: 0; }
</style>
</head>
<body>
<header>
  <h1>💼 মাইক্রো টাস্ক</h1>
  <div class="who" id="who"></div>
</header>

<div id="authBox" class="hidden" style="max-width:420px;margin:24px auto;background:#fff;padding:20px;border-radius:10px;">
  <h2 id="authTitle">লগইন করুন</h2>
  <div id="authMsg"></div>
  <div id="nameField" class="hidden"><label>আপনার নাম</label><input id="authName" type="text"></div>
  <label>ইমেইল</label><input id="authEmail" type="email">
  <label>পাসওয়ার্ড</label><input id="authPass" type="password">
  <button class="btn" id="authBtn" style="width:100%">লগইন</button>
  <p class="muted" id="authSwitch" style="cursor:pointer;text-decoration:underline">অ্যাকাউন্ট নেই? নতুন অ্যাকাউন্ট খুলুন</p>
  <p class="muted">নোট: সাইটে প্রথম খোলা অ্যাকাউন্টটাই অ্যাডমিন হয়। তাই সবার আগে নিজের অ্যাকাউন্ট খুলুন।</p>
</div>

<div id="appBox" class="hidden">
  <nav>
    <button data-tab="jobs" class="on">কাজ</button>
    <button data-tab="post">কাজ দিন</button>
    <button data-tab="wallet">ওয়ালেট</button>
    <button data-tab="admin" id="adminTabBtn" class="hidden">অ্যাডমিন <span id="adminBadge"></span></button>
  </nav>
  <main>
    <div id="msg"></div>

    <section id="tab-jobs">
      <h2>চলমান কাজসমূহ</h2>
      <label>ক্যাটাগরি দিয়ে খুঁজুন</label>
      <select id="jobFilter"><option value="">সব ক্যাটাগরি</option></select>
      <div id="jobList"></div>
      <div id="jobDetail"></div>
      <h2 style="margin-top:22px">আমার জমা দেওয়া প্রমাণ</h2>
      <div id="mySubs"></div>
      <h2 style="margin-top:22px">আমার জবের প্রমাণ রিভিউ</h2>
      <div id="reviewSubs"></div>
    </section>

    <section id="tab-post" class="hidden">
      <h2>নতুন কাজ পোস্ট করুন</h2>
      <label>ক্যাটাগরি</label><select id="pCat"></select>
      <label>সাব-ক্যাটাগরি</label><select id="pSub"></select>
      <label>শিরোনাম</label><input id="pTitle" type="text" placeholder="যেমন: আমার YouTube চ্যানেল সাবস্ক্রাইব করুন">
      <label>বর্ণনা ও নির্দেশনা (এখানে YouTube লিংকসহ কী করতে হবে লিখুন)</label>
      <textarea id="pDesc" rows="4"></textarea>
      <label>কাজের লিংক (বোতামে ক্লিক করলে এই লিংক খুলবে)</label><input id="pLink" type="url" placeholder="https://www.youtube.com/@yourchannel">
      <label>কী প্রমাণ লাগবে</label><input id="pProof" type="text" placeholder="যেমন: সাবস্ক্রাইবের স্ক্রিনশট">
      <label>কতজন কর্মী লাগবে</label><input id="pWorkers" type="number" min="1" value="100">
      <label>প্রতি কর্মীর মজুরি ($)</label><input id="pPay" type="number" step="0.001" min="0.026" value="0.05">
      <p class="muted" id="pCalc"></p>
      <button class="btn" id="pBtn">পাবলিশ করুন</button>
    </section>

    <section id="tab-wallet" class="hidden">
      <h2>আমার ওয়ালেট</h2>
      <div class="bal">
        <div class="card"><div class="muted">Deposit ওয়ালেট (জব পোস্টের জন্য)</div><div class="amt" id="balDep">$0.00</div></div>
        <div class="card"><div class="muted">Earned ওয়ালেট (কাজের আয়)</div><div class="amt" id="balEarn">$0.00</div></div>
      </div>
      <h3>টাকা জমা দিন</h3>
      <div class="card">
        <label>মাধ্যম</label><select id="dMethod"></select>
        <p class="muted" id="dOwnerInfo"></p>
        <label>পরিমাণ ($)</label><input id="dAmount" type="number" step="0.01" min="1">
        <label>Transaction ID</label><input id="dTrx" type="text">
        <label>আপনার প্রেরক নম্বর / ঠিকানা</label><input id="dSender" type="text">
        <button class="btn" id="dBtn">জমার অনুরোধ পাঠান</button>
        <p class="muted">উপরের নম্বর/ঠিকানায় টাকা পাঠিয়ে TrxID জমা দিন। অ্যাডমিন যাচাই করে অনুমোদন করলে ব্যালেন্স যোগ হবে।</p>
      </div>
      <h3>টাকা তুলুন</h3>
      <div class="card">
        <label>মাধ্যম</label><select id="wMethod"></select>
        <label>পরিমাণ ($)</label><input id="wAmount" type="number" step="0.01" min="1">
        <label>আপনার নম্বর / ঠিকানা (যেখানে টাকা পাবেন)</label><input id="wAddr" type="text">
        <button class="btn" id="wBtn">উত্তোলনের অনুরোধ পাঠান</button>
        <p class="muted">অনুরোধ দিলে টাকা হোল্ড থাকবে। অ্যাডমিন টাকা পাঠিয়ে “পরিশোধিত” করলে সম্পন্ন হবে, বাতিল হলে টাকা ফেরত আসবে।</p>
      </div>
      <h3>আমার জমার অনুরোধ</h3><div id="myDeps"></div>
      <h3>আমার উত্তোলনের অনুরোধ</h3><div id="myWds"></div>
    </section>

    <section id="tab-admin" class="hidden">
      <h2>অ্যাডমিন প্যানেল</h2>
      <h3>যাচাই বাকি জমা (<span id="depCount">0</span>)</h3><div id="admDeps"></div>
      <h3>যাচাই বাকি উত্তোলন (<span id="wdCount">0</span>)</h3><div id="admWds"></div>
      <h3>সেটিংস — আপনার পেমেন্ট নম্বর/ঠিকানা</h3>
      <div class="card">
        <label>বিকাশ নম্বর</label><input id="sBkash" type="text">
        <label>নগদ নম্বর</label><input id="sNagad" type="text">
        <label>রকেট নম্বর</label><input id="sRocket" type="text">
        <label>Binance ID / ইমেইল</label><input id="sBinance" type="text">
        <label>PayPal ইমেইল</label><input id="sPaypal" type="text">
        <label>সার্ভিস ফি (%)</label><input id="sFee" type="number" step="0.1">
        <label>সর্বনিম্ন জমা ($)</label><input id="sMinDep" type="number" step="0.01">
        <label>সর্বনিম্ন উত্তোলন ($)</label><input id="sMinWd" type="number" step="0.01">
        <label>সর্বনিম্ন মোট বাজেট ($)</label><input id="sMinBudget" type="number" step="0.01">
        <label>সর্বনিম্ন প্রতি-কর্মী মজুরি ($)</label><input id="sMinPay" type="number" step="0.001">
        <label>ডলার রেট (১ ডলার = কত টাকা)</label><input id="sRate" type="number" step="0.1">
        <button class="btn" id="sBtn">সেটিংস সেভ করুন</button>
      </div>
    </section>
  </main>
</div>

<script>
var ME = null, CATS = {}, SETTINGS = {};
var MN = { bkash: 'বিকাশ', nagad: 'নগদ', rocket: 'রকেট', binance: 'Binance', paypal: 'PayPal' };
function $(id) { return document.getElementById(id); }
function money(n) { return '$' + Number(n || 0).toFixed(2); }
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
function showMsg(text, ok) { $('msg').innerHTML = text ? '<div class="msg ' + (ok ? 'ok' : 'bad') + '">' + esc(text) + '</div>' : ''; }
function api(path, method, body) {
  return fetch(path, { method: method || 'GET', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
    .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || 'ভুল হয়েছে'); return j; }); });
}
function statusPill(st) {
  var map = { active: 'চালু', paused: 'থামানো', closed: 'বন্ধ', completed: 'সম্পন্ন', pending: 'যাচাই বাকি', approved: 'অনুমোদিত', rejected: 'বাতিল', paid: 'পরিশোধিত' };
  var cls = st === 'pending' ? 'pend' : (st === 'rejected' || st === 'closed') ? 'bad' : '';
  return '<span class="pill ' + cls + '">' + (map[st] || st) + '</span>';
}

/* --- লগইন/রেজিস্টার --- */
var authMode = 'login';
$('authSwitch').onclick = function () {
  authMode = authMode === 'login' ? 'register' : 'login';
  $('authTitle').textContent = authMode === 'login' ? 'লগইন করুন' : 'নতুন অ্যাকাউন্ট খুলুন';
  $('authBtn').textContent = authMode === 'login' ? 'লগইন' : 'অ্যাকাউন্ট খুলুন';
  $('nameField').classList.toggle('hidden', authMode === 'login');
  $('authSwitch').textContent = authMode === 'login' ? 'অ্যাকাউন্ট নেই? নতুন অ্যাকাউন্ট খুলুন' : 'আগেই অ্যাকাউন্ট আছে? লগইন করুন';
};
$('authBtn').onclick = function () {
  var body = { email: $('authEmail').value, password: $('authPass').value };
  if (authMode === 'register') body.name = $('authName').value;
  api('/api/' + authMode, 'POST', body).then(function (j) { ME = j.user; boot(); })
    .catch(function (e) { $('authMsg').innerHTML = '<div class="msg bad">' + esc(e.message) + '</div>'; });
};

function boot() {
  api('/api/me').then(function (j) {
    ME = j.user; CATS = j.categories; SETTINGS = j.settings;
    $('authBox').classList.add('hidden'); $('appBox').classList.remove('hidden');
    $('who').innerHTML = esc(ME.name) + ' · Deposit ' + money(ME.deposit) + ' · Earned ' + money(ME.earned) +
      ' &nbsp;<button onclick="logout()">লগআউট</button>';
    $('adminTabBtn').classList.toggle('hidden', !ME.isAdmin);
    fillStatic(); loadJobs(); loadWallet(); if (ME.isAdmin) loadAdmin();
  }).catch(function () { $('authBox').classList.remove('hidden'); $('appBox').classList.add('hidden'); });
}
function logout() { api('/api/logout', 'POST', {}).then(function () { location.reload(); }); }

function fillStatic() {
  var cats = Object.keys(CATS);
  $('pCat').innerHTML = cats.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
  $('jobFilter').innerHTML = '<option value="">সব ক্যাটাগরি</option>' + cats.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
  fillSub();
  var opts = Object.keys(MN).map(function (m) { return '<option value="' + m + '">' + MN[m] + '</option>'; }).join('');
  $('dMethod').innerHTML = opts; $('wMethod').innerHTML = opts;
  updateOwnerInfo(); updateCalc();
}
function fillSub() {
  var subs = CATS[$('pCat').value] || [];
  $('pSub').innerHTML = subs.map(function (s) { return '<option>' + esc(s) + '</option>'; }).join('');
}
$('pCat').onchange = fillSub;
function updateCalc() {
  var w = Number($('pWorkers').value) || 0, pay = Number($('pPay').value) || 0;
  var budget = w * pay, fee = budget * (Number(SETTINGS.feePercent) || 8) / 100;
  $('pCalc').textContent = 'মোট বাজেট ' + money(budget) + ' + সার্ভিস ফি (' + (SETTINGS.feePercent || 8) + '%) ' + money(fee) + ' = মোট কাটবে ' + money(budget + fee) + ' (আপনার Deposit ব্যালেন্স: ' + money(ME ? ME.deposit : 0) + ')';
}
$('pWorkers').oninput = updateCalc; $('pPay').oninput = updateCalc;
$('dMethod').onchange = updateOwnerInfo;
function updateOwnerInfo() {
  var m = $('dMethod').value;
  var v = SETTINGS[m];
  $('dOwnerInfo').textContent = v ? (MN[m] + ' ঠিকানা/নম্বর: ' + v) : 'অ্যাডমিন এখনো এই মাধ্যমের নম্বর/ঠিকানা সেটিংসে বসাননি।';
}

/* --- ট্যাব --- */
document.querySelectorAll('nav button').forEach(function (b) {
  b.onclick = function () {
    document.querySelectorAll('nav button').forEach(function (x) { x.classList.remove('on'); });
    b.classList.add('on');
    ['jobs', 'post', 'wallet', 'admin'].forEach(function (t) { $('tab-' + t).classList.toggle('hidden', t !== b.dataset.tab); });
    showMsg('');
    if (b.dataset.tab === 'jobs') loadJobs();
    if (b.dataset.tab === 'wallet') loadWallet();
    if (b.dataset.tab === 'admin') loadAdmin();
  };
});

/* --- জব বোর্ড --- */
$('jobFilter').onchange = loadJobs;
function loadJobs() {
  api('/api/jobs').then(function (j) {
    var f = $('jobFilter').value;
    var list = j.jobs.filter(function (x) { return !f || x.category === f; });
    $('jobList').innerHTML = list.length ? list.map(function (x) {
      var pct = x.workersNeeded ? Math.round(x.done / x.workersNeeded * 100) : 0;
      return '<div class="card"><h3>' + esc(x.title) + '</h3>' +
        '<span class="pill">' + esc(x.category) + (x.subcategory ? ' · ' + esc(x.subcategory) : '') + '</span> ' + statusPill(x.status) +
        '<div class="bar"><div style="width:' + pct + '%"></div></div>' +
        '<div class="muted">সম্পন্ন ' + x.done + '/' + x.workersNeeded + ' জন · মজুরি ' + money(x.payPerWorker) + ' · পোস্ট করেছেন: ' + esc(x.ownerName) + '</div>' +
        '<div class="row" style="margin-top:8px"><button class="btn small" onclick="openJob(\\'' + x.id + '\\')">বিস্তারিত ও কাজ করুন</button></div></div>';
    }).join('') : '<p class="muted">এখন কোনো কাজ নেই।</p>';
  }).catch(function (e) { showMsg(e.message, false); });
  api('/api/submissions/mine').then(function (j) {
    $('mySubs').innerHTML = j.submissions.length ? j.submissions.map(function (s) {
      return '<div class="card"><b>' + esc(s.jobTitle) + '</b> ' + statusPill(s.status) +
        (s.status === 'rejected' ? '<div class="muted">কারণ: ' + esc(s.reason) + '</div>' : '') + '</div>';
    }).join('') : '<p class="muted">এখনো কোনো প্রমাণ জমা দেননি।</p>';
  }).catch(function () {});
  api('/api/submissions/review').then(function (j) {
    $('reviewSubs').innerHTML = j.submissions.length ? j.submissions.map(function (s) {
      return '<div class="card"><b>' + esc(s.jobTitle) + '</b> — কর্মী: ' + esc(s.workerName) + ' ' + statusPill(s.status) +
        '<div class="muted">লিখিত প্রমাণ: ' + esc(s.textProof) + '</div>' +
        (s.screenshot ? '<div class="muted">স্ক্রিনশট: ' + esc(s.screenshot) + '</div>' : '') +
        (s.status === 'pending' ? '<div class="row" style="margin-top:6px"><button class="btn small" onclick="reviewSub(\\'' + s.id + '\\',true)">অনুমোদন</button><button class="btn small red" onclick="reviewSub(\\'' + s.id + '\\',false)">বাতিল</button></div>' : '') + '</div>';
    }).join('') : '<p class="muted">রিভিউ করার মতো কিছু নেই।</p>';
  }).catch(function () {});
}
function openJob(id) {
  api('/api/jobs/' + id).then(function (j) {
    var x = j.job, mine = x.ownerId === ME.id;
    var html = '<div class="card" style="border-color:#0b6e4f"><h3>' + esc(x.title) + '</h3>' +
      '<span class="pill">' + esc(x.category) + (x.subcategory ? ' · ' + esc(x.subcategory) : '') + '</span> ' + statusPill(x.status) +
      '<p style="white-space:pre-wrap">' + esc(x.description) + '</p>' +
      (x.link ? '<p><a class="linkbtn" href="' + esc(x.link) + '" target="_blank" rel="noopener">🔗 কাজের লিংক খুলুন</a></p>' : '') +
      '<p class="muted">প্রমাণ লাগবে: ' + esc(x.proofReq || 'স্ক্রিনশট') + ' · মজুরি ' + money(x.payPerWorker) + ' · সম্পন্ন ' + x.done + '/' + x.workersNeeded + '</p>';
    if (!mine && x.status === 'active' && !j.mySubmission) {
      html += '<label>লিখিত প্রমাণ (যেমন: সাবস্ক্রাইব করেছি, চ্যানেলের নাম ...)</label><textarea id="subText" rows="2"></textarea>' +
        '<label>স্ক্রিনশটের লিংক / নোট (ছবি আপলোডের বদলে লিংক বা নোট লিখুন)</label><input id="subShot" type="text">' +
        '<button class="btn" onclick="submitProof(\\'' + x.id + '\\')">প্রমাণ জমা দিন</button>';
    }
    if (j.mySubmission) html += '<p class="muted">আপনি প্রমাণ জমা দিয়েছেন: ' + statusPill(j.mySubmission.status) + '</p>';
    if (mine) {
      html += '<div class="row">' +
        (x.status === 'active' ? '<button class="btn small grey" onclick="jobAction(\\'' + x.id + '\\',\\'pause\\')">থামান</button>' : '') +
        (x.status === 'paused' ? '<button class="btn small" onclick="jobAction(\\'' + x.id + '\\',\\'resume\\')">আবার চালু করুন</button>' : '') +
        (x.status !== 'closed' && x.status !== 'completed' ? '<button class="btn small red" onclick="jobAction(\\'' + x.id + '\\',\\'close\\')">বন্ধ করুন (বাকি বাজেট ফেরত)</button>' : '') + '</div>';
    }
    html += '</div>';
    $('jobDetail').innerHTML = html;
    $('jobDetail').scrollIntoView({ behavior: 'smooth' });
  }).catch(function (e) { showMsg(e.message, false); });
}
function submitProof(id) {
  api('/api/jobs/' + id + '/submit', 'POST', { textProof: $('subText').value, screenshot: $('subShot').value })
    .then(function () { showMsg('প্রমাণ জমা হয়েছে। অনুমোদন হলে মজুরি Earned ওয়ালেটে যাবে।', true); openJob(id); loadJobs(); })
    .catch(function (e) { showMsg(e.message, false); });
}
function jobAction(id, act) {
  api('/api/jobs/' + id + '/' + act, 'POST', {}).then(function (j) { if (j.user) ME = j.user; showMsg('হয়ে গেছে।', true); loadJobs(); openJob(id); boot2(); })
    .catch(function (e) { showMsg(e.message, false); });
}
function reviewSub(id, ok) {
  var body = {};
  if (!ok) { var r = prompt('বাতিলের কারণ লিখুন:'); if (r === null) return; body.reason = r; }
  api('/api/submissions/' + id + '/' + (ok ? 'approve' : 'reject'), 'POST', body)
    .then(function () { showMsg(ok ? 'অনুমোদিত — কর্মীর ওয়ালেটে মজুরি গেছে।' : 'বাতিল করা হয়েছে।', true); loadJobs(); })
    .catch(function (e) { showMsg(e.message, false); });
}

/* --- জব পোস্ট --- */
$('pBtn').onclick = function () {
  api('/api/jobs', 'POST', {
    category: $('pCat').value, subcategory: $('pSub').value, title: $('pTitle').value,
    description: $('pDesc').value, link: $('pLink').value, proofReq: $('pProof').value,
    workersNeeded: $('pWorkers').value, payPerWorker: $('pPay').value
  }).then(function (j) { ME = j.user; showMsg('জব পাবলিশ হয়েছে! এখন “কাজ” ট্যাবে দেখা যাবে।', true); boot2(); })
    .catch(function (e) { showMsg(e.message, false); });
};

/* --- ওয়ালেট --- */
function loadWallet() {
  api('/api/wallet').then(function (j) {
    ME = j.user;
    $('balDep').textContent = money(ME.deposit); $('balEarn').textContent = money(ME.earned);
    $('myDeps').innerHTML = j.deposits.length ? j.deposits.map(function (d) {
      return '<div class="card">' + MN[d.method] + ' · ' + money(d.amount) + ' · TrxID: ' + esc(d.trxId) + ' ' + statusPill(d.status) + '</div>';
    }).join('') : '<p class="muted">কোনো জমার অনুরোধ নেই।</p>';
    $('myWds').innerHTML = j.withdrawals.length ? j.withdrawals.map(function (w) {
      return '<div class="card">' + MN[w.method] + ' · ' + money(w.amount) + ' · ' + esc(w.address) + ' ' + statusPill(w.status) + '</div>';
    }).join('') : '<p class="muted">কোনো উত্তোলনের অনুরোধ নেই।</p>';
  }).catch(function (e) { showMsg(e.message, false); });
}
$('dBtn').onclick = function () {
  api('/api/deposits', 'POST', { method: $('dMethod').value, amount: $('dAmount').value, trxId: $('dTrx').value, sender: $('dSender').value })
    .then(function () { showMsg('জমার অনুরোধ পাঠানো হয়েছে — অ্যাডমিন যাচাই করে অনুমোদন করলে ব্যালেন্স যোগ হবে।', true); loadWallet(); if (ME.isAdmin) loadAdmin(); })
    .catch(function (e) { showMsg(e.message, false); });
};
$('wBtn').onclick = function () {
  api('/api/withdrawals', 'POST', { method: $('wMethod').value, amount: $('wAmount').value, address: $('wAddr').value })
    .then(function (j) { ME = j.user; showMsg('উত্তোলনের অনুরোধ পাঠানো হয়েছে — টাকা হোল্ড আছে।', true); loadWallet(); })
    .catch(function (e) { showMsg(e.message, false); });
};

/* --- অ্যাডমিন --- */
function loadAdmin() {
  if (!ME || !ME.isAdmin) return;
  api('/api/admin/pending').then(function (j) {
    $('depCount').textContent = j.deposits.length; $('wdCount').textContent = j.withdrawals.length;
    $('adminBadge').textContent = (j.deposits.length + j.withdrawals.length) ? '(' + (j.deposits.length + j.withdrawals.length) + ')' : '';
    $('admDeps').innerHTML = j.deposits.length ? j.deposits.map(function (d) {
      return '<div class="card"><b>' + esc(d.userName) + '</b> · ' + MN[d.method] + ' · ' + money(d.amount) + '<br><span class="muted">TrxID: ' + esc(d.trxId) + ' · প্রেরক: ' + esc(d.sender) + '</span>' +
        '<div class="row" style="margin-top:6px"><button class="btn small" onclick="depAction(\\'' + d.id + '\\',\\'approve\\')">অনুমোদন</button><button class="btn small red" onclick="depAction(\\'' + d.id + '\\',\\'reject\\')">বাতিল</button></div></div>';
    }).join('') : '<p class="muted">যাচাই বাকি জমা নেই।</p>';
    $('admWds').innerHTML = j.withdrawals.length ? j.withdrawals.map(function (w) {
      return '<div class="card"><b>' + esc(w.userName) + '</b> · ' + MN[w.method] + ' · ' + money(w.amount) + '<br><span class="muted">পাঠাতে হবে: ' + esc(w.address) + '</span>' +
        '<div class="row" style="margin-top:6px"><button class="btn small" onclick="wdAction(\\'' + w.id + '\\',\\'paid\\')">টাকা পাঠিয়েছি — পরিশোধিত</button><button class="btn small red" onclick="wdAction(\\'' + w.id + '\\',\\'reject\\')">বাতিল (টাকা ফেরত)</button></div></div>';
    }).join('') : '<p class="muted">যাচাই বাকি উত্তোলন নেই।</p>';
  }).catch(function () {});
  api('/api/settings').then(function (j) {
    SETTINGS = j.settings;
    $('sBkash').value = SETTINGS.bkash || ''; $('sNagad').value = SETTINGS.nagad || ''; $('sRocket').value = SETTINGS.rocket || '';
    $('sBinance').value = SETTINGS.binance || ''; $('sPaypal').value = SETTINGS.paypal || '';
    $('sFee').value = SETTINGS.feePercent; $('sMinDep').value = SETTINGS.minDeposit; $('sMinWd').value = SETTINGS.minWithdraw;
    $('sMinBudget').value = SETTINGS.minBudget; $('sMinPay').value = SETTINGS.minPayPerWorker; $('sRate').value = SETTINGS.usdToBdt;
    updateOwnerInfo(); updateCalc();
  }).catch(function () {});
}
function depAction(id, act) {
  api('/api/admin/deposits/' + id + '/' + act, 'POST', {}).then(function () { showMsg('হয়ে গেছে।', true); loadAdmin(); loadWallet(); }).catch(function (e) { showMsg(e.message, false); });
}
function wdAction(id, act) {
  api('/api/admin/withdrawals/' + id + '/' + act, 'POST', {}).then(function () { showMsg('হয়ে গেছে।', true); loadAdmin(); loadWallet(); }).catch(function (e) { showMsg(e.message, false); });
}
$('sBtn').onclick = function () {
  api('/api/settings', 'PUT', {
    bkash: $('sBkash').value, nagad: $('sNagad').value, rocket: $('sRocket').value, binance: $('sBinance').value, paypal: $('sPaypal').value,
    feePercent: $('sFee').value, minDeposit: $('sMinDep').value, minWithdraw: $('sMinWd').value,
    minBudget: $('sMinBudget').value, minPayPerWorker: $('sMinPay').value, usdToBdt: $('sRate').value
  }).then(function (j) { SETTINGS = j.settings; showMsg('সেটিংস সেভ হয়েছে।', true); updateOwnerInfo(); updateCalc(); })
    .catch(function (e) { showMsg(e.message, false); });
};
function boot2() { api('/api/me').then(function (j) { ME = j.user; SETTINGS = j.settings; $('who').innerHTML = esc(ME.name) + ' · Deposit ' + money(ME.deposit) + ' · Earned ' + money(ME.earned) + ' &nbsp;<button onclick="logout()">লগআউট</button>'; updateCalc(); }).catch(function () {}); }

boot();
</script>
</body>
</html>`;

/* ---------- সার্ভার ---------- */
Deno.serve({ port: PORT }, async (req) => {
  try {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) return await api(req, url);
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      return new Response(PAGE, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }
    return new Response('পাওয়া যায়নি', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  } catch (e) {
    return send(500, { error: 'সার্ভারে সমস্যা হয়েছে: ' + e.message });
  }
});
