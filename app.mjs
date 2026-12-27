// 承認の画面（仕事カード C-0024）。PR の題などは textContent だけで入れる。
import {
  OWNER, REPO, GhError, parsePrNumber, isolated, looksLikeToken, judge, createGh, loadPr, approve,
  encryptToken, decryptToken, toB64, fromB64,
} from './logic.mjs';

const STORE = 'tbny-approve-v1';
const $ = (id) => document.getElementById(id);
const show = (id, on = true) => { $(id).hidden = !on; };
const say = (text, kind = '') => { $('status').textContent = text; $('status').className = kind; };
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

const number = parsePrNumber(location.search);
let token = null; // 開いた鍵。この画面を閉じると消える
let shownSha = null;

function saved() {
  try {
    const s = JSON.parse(localStorage.getItem(STORE));
    return s?.id && s.salt && s.iv && s.data ? s : null;
  } catch { return null; }
}

// 指紋などで本人を確かめ、鍵を開くための値をもらう
async function askDevice(id, salt) {
  const idUrl = id.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      allowCredentials: [{ type: 'public-key', id: fromB64(id) }],
      userVerification: 'required',
      extensions: { prf: { evalByCredential: { [idUrl]: { first: fromB64(salt) } } } },
    },
  });
  const prf = cred.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw new Error('この端末かブラウザは、鍵をしまう機能に対応していません。');
  return new Uint8Array(prf);
}

async function saveToken(value) {
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: '承認の画面' },
      // id は毎回変える。同じにすると、別の端末のパスキーを上書きすることがある
      user: { id: random(16), name: 'tbny-approve', displayName: '承認の画面' },
      challenge: random(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
      extensions: { prf: {} },
    },
  });
  const id = toB64(cred.rawId);
  const salt = toB64(random(32));
  const box = await encryptToken(value, await askDevice(id, salt));
  localStorage.setItem(STORE, JSON.stringify({ id, salt, ...box }));
}

function explain(e) {
  if (e?.name === 'NotAllowedError') return '画面ロックの確認が終わりませんでした。もう一度押してください。';
  if (e?.name === 'OperationError') return 'しまった鍵を開けません。「鍵の削除」を押して、入れ直してください。';
  if (e instanceof GhError) {
    if (e.status === 401) return '鍵が使えません（期限切れか、GitHub で消した鍵）。「鍵の削除」を押して、新しい鍵を入れてください。';
    if (e.status === 403) return 'GitHub に断られました。鍵の権限が足りないか、回数の上限です。';
    if (e.status === 404) return 'PR が見つかりません。番号が違うか、鍵が tbny-command を読めません。';
    return `GitHub の返事が ${e.status} でした。少し待って読み直してください。`;
  }
  if (e instanceof TypeError) return 'GitHub につながりません。電波を確かめて、画面を読み直してください。';
  return e?.message ?? '分からない失敗です。画面を読み直してください。';
}

function screen(name) {
  for (const id of ['setup', 'locked', 'detail']) show(id, id === name);
  show('forget', name !== 'setup' && saved() !== null);
}

async function openPr() {
  if (number === null) {
    screen('');
    say('鍵は入っています。司令塔が出すリンクから開いてください。', 'ok');
    return;
  }
  say('PR を読んでいます。');
  const { pr, reviews } = await loadPr(createGh(token), number);
  const j = judge(pr, reviews);
  shownSha = j.canApprove ? pr.head.sha : null;
  $('number').textContent = `${REPO} #${number}`;
  $('title').textContent = pr.title;
  $('sha').textContent = (pr.head?.sha ?? '').slice(0, 7);
  $('diff').href = `https://github.com/${OWNER}/${REPO}/pull/${number}/files`;
  $('approve').disabled = !j.canApprove;
  screen('detail');
  say(j.message, j.canApprove ? '' : 'ok');
}

async function unlock() {
  const s = saved();
  screen('locked');
  say('');
  token = await decryptToken(s, await askDevice(s.id, s.salt));
  await openPr();
}

const guard = (fn) => async (ev) => {
  ev?.preventDefault();
  try { await fn(); } catch (e) { say(explain(e), 'bad'); }
};

async function onSetup() {
  const value = $('token').value.trim();
  if (!looksLikeToken(value)) throw new Error('鍵の形が違います。「github_pat_」で始まる鍵を貼ってください。');
  $('save').disabled = true;
  try {
    say('鍵を確かめています。');
    const r = await createGh(value)('GET', '/pulls?per_page=1');
    if (r.status !== 200) throw new GhError(r.status);
    say('画面ロックの確認が 2 回出ます。');
    await saveToken(value);
    $('token').value = '';
    token = value;
  } finally { $('save').disabled = false; }
  await openPr();
}

async function onApprove() {
  if (!shownSha) return;
  const sha = shownSha;
  shownSha = null; // 2 度押しを防ぐ
  $('approve').disabled = true;
  say('承認を書いています。');
  try {
    const r = await approve(createGh(token), number, sha);
    if (r.result === 'done') say('承認を書きました。数秒で自動でマージされます。押し直しは要りません。', 'ok');
    else if (r.result === 'changed') say('新しいコミットが入ったので、承認は書いていません。画面を読み直して、差分を見てください。', 'bad');
    else say(r.message, 'ok');
  } catch (e) {
    // 途中で電波が切れると、書けたかどうかがここでは分からない。読み直せば承認済みかが出る
    say(`承認を書けたか確かめられません。画面を読み直してください。（${explain(e)}）`, 'bad');
  }
  token = null;
}

function onForget() {
  if (!confirm('この端末にしまった鍵を消します。よいですか？')) return;
  localStorage.removeItem(STORE);
  token = null;
  shownSha = null;
  screen('setup');
  say('');
}

if (!isolated(window)) {
  document.body.textContent = '安全のため、ここでは動きません。リンクを新しいタブで開いてください。';
} else {
  $('setup').addEventListener('submit', guard(onSetup));
  $('unlock').addEventListener('click', guard(unlock));
  $('approve').addEventListener('click', guard(onApprove));
  $('forget').addEventListener('click', onForget);
  document.querySelector('main').hidden = false;
  if (saved()) guard(unlock)();
  else screen('setup');
}
