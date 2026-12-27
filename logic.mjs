// 承認の画面の中身のうち、画面に触れない部分（仕事カード C-0024）。テストは scripts/test/approve-page.test.mjs。
// リポジトリは固定で、URL からは変えられない。鍵の値はどこにも出さない。

export const OWNER = 'MatsumeiShyou';
export const REPO = 'tbny-command';
const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
const SHA = /^[0-9a-f]{40}$/;

export function parsePrNumber(search) {
  const all = new URLSearchParams(search).getAll('pr');
  return all.length === 1 && /^[1-9]\d{0,6}$/.test(all[0]) ? Number(all[0]) : null;
}

// 別のサイトの枠の中や、別のページが開いた窓では動かさない（Pages ではヘッダーで枠を禁じられないため）
export const isolated = (w) => w.top === w.self && !w.opener;

export const looksLikeToken = (s) => /^github_pat_[A-Za-z0-9_]+$/.test(s);

export function buildReview(sha) {
  if (!SHA.test(sha ?? '')) throw new Error('コミットの番号が 40 桁でない');
  return { event: 'APPROVE', body: '承認', commit_id: sha };
}

// 自動のマージ（scripts/auto-merge.mjs の approvedReview）と同じ見方: 所長のいちばん新しいレビューだけを見る
const isApproval = (r, sha) => r?.user?.login === OWNER && r.state === 'APPROVED'
  && typeof r.body === 'string' && r.body.trim() === '承認' && r.commit_id === sha;

export function judge(pr, reviews) {
  const no = (message) => ({ canApprove: false, message });
  if (pr.merged) return no('もうマージ済みです。もう押さなくてよいです。');
  if (pr.state !== 'open') return no('この PR は閉じています。承認できません。');
  if (!SHA.test(pr.head?.sha ?? '')) return no('最後のコミットが読めません。承認できません。');
  let latest = null;
  for (const r of reviews) {
    if (r.user?.login !== OWNER) continue;
    if (!latest || Date.parse(r.submitted_at) >= Date.parse(latest.submitted_at)) latest = r;
  }
  if (isApproval(latest, pr.head.sha)) return no('このコミットは承認済みです。もう押さなくてよいです。');
  if (pr.draft) return no('この PR はまだ下書きです。できあがるまで待ってください。');
  return { canApprove: true, message: '' };
}

export function createGh(token, fetchImpl = fetch) {
  return async (method, pathname, body) => {
    const res = await fetchImpl(`${API}${pathname}`, {
      method,
      cache: 'no-store', // GitHub の返事は 60 秒ほどブラウザに残る。古い「最後のコミット」を見ないため
      redirect: 'error',
      credentials: 'omit',
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, data: await res.json().catch(() => null) };
  };
}

export class GhError extends Error {
  constructor(status) { super(`GitHub の返事が ${status}`); this.status = status; }
}

async function get(gh, pathname) {
  const r = await gh('GET', pathname);
  if (r.status !== 200 || !r.data) throw new GhError(r.status);
  return r.data;
}

export async function loadPr(gh, number) {
  const pr = await get(gh, `/pulls/${number}`);
  const reviews = [];
  for (let page = 1; ; page++) {
    const part = await get(gh, `/pulls/${number}/reviews?per_page=100&page=${page}`);
    reviews.push(...part);
    if (part.length < 100) return { pr, reviews };
  }
}

// 押したとき: 読み直して、見せたコミットのままのときだけ書く。書いたあとの返事の形も確かめる
export async function approve(gh, number, shownSha) {
  const review = buildReview(shownSha);
  const { pr, reviews } = await loadPr(gh, number);
  const j = judge(pr, reviews);
  if (!j.canApprove) return { result: 'blocked', message: j.message };
  if (pr.head.sha !== shownSha) return { result: 'changed' };
  const r = await gh('POST', `/pulls/${number}/reviews`, review);
  if (r.status !== 200) throw new GhError(r.status);
  if (!isApproval(r.data, shownSha)) throw new Error('書いたレビューの形が想定と違う');
  return { result: 'done' };
}

// ---- 鍵の暗号。prf は、指紋などで本人を確かめたときだけ端末が返す 32 バイトの値 ----

export const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function aesKey(prf) {
  const base = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  const info = new TextEncoder().encode('tbny-approve token v1');
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

export async function encryptToken(token, prf) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(prf), new TextEncoder().encode(token));
  return { iv: toB64(iv), data: toB64(data) };
}

export async function decryptToken({ iv, data }, prf) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, await aesKey(prf), fromB64(data));
  return new TextDecoder().decode(plain);
}
