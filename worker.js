/**
 * Frinion Tax Refund Backend Worker (Cloudflare Workers)
 *
 * Endpoints
 *  - GET  /api/health
 *  - POST /api/hometax/auth   : 홈택스 간편인증 요청 (Tilko v2.0 SimpleAuthRequest)
 *  - POST /api/hometax/check  : 인증확인 + 사업장목록 + 최근 5년 세액/매출/매입 + 예상환급 산출
 *  - POST /api/comwel/auth    : 고용·산재토탈서비스 간편인증 요청 (2단계)
 *  - POST /api/comwel/check   : 인증확인 + 상시근로자/보수총액 조회 (2단계)
 *
 * Tilko request rules (re-verified 2026-12-08 against api.tilko.net error codes)
 *  - ⚠ 2026-12-08 정정: 홈택스 간편인증은 **v1.0 계열이 정본**이다.
 *    틸코 공식 샘플(Tilkoblet/C# UnitTest/kr/go/hometax/*_간편인증용.cs)과
 *    tilko.net API STATUS 목록 모두
 *      /api/v1.0/hometaxsimpleauth/simpleauthrequest   (간편인증 요청)
 *      /api/v1.0/hometaxsimpleauth/logincheck          (완료여부 확인)
 *      /api/v1.0/hometaxsimpleauth/mybusinessregistrations2 (내 사업자등록정보)
 *      /api/v1.0/hometaxsimpleauth/{uternaat32,uternaaz110/...,uteetbda01/...,utecrcb01x}
 *    를 한 가족으로 묶는다. v2.0 세션 토큰을 v1.0 데이터 API 에 넣으면
 *    "간편인증 로그인 요청이 실패했습니다. ()" —사유가 비어 있는 오류— 가 돌아온다.
 *    (v2.0 으로 발급한 토큰은 v2.0 LoginCheck/MyBusinessRegistrations2/UTERNAAT32 에서만 통한다.)
 *  - v1.0 은 인증 필드를 최상위 평면으로 받는다. v2.0 LoginCheck 만 "Auth" 로 감싼다.
 *  - Every v1.0 data endpoint needs `BusinessNumber` (사업자등록번호) **AES 암호화**.
 *          Missing it => "값은 null일 수 없습니다. 매개 변수 이름: s"; plain text =>
 *          "Base-64 문자 배열 또는 문자열의 길이가 잘못되었습니다."
 *  - UTERNAAT32 needs `Year` (귀속연도), and is STRICT (an unknown parameter => 8801026).
 *  - UTEETBDA01/MaeChul·MaeIb take `Year` (optional; StartDate/EndDate => 8801026).
 *  - UTECRCB013/005 (현금영수증) take NO date params (StartDate/EndDate => 8801026).
 *  - UTERNAAZ110/{JongHabSoDeugSe,BuGaGaChiSe}/NapBu and UTERNAAZ111/WonCheonSe/NapBu
 *          accept Year/Quarter/dates or none at all — BusinessNumber is the only required one.
 *          (UTERNAAZ110/WonCheonSe/NapBu does not exist: 404.)
 *  - logincheck / mybusinessregistrations2 / mybizinfo 는 **미승인 세션이면 HTTP 500**
 *    ("An error has occurred.") 만 돌려주고 사유를 주지 않는다. 승인 전에는 이 500 과
 *    '아직 승인 안 됨' 을 구분할 수 없으므로, check 는 이들을 "확인 불가"로 보고
 *    사업자번호가 필요 없는 첫 데이터 호출(신고도움)로 인증 여부를 최종 확인한다.
 *  - ATESFZAA001R04/MyeongSeSeo/List is not exposed on this plan (404) — optional job.
 *
 *  Runtime rules (2026-12-07/08 live runs, tilko.net point log):
 *  - Cloudflare Workers 는 한 요청에 동시 연결 6개까지만 연다. 17개를 Promise.all 로
 *    쏘면 대부분이 틸코에 닿기 전에 죽는다(12-07 실행: 18건 중 8건만 도달).
 *    → 동시 3개 배치 + 일시 오류 1회 재시도.
 *  - 실패 호출도 과금되는 경로가 있어(로그에 50P 차감 확인), 인증 오류가 반복되면
 *    남은 호출을 중단한다.
 *  - 실패는 더 이상 "모두 실패"로 뭉개지 않고 data.diagnostics 로 그대로 내려준다.
 *
 * Required Worker Secret
 *  - TILKO_API_KEY : Tilko API Key
 */

const TILKO_BASE = "https://api.tilko.net";
const YEARS_BACK = 5;
const WORKER_VERSION = "2026-12-08.5";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    }
  });
}

/* ------------------------------------------------------------------ */
/* crypto helpers (Tilko: AES-128-CBC / IV 0x00*16, RSA PKCS#1 v1.5)  */
/* ------------------------------------------------------------------ */

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function parseDerLength(bytes, offset) {
  let len = bytes[offset];
  if (len < 0x80) return { len, next: offset + 1 };
  const numBytes = len & 0x7f;
  len = 0;
  for (let i = 0; i < numBytes; i++) len = (len << 8) | bytes[offset + 1 + i];
  return { len, next: offset + 1 + numBytes };
}

function extractRsaPublicKey(spkiB64) {
  const der = b64ToBytes(spkiB64);
  function readModExp(buf, start) {
    if (buf[start] !== 0x30) return null;
    const seq = parseDerLength(buf, start + 1);
    let p = seq.next;
    if (buf[p] === 0x02) {
      const mLen = parseDerLength(buf, p + 1);
      const nBytes = buf.slice(mLen.next, mLen.next + mLen.len);
      p = mLen.next + mLen.len;
      if (buf[p] === 0x02) {
        const eLen = parseDerLength(buf, p + 1);
        const eBytes = buf.slice(eLen.next, eLen.next + eLen.len);
        return { nBytes, eBytes };
      }
    }
    return null;
  }

  let direct = readModExp(der, 0);
  if (!direct) {
    for (let i = 0; i < der.length - 4; i++) {
      if (der[i] === 0x03) {
        const bLen = parseDerLength(der, i + 1);
        if (der[bLen.next] === 0x00 && der[bLen.next + 1] === 0x30) {
          direct = readModExp(der, bLen.next + 1);
          if (direct) break;
        }
      }
    }
  }
  if (!direct) throw new Error("Failed to parse RSA public key");

  const toBigInt = (arr) => {
    let hex = "";
    for (const b of arr) hex += b.toString(16).padStart(2, "0");
    return BigInt("0x" + (hex || "0"));
  };
  const keySize = direct.nBytes[0] === 0 ? direct.nBytes.length - 1 : direct.nBytes.length;
  return { n: toBigInt(direct.nBytes), e: toBigInt(direct.eBytes), k: keySize };
}

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

function rsaEncryptPkcs1v15(dataBytes, spkiB64) {
  const { n, e, k } = extractRsaPublicKey(spkiB64);
  if (dataBytes.length > k - 11) throw new Error("Data too long for RSA block");
  const psLen = k - dataBytes.length - 3;
  const ps = new Uint8Array(psLen);
  crypto.getRandomValues(ps);
  for (let i = 0; i < psLen; i++) while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x02;
  em.set(ps, 2);
  em[2 + psLen] = 0x00;
  em.set(dataBytes, 3 + psLen);

  let hex = "";
  for (const b of em) hex += b.toString(16).padStart(2, "0");
  const c = modPow(BigInt("0x" + hex), e, n);
  const cHex = c.toString(16).padStart(k * 2, "0");
  const out = new Uint8Array(k);
  for (let i = 0; i < k; i++) out[i] = parseInt(cHex.slice(i * 2, i * 2 + 2), 16);
  return bytesToB64(out);
}

async function aesEncrypt(plainText, aesKeyBytes) {
  const iv = new Uint8Array(16);
  const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  const encoded = new TextEncoder().encode(plainText || "");
  const cipher = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, encoded);
  return bytesToB64(new Uint8Array(cipher));
}

async function getTilkoPublicKey(apiKey) {
  const res = await fetch(`${TILKO_BASE}/api/Auth/GetPublicKey?APIkey=${encodeURIComponent(apiKey)}`);
  const data = await res.json();
  if (data.Status !== "OK" || !data.PublicKey) throw new Error(data.Message || "Tilko PublicKey lookup failed");
  return data.PublicKey;
}

async function encryptFields(obj, aesKey) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined && v !== null && v !== "") out[k] = await aesEncrypt(String(v), aesKey);
  }
  return out;
}

async function callTilko(apiKey, path, payloadBuilder) {
  const pubKey = await getTilkoPublicKey(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const payload = await payloadBuilder(aesKey);

  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": apiKey, "ENC-KEY": encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _raw: text.slice(0, 200) };
  }
}

/* ------------------------------------------------------------------ */
/* Tilko session: 공개키 RSA 작업과 AES 키를 요청당 1회만 준비해 재사용        */
/* ------------------------------------------------------------------ */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let _pubKeyCache = { key: null, at: 0 };

async function getPublicKeyCached(apiKey) {
  const now = Date.now();
  if (_pubKeyCache.key && _pubKeyCache.apiKey === apiKey && now - _pubKeyCache.at < 10 * 60 * 1000) {
    return _pubKeyCache.key;
  }
  const key = await getTilkoPublicKey(apiKey);
  _pubKeyCache = { key, apiKey, at: now };
  return key;
}

/** 요청 1건용 세션: RSA 공개키 1회 조회, AES 키 1개, ENC-KEY 1회 생성, 암호문 캐시 */
async function createTilkoSession(apiKey) {
  const pubKey = await getPublicKeyCached(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const cache = new Map();
  const encOne = async (value) => {
    const s = String(value);
    if (cache.has(s)) return cache.get(s);
    const v = await aesEncrypt(s, aesKey);
    cache.set(s, v);
    return v;
  };
  const encAll = async (obj) => {
    const out = {};
    if (!obj) return out;
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null && v !== "") out[k] = await encOne(v);
    }
    return out;
  };
  return { apiKey, encKey, encOne, encAll };
}

async function sendTilko(session, path, payload) {
  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": session.apiKey, "ENC-KEY": session.encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status, _path: path };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _path: path, _raw: text.slice(0, 200) };
  }
}

/** 인증 응답에서 Token/CxId/TxId/ReqTxId 를 대소문자 무관하게 꺼낸다 */
function normalizeAuth(node, depth = 0) {
  if (!node || typeof node !== "object" || depth > 3) return null;
  const lower = {};
  for (const [k, v] of Object.entries(node)) lower[k.toLowerCase()] = v;
  const pick = (...names) => {
    for (const n of names) {
      const v = lower[n.toLowerCase()];
      if (typeof v === "string" && v) return v;
    }
    return null;
  };
  const token = pick("Token", "authToken");
  if (token) {
    return {
      Token: token,
      CxId: pick("CxId"),
      TxId: pick("TxId"),
      ReqTxId: pick("ReqTxId"),
      PrivateAuthType: pick("PrivateAuthType"),
      AuthUrl: pick("AuthUrl", "Url"),
      raw: undefined
    };
  }
  for (const v of Object.values(node)) {
    const found = normalizeAuth(v, depth + 1);
    if (found) return found;
  }
  return null;
}

/** 홈택스 응답 하나를 ok / pending(미승인·미인증) / error / unknown 으로 분류 */
function classifyAuthRes(res) {
  if (!res) return "unknown";
  const msg = String(res.TargetMessage || res.Message || "");
  if (res.Status === "OK") {
    if (res.Result === false || res.Result === "false") return "pending";
    return "ok";
  }
  if (/인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|토큰 검증 실패|세션이 만료|인증을 완료/.test(msg)) return "pending";
  if (res.Status === "Error" && res._http === 200) return "error";
  return "unknown";
}

const digits = (v) => String(v || "").replace(/[^0-9]/g, "");

/** 개인 인증 필드 (v1.0 은 최상위 평면, v2.0 LoginCheck 는 Auth 객체 안) */
async function authPayload(body, aesKey) {
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...(await encryptFields(
      {
        UserName: body.userName,
        BirthDate: digits(body.birthDate),
        UserCellphoneNumber: digits(body.phone)
      },
      aesKey
    ))
  };
}

/** 세션을 재사용하는 v1.0 평면 payload (인증 필드 + 추가 평문/암호화 필드) */
async function flatAuthPayload(session, body, extraPlain, extraEnc) {
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...(await session.encAll({
      UserName: body.userName,
      BirthDate: digits(body.birthDate),
      UserCellphoneNumber: digits(body.phone)
    })),
    ...(extraPlain || {}),
    ...(await session.encAll(extraEnc))
  };
}

/* ------------------------------------------------------------------ */
/* response normalisation helpers                                      */
/* ------------------------------------------------------------------ */

const toNum = (v) => {
  if (typeof v === "number") return v;
  if (typeof v !== "string") return null;
  const cleaned = v.replace(/[^0-9.-]/g, "");
  if (!cleaned || cleaned === "-" || cleaned === ".") return null;
  const n = Number(cleaned);
  return Number.isFinite(n) ? n : null;
};

/** 트리 어디에 있든 첫 배열(사업장/세금계산서 목록 등)을 찾는다 */
function findArray(node, depth = 0) {
  if (!node || depth > 5) return null;
  if (Array.isArray(node)) return node.filter((x) => x && typeof x === "object");
  if (typeof node !== "object") return null;
  const preferred = ["Result", "ResultData", "ResultList", "List", "list", "Data", "data", "Rows", "rows"];
  for (const k of preferred) {
    if (node[k]) {
      const found = findArray(node[k], depth + 1);
      if (found && found.length) return found;
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") return v;
  }
  for (const v of Object.values(node)) {
    const found = findArray(v, depth + 1);
    if (found && found.length) return found;
  }
  return null;
}

/** 배열 안에서 금액으로 보이는 필드를 합산 */
function sumAmount(rows, keys) {
  if (!Array.isArray(rows) || !rows.length) return 0;
  const lowered = (s) => s.toLowerCase();
  const want = keys.map(lowered);
  let keyFound = null;
  for (const wantKey of want) {
    for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (lowered(k) === wantKey) {
          keyFound = k;
          break;
        }
      }
      if (keyFound) break;
    }
    if (keyFound) break;
  }
  if (!keyFound) {
    // fallback: name contains amount-ish token
    const rx = /(total|sum|amt|amount|price|gonggeub|hapgye|value)/i;
    outer: for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (rx.test(k) && toNum(row[k]) !== null && toNum(row[k]) !== 0) {
          keyFound = k;
          break outer;
        }
      }
    }
  }
  if (!keyFound) return 0;
  return rows.reduce((acc, row) => acc + (toNum(row[keyFound]) || 0), 0);
}

function hasPdf(node, depth = 0) {
  if (!node || depth > 6) return false;
  if (typeof node === "string") return false;
  if (typeof node !== "object") return false;
  for (const [k, v] of Object.entries(node)) {
    if (/^(BinaryData|PdfData|resultBase64Pdf|ResultBase64Pdf|Pdf)$/i.test(k) && typeof v === "string" && v.length > 500) return true;
    if (hasPdf(v, depth + 1)) return true;
  }
  return false;
}

function summarizeBiz(bizRes) {
  const list = findArray(bizRes) || [];
  const mapped = list
    .map((b) => ({
      bizName: b.txprNm || b.fnm || b.sgngNm || null,
      bizNo: b.txprDscmNoEncCntn || b.txprDscmNo || b.txprNo || null,
      owner: b.rprsTxprNm || null,
      bizType: b.bmanClNm || b.txprStatNm || null,
      status: b.statusValue || null,
      addr: b.roadAdr || b.ldAdr || b.roadBscAdr || null
    }))
    .filter((b) => b.bizName || b.bizNo);

  const primary = mapped[0] || {};
  return {
    bizName: primary.bizName || null,
    bizNo: primary.bizNo || null,
    bizType: primary.bizType || null,
    addr: primary.addr || null,
    bizCount: mapped.length,
    allBiz: mapped
  };
}

/* ------------------------------------------------------------------ */
/* 홈택스 수집                                                          */
/* ------------------------------------------------------------------ */

function emptyYear(n) {
  return { year: n, sales: 0, purchases: 0, salesCount: 0, purchaseCount: 0, cashSales: 0, cashPurchase: 0 };
}

/** 홈택스 수집 잡 목록 (우선순위 순서) */
function buildHometaxJobs(nowYear, years) {
  const base = "/api/v1.0/hometaxsimpleauth";
  const jobs = [
    { key: "help", label: "종합소득세 신고도움", path: `${base}/uternaat32`, plain: { Year: String(nowYear - 1) } },
    { key: "napbuIncome", label: "종합소득세 납부서", path: `${base}/uternaaz110/jonghabsodeugse/napbu` },
    { key: "napbuVat", label: "부가가치세 납부서", path: `${base}/uternaaz110/bugagachise/napbu` },
    { key: "napbuWht", label: "원천세 납부서", path: `${base}/uternaaz111/woncheonse/napbu` }
  ];
  for (const y of years) {
    jobs.push({ key: "sales", year: y, label: `전자세금계산서 매출 ${y}`, path: `${base}/uteetbda01/maechul`, plain: { Year: String(y) } });
    jobs.push({ key: "purchase", year: y, label: `전자세금계산서 매입 ${y}`, path: `${base}/uteetbda01/maeib`, plain: { Year: String(y) } });
  }
  jobs.push({ key: "cashSales", label: "현금영수증 매출", path: `${base}/utecrcb013` });
  jobs.push({ key: "cashPurchase", label: "현금영수증 매입", path: `${base}/utecrcb005` });
  jobs.push({ key: "payroll", label: "지급명세서 제출내역", path: `${base}/atesfzaa001r04/myeongseseo/list`, optional: true });
  return jobs;
}

/** 잡 하나 실행 (재시도 포함). 결과: { job, res, attempts, sampleKeys } */
async function runSingleJob(session, body, bizEnc, job) {
  let payload;
  try {
    payload = await flatAuthPayload(session, body, job.plain, bizEnc);
  } catch (e) {
    return { job, res: { Status: "ERROR", Message: e.message }, attempts: 0 };
  }
  let res = null;
  let attempts = 0;
  for (let i = 1; i <= 2; i++) {
    attempts = i;
    try {
      res = await sendTilko(session, job.path, payload);
    } catch (e) {
      res = { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
    }
    if (res.Status === "OK") break;
    if (i === 2 || !isRetryable(res)) break;
    await sleep(500 + Math.floor(Math.random() * 400));
  }
  let sampleKeys = null;
  if (res?.Status === "OK") {
    const rows = findArray(res);
    if (rows && rows.length && rows[0] && typeof rows[0] === "object") sampleKeys = Object.keys(rows[0]).slice(0, 12);
  }
  return { job, res, attempts, sampleKeys };
}

/**
 * 17개 호출을 한꺼번에 Promise.all 로 보내면 Cloudflare 동시 연결(6개)에 걸려
 * 대부분이 틸코에 닿지도 못하고 죽는다. 작은 배치(기본 3개)로 나눠 순차 실행하고,
 * 인증 오류가 반복되면 남은 호출을 건너뛴다(실패 호출도 과금되는 경로가 있음).
 */
async function runHometaxJobs(session, body, bizEnc, jobs, prefetched = {}, concurrency = 3) {
  const results = new Array(jobs.length);
  let cursor = 0;
  let authErrors = 0;
  let aborted = false;

  const runOne = async (job) => {
    const r = await runSingleJob(session, body, bizEnc, job);
    const msg = String(r.res?.Message || r.res?.TargetMessage || "");
    if (r.res?.Status !== "OK" && /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료/.test(msg)) {
      authErrors += 1;
      if (authErrors >= 3) aborted = true;
    } else if (r.res?.Status === "OK") {
      authErrors = 0;
    }
    return r;
  };

  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, jobs.length)) }, async () => {
    for (;;) {
      const idx = cursor++;
      if (idx >= jobs.length) return;
      const job = jobs[idx];
      if (prefetched[job.key]) {
        results[idx] = prefetched[job.key];
        continue;
      }
      if (aborted) {
        results[idx] = {
          job,
          res: { Status: "SKIPPED", Message: "간편인증 오류가 반복되어 나머지 조회를 생략했습니다(포인트 보호)." },
          attempts: 0,
          skipped: true
        };
        continue;
      }
      results[idx] = await runOne(job);
    }
  });
  await Promise.all(workers);
  return results;
}

/** 사업자번호가 필요 없는 첫 호출(신고도움)로 인증 상태를 최종 확인 */
async function probeHometaxAuth(session, body, nowYear) {
  const job = {
    key: "help",
    label: "종합소득세 신고도움",
    path: "/api/v1.0/hometaxsimpleauth/uternaat32",
    plain: { Year: String(nowYear - 1) }
  };
  return runSingleJob(session, body, {}, job);
}

/** 메시지에서 HTML 태그·줄바꿈을 걷어내고 길이를 줄인다 */
function cleanMessage(msg) {
  if (!msg) return null;
  return String(msg)
    .replace(/<br\s*\/?>/gi, " ")
    .replace(/<[^>]+>/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

/** 재시도할 만한 일시 오류인지 (인증·파라미터 오류는 재시도하지 않는다) */
function isRetryable(res) {
  if (!res) return true;
  const code = Number(res.ErrorCode || 0);
  if (res._http && res._http >= 500) return true;
  if (res._http === 429) return true;
  const msg = String(res.TargetMessage || res.Message || "");
  if (/토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|매개 변수 이름|8801026|예기치 않은 오류/.test(msg)) return false;
  if (code === 8801026 || code === 8801009) return false;
  return /일시적|잠시|시간 ?초과|timeout|과부하|부하|다시 시도|잠시 후/.test(msg);
}

/** 실패 사유를 화면 문구로 정리 */
function buildHometaxNotes(diagnostics, { nowYear }) {
  const notes = [];
  const hard = diagnostics.filter((d) => !d.ok && !d.optional && !d.skipped);
  const skipped = diagnostics.filter((d) => d.skipped);

  if (hard.length) {
    const authFail = hard.filter((d) => /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료/.test(String(d.message || "")));
    if (authFail.length === hard.length && authFail.length > 0) {
      notes.push("홈택스 간편인증 로그인이 되지 않아 자료를 가져오지 못했습니다. 인증을 다시 요청한 뒤 스마트폰 승인 후 조회해 주세요.");
    } else {
      notes.push(`자료 ${hard.length}건을 가져오지 못했습니다. 아래 '조회 진단'에서 API별 사유를 확인할 수 있습니다.`);
    }
    const groups = new Map();
    for (const d of hard) {
      const key = `${d.errorCode || ""}|${d.message || "사유 미상"}`;
      const g = groups.get(key) || { count: 0, code: d.errorCode, message: d.message, labels: [] };
      g.count += 1;
      if (g.labels.length < 3) g.labels.push(d.label);
      groups.set(key, g);
    }
    [...groups.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 2)
      .forEach((g) => {
        const tail = g.count > g.labels.length ? ` 외 ${g.count - g.labels.length}건` : "";
        notes.push(`${g.labels.join(", ")}${tail} → ${g.message || "사유 미상"}${g.code ? ` (코드 ${g.code})` : ""}`);
      });
  } else if (diagnostics.some((d) => d.ok)) {
    const empty = diagnostics.filter((d) => d.ok && (d.key === "sales" || d.key === "purchase") && !d.keys?.length);
    if (empty.length) notes.push(`${empty.length}개 연도의 전자세금계산서 내역이 없습니다(미발급·거래 없음).`);
  }

  const payroll = diagnostics.find((d) => d.key === "payroll");
  if (payroll && !payroll.ok && !payroll.skipped) {
    if (payroll.http === 404) notes.push("지급명세서 제출내역 API는 이 계정에서 열려 있지 않습니다(HTTP 404). 필요하면 틸코 고객센터(1670-2822)에 문의하세요.");
    else if (payroll.message) notes.push("지급명세서 제출내역 조회 실패: " + payroll.message);
  }

  if (skipped.length) {
    notes.push(`간편인증 오류가 반복되어 남은 조회 ${skipped.length}건은 실행하지 않았습니다(포인트 소모 방지).`);
  }

  if (!notes.length && !diagnostics.some((d) => d.ok)) {
    notes.push(`${nowYear}년 기준 자료를 받았지만 표시할 금액이 없습니다.`);
  }
  return notes;
}

async function collectHometax(session, body, bizNo, opts = {}) {
  const nowYear = new Date().getFullYear();
  const years = [];
  for (let i = 0; i < YEARS_BACK; i++) years.push(nowYear - i);

  if (!bizNo) {
    return { ok: false, message: "조회할 사업자등록번호가 없습니다.", years: [], documents: [], notes: [], diagnostics: [] };
  }

  const bizEnc = { BusinessNumber: bizNo };
  const jobs = buildHometaxJobs(nowYear, years);
  const prefetched = opts.prefetched || {};

  const results = await runHometaxJobs(session, body, bizEnc, jobs, prefetched);

  const byKey = {};
  for (const r of results) {
    if (r.job.year) byKey[r.job.key + ":" + r.job.year] = r;
    else byKey[r.job.key] = r;
  }
  const resOf = (k) => byKey[k]?.res;

  const yearRows = years.map((y) => {
    const row = emptyYear(y);
    const s = byKey["sales:" + y];
    const p = byKey["purchase:" + y];
    const sRows = findArray(s?.res) || [];
    const pRows = findArray(p?.res) || [];
    row.salesCount = sRows.length;
    row.purchaseCount = pRows.length;
    row.sales = sumAmount(sRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.purchases = sumAmount(pRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.salesStatus = s?.res?.Status || null;
    row.purchaseStatus = p?.res?.Status || null;
    return row;
  });

  const cashSalesRows = findArray(resOf("cashSales")) || [];
  const cashPurchaseRows = findArray(resOf("cashPurchase")) || [];
  const cashSalesTotal = sumAmount(cashSalesRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice"]);
  const cashPurchaseTotal = sumAmount(cashPurchaseRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice"]);

  // 납부서: 금액 필드를 합산하고 PDF 동봉 여부를 기록
  const taxDocs = {};
  let taxPaidTotal = 0;
  for (const [key, label] of [
    ["napbuIncome", "종합소득세 납부서"],
    ["napbuVat", "부가가치세 납부서"],
    ["napbuWht", "원천세 납부서"]
  ]) {
    const res = resOf(key);
    const rows = findArray(res) || [];
    const amount = sumAmount(rows, ["NapBuAmt", "NapBuGeumAk", "TaxAmt", "TotalAmount", "Amount", "Amt", "NapBuSeak"]);
    taxDocs[key] = {
      label,
      status: res?.Status || null,
      errorCode: res?.ErrorCode ?? null,
      message: cleanMessage(res?.TargetMessage || res?.Message) || null,
      count: rows.length,
      amount,
      hasPdf: hasPdf(res)
    };
    taxPaidTotal += amount;
  }

  const helpRes = resOf("help");
  const helpRows = findArray(helpRes) || [];
  const help = helpRows[0] || (typeof helpRes?.Result === "object" ? helpRes.Result : null);
  const payrollRows = findArray(resOf("payroll")) || [];
  const payrollTotal = sumAmount(payrollRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "JigeubGeumAk"]);

  const diagnostics = results.map((r) => ({
    key: r.job.key,
    label: r.job.label,
    year: r.job.year || null,
    path: r.job.path,
    optional: Boolean(r.job.optional),
    ok: r.res?.Status === "OK",
    http: r.res?._http ?? null,
    status: r.res?.Status || null,
    errorCode: r.res?.ErrorCode ?? null,
    message: cleanMessage(r.res?.TargetMessage || r.res?.Message) || null,
    attempts: r.attempts,
    skipped: Boolean(r.skipped),
    keys: r.sampleKeys
  }));

  const notes = buildHometaxNotes(diagnostics, { nowYear });

  return {
    ok: true,
    years: yearRows,
    cash: { sales: cashSalesTotal, purchase: cashPurchaseTotal, salesCount: cashSalesRows.length, purchaseCount: cashPurchaseRows.length },
    taxDocs,
    taxPaidTotal,
    help: help
      ? {
          year: help.year || String(nowYear - 1),
          bookingDuty: help.bookingDutyGubun || null,
          expenseRate: help.appRatio || null,
          taxGuideType: help.taxGuideType || null,
          hasPdf: hasPdf(helpRes)
        }
      : null,
    payroll: { count: payrollRows.length, total: payrollTotal, status: resOf("payroll")?.Status || null },
    summary: {
      total: diagnostics.length,
      ok: diagnostics.filter((d) => d.ok).length,
      failed: diagnostics.filter((d) => !d.ok).length
    },
    diagnostics,
    notes
  };
}

/* ------------------------------------------------------------------ */
/* 예상 환급액 산출 (조세특례제한법 기준, 만원 단위)                      */
/* ------------------------------------------------------------------ */

const CREDIT = {
  // 통합고용세액공제(2024~) 중소기업 1인당 공제 (만원, 1년차 기준)
  youth: { metro: 1450, nonMetro: 1550 },
  general: { metro: 850, nonMetro: 950 },
  // 사회보험료 세액공제(중소기업) 1인당 (만원)
  socialYouth: 220,
  socialGeneral: 110,
  // 노란우산공제 소득공제 한도(만원) & 최소 세율 가정
  noranLimit: 500
};

function estimateRefund({ years, taxPaidTotal, employees, youthEmployees, metro }) {
  const lines = [];
  let min = 0;
  let max = 0;

  const salesTotal = years.reduce((a, y) => a + (y.sales || 0), 0);
  const purchaseTotal = years.reduce((a, y) => a + (y.purchases || 0), 0);

  // 수집된 자료가 전혀 없으면 금액을 만들어 내지 않는다.
  if (!(salesTotal > 0) && !(taxPaidTotal > 0) && !(employees > 0)) {
    return { min: 0, max: 0, lines: [], salesTotal, purchaseTotal, basis: { employees: employees ?? null, youthEmployees: youthEmployees ?? null, taxPaidTotal, metro: Boolean(metro) } };
  }

  if (employees && employees > 0) {
    const y = Math.min(youthEmployees || 0, employees);
    const g = Math.max(employees - y, 0);
    const empUnitMin = y * (metro ? CREDIT.youth.metro : CREDIT.youth.nonMetro) + g * (metro ? CREDIT.general.metro : CREDIT.general.nonMetro);
    lines.push({
      label: "통합고용세액공제",
      min: Math.round(empUnitMin * 0.6),
      max: Math.round(empUnitMin * 1.0),
      note: `청년 ${y}명 · 그 외 ${g}명 (1인당 ${metro ? "수도권" : "지방"} 기준)`
    });
    const social = y * CREDIT.socialYouth + g * CREDIT.socialGeneral;
    lines.push({ label: "사회보험료 세액공제", min: Math.round(social * 0.6), max: social, note: "고용보험료·산재보험료 납부분 기준" });
  }

  // 노란우산공제·연금계좌 등 소득공제성 항목은 인원과 무관하게 최소 여지로 제시
  lines.push({
    label: "노란우산공제·연금계좌 등 소득공제 누락분",
    min: 0,
    max: Math.round(CREDIT.noranLimit * 0.22 * 1.3),
    note: "가입 여부 확인 후 확정 (미가입 시 공제 불가)"
  });

  for (const l of lines) {
    min += l.min;
    max += l.max;
  }

  // 실제 납부세액을 넘는 환급은 불가능하므로 상한을 납부세액으로 제한
  if (taxPaidTotal > 0) {
    min = Math.min(min, Math.round(taxPaidTotal * 0.9));
    max = Math.min(max, taxPaidTotal);
  }

  if (max === 0 && salesTotal > 0) {
    // 데이터는 있으나 공제 항목을 특정할 수 없는 경우: 규모 기반 참고 구간
    const base = Math.round(Math.max(50, Math.min(300, (salesTotal / 100000000) * 8)));
    min = base;
    max = Math.round(base * 2.2);
    lines.push({ label: "규모 기반 참고 구간", min, max, note: "사업 규모만 반영한 참고값" });
  }

  return {
    min,
    max,
    lines,
    salesTotal,
    purchaseTotal,
    basis: {
      employees: employees ?? null,
      youthEmployees: youthEmployees ?? null,
      taxPaidTotal,
      metro: Boolean(metro)
    }
  };
}

/* ------------------------------------------------------------------ */
/* 고용·산재토탈서비스 (2단계)                                          */
/* ------------------------------------------------------------------ */

/**
 * 파라미터 규격 문서가 확보되지 않아, 검증된 후보 payload 를 순서대로 시도한다.
 * 실패(8801026 / 7701002)는 포인트가 차감되지 않고, 성공한 payload 를 함께 돌려준다.
 */
async function callComwelData(apiKey, body, bizNo, path, candidates) {
  let last = null;
  for (const extra of candidates) {
    const res = await callTilko(apiKey, path, async (aesKey) => {
      const payload = {
        CxId: body.cxId,
        PrivateAuthType: String(body.authType ?? "0"),
        ReqTxId: body.reqTxId,
        Token: body.token,
        TxId: body.txId,
        ...(await encryptFields(
          {
            UserName: body.userName,
            BirthDate: digits(body.birthDate),
            UserCellphoneNumber: digits(body.phone),
            IdentityNumber: digits(body.jumin),
            BusinessNumber: bizNo
          },
          aesKey
        ))
      };
      Object.assign(payload, extra);
      return payload;
    });
    last = res;
    const code = Number(res?.ErrorCode || 0);
    if (res?.Status === "OK" || (code !== 8801026 && code !== 7701002)) {
      return { res, tried: extra };
    }
  }
  return { res: last, tried: null };
}

/** 고용·산재토탈은 별도 logincheck 경로가 없어, 데이터 호출의 '토큰 검증 실패'로 승인 여부를 판단한다. */
function isAuthPending(res) {
  const msg = String((res && (res.Message || res.TargetMessage)) || "");
  return /토큰 검증 실패|토큰이 유효하지|인증이 완료되지/.test(msg);
}

/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return json({ ok: true });
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({
        ok: true,
        tilko_configured: Boolean(env.TILKO_API_KEY),
        version: WORKER_VERSION,
        features: { flow: "v1.0", shared_session: true, batch_concurrency: 3, diagnostics: true, skip_biz_list: true, auth_probe_fallback: true }
      });
    }

    /* ---------------- 홈택스 간편인증 요청 ---------------- */
    if (url.pathname === "/api/hometax/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        // v1.0 계열이 정본 (v1.0 으로 발급한 세션만 v1.0 데이터 API 가 받아 준다)
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v1.0/hometaxsimpleauth/simpleauthrequest",
          async (aesKey) => ({
            PrivateAuthType: String(body.authType ?? "0"),
            ...(await encryptFields(
              { UserName: body.userName, BirthDate: digits(body.birthDate), UserCellphoneNumber: digits(body.phone) },
              aesKey
            ))
          })
        );
        const auth = normalizeAuth(result.ResultData || result.Result || null);
        return json({
          ok: result.Status === "OK" && Boolean(auth && auth.Token),
          status: result.Status,
          errorCode: result.ErrorCode,
          message: cleanMessage(result.TargetMessage || result.Message),
          auth
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 홈택스 인증확인 + 자료수집 ---------------- */
    if (url.pathname === "/api/hometax/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();

        // 요청 전체에서 공개키/AES 키를 1회만 준비해 모든 호출이 재사용한다.
        const session = await createTilkoSession(env.TILKO_API_KEY);
        const wanted = digits(body.bizNo);

        // 1) 사업장 목록 (v1.0, 200P) — 인증 확인을 겸한다. 다른 사업장 재조회는
        //    프론트가 들고 있는 bizMeta 로 대체해 200P 를 아낀다.
        let authState = "unknown";
        let authMessage = null;
        let bizSummary = { allBiz: [], bizCount: 0 };
        let bizStatus = null;
        let bizMessage = null;

        if (body.skipBizList && wanted && Array.isArray(body.bizMeta) && body.bizMeta.length) {
          bizSummary = {
            bizName: body.bizMeta[0].bizName || null,
            bizNo: body.bizMeta[0].bizNo || null,
            bizType: body.bizMeta[0].bizType || null,
            addr: body.bizMeta[0].addr || null,
            bizCount: body.bizMeta.length,
            allBiz: body.bizMeta
          };
          bizStatus = "CACHED";
        } else {
          const bizRes = await sendTilko(session, "/api/v1.0/hometaxsimpleauth/mybusinessregistrations2", await flatAuthPayload(session, body));
          const cls = classifyAuthRes(bizRes);
          bizStatus = bizRes?.Status || null;
          bizMessage = cleanMessage(bizRes?.TargetMessage || bizRes?.Message);
          if (cls === "ok") {
            bizSummary = summarizeBiz(bizRes);
            authState = "ok";
          } else if (cls === "pending") {
            authState = "pending";
            authMessage = bizMessage || authMessage;
          }
        }

        // 2) 사업장 목록으로 판정이 안 되면 완료여부 확인 (v1.0, 20P).
        //    미승인 세션이면 HTTP 500 만 오고 사유가 없어 "확인 불가"로 남긴다.
        if (authState === "unknown") {
          const checkRes = await sendTilko(session, "/api/v1.0/hometaxsimpleauth/logincheck", await flatAuthPayload(session, body));
          const cls = classifyAuthRes(checkRes);
          const msg = cleanMessage(checkRes.TargetMessage || checkRes.Message);
          if (cls === "ok") authState = "ok";
          else if (cls === "pending") {
            authState = "pending";
            authMessage = msg || authMessage;
          }
        }

        if (authState === "pending") {
          return json({
            ok: false,
            authenticated: false,
            status: "Error",
            errorCode: null,
            message: authMessage || "아직 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요."
          });
        }

        // 3) 사업자번호는 요청값 → 홈택스 사업장 목록 순으로 고른다.
        const selected =
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo) === wanted) ||
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo)) ||
          null;
        const bizNo = wanted || (selected ? digits(selected.bizNo) : "");

        // 4) 인증 여부가 아직 확정되지 않았으면(logincheck/mybiz 가 500) 사업자번호가
        //    필요 없는 첫 호출(신고도움)로 확인하고, 그 결과를 재사용한다.
        let prefetched = {};
        if (authState !== "ok") {
          const probe = await probeHometaxAuth(session, body, new Date().getFullYear());
          if (probe.res?.Status !== "OK") {
            return json({
              ok: false,
              authenticated: false,
              status: probe.res?.Status || null,
              errorCode: probe.res?.ErrorCode ?? null,
              message:
                cleanMessage(probe.res?.TargetMessage || probe.res?.Message) ||
                "아직 홈택스 간편인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요.",
              diagnostics: [
                {
                  label: probe.job.label,
                  path: probe.job.path,
                  status: probe.res?.Status || null,
                  errorCode: probe.res?.ErrorCode ?? null,
                  message: cleanMessage(probe.res?.TargetMessage || probe.res?.Message),
                  http: probe.res?._http ?? null
                }
              ]
            });
          }
          prefetched = { help: probe };
          authState = "ok";
        }

        if (!bizNo) {
          return json({
            ok: false,
            authenticated: true,
            message: "홈택스 사업장 목록을 자동으로 가져오지 못했습니다. 사업자등록번호를 직접 입력하고 다시 조회해 주세요."
          });
        }

        const collected = await collectHometax(session, body, bizNo, { prefetched });

        const employeesInput = Number(body.employees || 0);
        const youthInput = Number(body.youthEmployees || 0);
        const estimation = estimateRefund({
          years: collected.years || [],
          taxPaidTotal: collected.taxPaidTotal || 0,
          employees: employeesInput || null,
          youthEmployees: youthInput || null,
          metro: body.metro !== false
        });

        return json({
          ok: true,
          authenticated: true,
          bizSummary,
          bizStatus,
          bizMessage,
          selectedBiz: selected,
          data: collected,
          estimation
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 예상 환급액 재산출 (추가 조회 비용 없음) ---------------- */
    if (url.pathname === "/api/estimate" && request.method === "POST") {
      try {
        const body = await request.json();
        const estimation = estimateRefund({
          years: body.years || [],
          taxPaidTotal: Number(body.taxPaidTotal || 0),
          employees: Number(body.employees || 0) || null,
          youthEmployees: Number(body.youthEmployees || 0) || null,
          metro: body.metro !== false
        });
        return json({ ok: true, estimation });
      } catch (err) {
        return json({ ok: false, message: err.message }, 400);
      }
    }

    /* ---------------- 고용·산재토탈서비스 (2단계) ---------------- */
    if (url.pathname === "/api/comwel/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        // 검증 결과: kcomwel 간편인증은 IdentityNumber(주민등록번호, 암호화)가 필수다.
        const result = await callTilko(env.TILKO_API_KEY, "/api/v1.0/kcomwelsimpleauth/simpleauthrequest", async (aesKey) => ({
          PrivateAuthType: String(body.authType ?? "0"),
          ...(await encryptFields(
            {
              UserName: body.userName,
              BirthDate: digits(body.birthDate),
              UserCellphoneNumber: digits(body.phone),
              IdentityNumber: digits(body.jumin)
            },
            aesKey
          ))
        }));
        return json({
          ok: result.Status === "OK" && Boolean(result.ResultData || result.Result),
          status: result.Status,
          errorCode: result.ErrorCode,
          message: result.TargetMessage || result.Message,
          auth: result.ResultData || result.Result || null
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    if (url.pathname === "/api/comwel/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const bizNo = digits(body.bizNo);

        const worker = await callComwelData(env.TILKO_API_KEY, body, bizNo, "/api/v1.0/kcomwelsimpleauth/selectgeunrojagyiryeok", [
          { Year: String(new Date().getFullYear() - 1) },
          { StartDate: `${new Date().getFullYear() - 5}0101`, EndDate: `${new Date().getFullYear() - 1}1231` },
          { SearchStartYear: String(new Date().getFullYear() - 5), SearchEndYear: String(new Date().getFullYear() - 1) },
          {}
        ]);

        const workerRows = findArray(worker.res) || [];
        const payroll = await callComwelData(env.TILKO_API_KEY, body, bizNo, "/api/v1.0/kcomwelsimpleauth/selectbosujeopsulist", [
          { Year: String(new Date().getFullYear() - 1) },
          { StartDate: `${new Date().getFullYear() - 5}0101`, EndDate: `${new Date().getFullYear() - 1}1231` },
          {}
        ]);
        const payrollRows = findArray(payroll.res) || [];

        if (isAuthPending(worker.res) || isAuthPending(payroll.res)) {
          return json({
            ok: false,
            authenticated: false,
            message: "아직 고용·산재토탈 인증이 완료되지 않았습니다. 스마트폰 승인 후 다시 눌러 주세요."
          });
        }

        const gotData =
          worker.res?.Status === "OK" ||
          payroll.res?.Status === "OK" ||
          workerRows.length > 0 ||
          payrollRows.length > 0;

        if (!gotData) {
          return json({
            ok: false,
            authenticated: true,
            message:
              "고용·산재토탈 자료를 가져오지 못했습니다. (근로자 " +
              (worker.res?.ErrorCode || worker.res?.Status || "-") +
              " / 보수총액 " +
              (payroll.res?.ErrorCode || payroll.res?.Status || "-") +
              ") 틸코 고객센터에 이 API의 필수 파라미터 규격을 확인해야 합니다.",
            workers: { errorCode: worker.res?.ErrorCode || null, message: worker.res?.TargetMessage || worker.res?.Message || null },
            payroll: { errorCode: payroll.res?.ErrorCode || null, message: payroll.res?.TargetMessage || payroll.res?.Message || null }
          });
        }

        return json({
          ok: true,
          authenticated: true,
          workers: {
            rows: workerRows.slice(0, 300),
            count: workerRows.length,
            status: worker.res?.Status || null,
            errorCode: worker.res?.ErrorCode || null,
            message: worker.res?.TargetMessage || worker.res?.Message || null,
            tried: worker.tried
          },
          payroll: {
            rows: payrollRows.slice(0, 300),
            count: payrollRows.length,
            total: sumAmount(payrollRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "BosuChongAek"]),
            status: payroll.res?.Status || null,
            errorCode: payroll.res?.ErrorCode || null,
            message: payroll.res?.TargetMessage || payroll.res?.Message || null,
            tried: payroll.tried
          }
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- static assets (HTML 은 캐시 금지) ---------------- */
    const res = await env.ASSETS.fetch(request);
    const ctype = res.headers.get("content-type") || "";
    if (ctype.includes("text/html") || url.pathname.endsWith(".html") || url.pathname === "/" || url.pathname === "") {
      const headers = new Headers(res.headers);
      headers.set("Cache-Control", "no-cache, no-store, must-revalidate");
      headers.set("Pragma", "no-cache");
      headers.set("Expires", "0");
      return new Response(res.body, { status: res.status, headers });
    }
    return res;
  }
};
