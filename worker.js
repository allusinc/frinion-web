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
 * Tilko request rules (verified 2026-12-07 against api.tilko.net error codes)
 *  - v2.0  (/api/v2.0/.../SimpleAuthRequest, LoginCheck): auth fields nested under "Auth"
 *          for LoginCheck, flat for SimpleAuthRequest.
 *  - v1.0  (/api/v1.0/HometaxSimpleAuth/...): auth fields FLAT at the top level.
 *          Nesting them under "Auth" makes Tilko answer 8801026
 *          ("예기치 않은 오류가 발견되었습니다").
 *  - Every v1.0 data endpoint needs `BusinessNumber` (사업자등록번호) **AES 암호화**.
 *          Missing it => "값은 null일 수 없습니다. 매개 변수 이름: s".
 *  - UTERNAAT32 needs `Year` (귀속연도) ; UTERNAAZ110 NapBu/SinGo must NOT get date
 *          params (adding them => 8801026).
 *
 * Required Worker Secret
 *  - TILKO_API_KEY : Tilko API Key
 */

const TILKO_BASE = "https://api.tilko.net";
const YEARS_BACK = 5;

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

async function collectHometax(apiKey, body, bizNo) {
  const flat = (extra, encryptedExtra) => async (aesKey) => {
    const payload = await authPayload(body, aesKey);
    if (extra) Object.assign(payload, extra);
    if (encryptedExtra) Object.assign(payload, await encryptFields(encryptedExtra, aesKey));
    return payload;
  };

  const nowYear = new Date().getFullYear();
  const years = [];
  for (let i = 0; i < YEARS_BACK; i++) years.push(nowYear - i);

  const bizEnc = bizNo ? { BusinessNumber: bizNo } : {};
  if (!bizNo) {
    return { ok: false, message: "조회할 사업자등록번호가 없습니다.", years: [], documents: [], notes: [] };
  }

  const jobs = [];

  // 1) 종합소득세 신고도움 서비스 (기장의무구분·경비율) — 최신 귀속연도
  jobs.push(
    callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/uternaat32", flat({ Year: String(nowYear - 1) }))
      .then((r) => ({ key: "help", res: r }))
      .catch((e) => ({ key: "help", res: { Status: "ERROR", Message: e.message } }))
  );

  // 2) 종합소득세 / 부가가치세 / 원천세 납부서 (날짜 파라미터 금지)
  for (const [key, path] of [
    ["napbuIncome", "/api/v1.0/hometaxsimpleauth/uternaaz110/jonghabsodeugse/napbu"],
    ["napbuVat", "/api/v1.0/hometaxsimpleauth/uternaaz110/bugagachise/napbu"],
    ["napbuWht", "/api/v1.0/hometaxsimpleauth/uternaaz111/woncheonse/napbu"]
  ]) {
    jobs.push(
      callTilko(apiKey, path, flat(null, bizEnc))
        .then((r) => ({ key, res: r }))
        .catch((e) => ({ key, res: { Status: "ERROR", Message: e.message } }))
    );
  }

  // 3) 연도별 매출/매입 전자세금계산서
  for (const y of years) {
    jobs.push(
      callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/uteetbda01/maechul", flat({ Year: String(y) }, bizEnc))
        .then((r) => ({ key: "sales", year: y, res: r }))
        .catch((e) => ({ key: "sales", year: y, res: { Status: "ERROR", Message: e.message } }))
    );
    jobs.push(
      callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/uteetbda01/maeib", flat({ Year: String(y) }, bizEnc))
        .then((r) => ({ key: "purchase", year: y, res: r }))
        .catch((e) => ({ key: "purchase", year: y, res: { Status: "ERROR", Message: e.message } }))
    );
  }

  // 4) 현금영수증 매출/매입 (연도 파라미터 없이 조회)
  jobs.push(
    callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/utecrcb013", flat(null, bizEnc))
      .then((r) => ({ key: "cashSales", res: r }))
      .catch((e) => ({ key: "cashSales", res: { Status: "ERROR", Message: e.message } }))
  );
  jobs.push(
    callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/utecrcb005", flat(null, bizEnc))
      .then((r) => ({ key: "cashPurchase", res: r }))
      .catch((e) => ({ key: "cashPurchase", res: { Status: "ERROR", Message: e.message } }))
  );

  // 5) 지급명세서등 제출내역 리스트 (인건비/근로자 추정) — 계정에 따라 404 일 수 있음
  jobs.push(
    callTilko(apiKey, "/api/v1.0/hometaxsimpleauth/atesfzaa001r04/myeongseseo/list", flat(null, bizEnc))
      .then((r) => ({ key: "payroll", res: r }))
      .catch((e) => ({ key: "payroll", res: { Status: "ERROR", Message: e.message } }))
  );

  const results = await Promise.all(jobs);
  const byKey = {};
  for (const r of results) {
    if (r.year) {
      byKey[r.key + ":" + r.year] = r.res;
    } else {
      byKey[r.key] = r.res;
    }
  }

  const yearRows = years.map((y) => {
    const row = emptyYear(y);
    const s = byKey["sales:" + y];
    const p = byKey["purchase:" + y];
    const sRows = findArray(s) || [];
    const pRows = findArray(p) || [];
    row.salesCount = sRows.length;
    row.purchaseCount = pRows.length;
    row.sales = sumAmount(sRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.purchases = sumAmount(pRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.salesStatus = s?.Status || null;
    row.purchaseStatus = p?.Status || null;
    return row;
  });

  const cashSalesRows = findArray(byKey.cashSales) || [];
  const cashPurchaseRows = findArray(byKey.cashPurchase) || [];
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
    const res = byKey[key];
    const rows = findArray(res) || [];
    const amount = sumAmount(rows, ["NapBuAmt", "NapBuGeumAk", "TaxAmt", "TotalAmount", "Amount", "Amt", "NapBuSeak"]);
    taxDocs[key] = {
      label,
      status: res?.Status || null,
      message: res?.TargetMessage || res?.Message || null,
      count: rows.length,
      amount,
      hasPdf: hasPdf(res)
    };
    taxPaidTotal += amount;
  }

  const helpRes = byKey.help;
  const helpRows = findArray(helpRes) || [];
  const help = helpRows[0] || (typeof helpRes?.Result === "object" ? helpRes.Result : null);
  const payrollRows = findArray(byKey.payroll) || [];
  const payrollTotal = sumAmount(payrollRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "JigeubGeumAk"]);

  const notes = [];
  const allStatuses = [
    ...yearRows.flatMap((r) => [r.salesStatus, r.purchaseStatus]),
    ...Object.values(taxDocs).map((t) => t.status)
  ];
  const okCount = allStatuses.filter((s) => s === "OK").length;
  if (allStatuses.length && okCount === 0) {
    notes.push("자료 조회가 모두 실패했습니다. 간편인증 세션이 만료되었을 수 있으니 다시 조회해 주세요.");
  } else if (okCount > 0 && okCount < allStatuses.length) {
    notes.push(`자료 ${allStatuses.length - okCount}건은 조회되지 않았습니다(미신고·조회불가).`);
  }
  if (byKey.payroll && byKey.payroll._http === 404) notes.push("지급명세서 제출내역 API가 이 계정에서 열려 있지 않습니다(HTTP 404). 틸코 고객센터 확인 필요.");
  else if (byKey.payroll && byKey.payroll.Status !== "OK") notes.push("지급명세서 제출내역 조회 실패: " + (byKey.payroll.TargetMessage || byKey.payroll.Message || byKey.payroll.Status));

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
    payroll: { count: payrollRows.length, total: payrollTotal, status: byKey.payroll?.Status || null },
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
      return json({ ok: true, tilko_configured: Boolean(env.TILKO_API_KEY) });
    }

    /* ---------------- 홈택스 간편인증 요청 ---------------- */
    if (url.pathname === "/api/hometax/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v2.0/HometaxSimpleAuth/SimpleAuthRequest",
          async (aesKey) => ({
            PrivateAuthType: String(body.authType ?? "0"),
            ...(await encryptFields(
              { UserName: body.userName, BirthDate: digits(body.birthDate), UserCellphoneNumber: digits(body.phone) },
              aesKey
            ))
          })
        );
        return json({
          ok: result.Status === "OK" && Boolean(result.ResultData),
          status: result.Status,
          errorCode: result.ErrorCode,
          message: result.Message,
          targetMessage: result.TargetMessage,
          auth: result.ResultData || null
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

        const checkRes = await callTilko(env.TILKO_API_KEY, "/api/v2.0/HometaxSimpleAuth/LoginCheck", async (aesKey) => ({
          Auth: await authPayload(body, aesKey)
        }));

        if (checkRes.Status !== "OK" || checkRes.Result !== true) {
          return json({
            ok: false,
            authenticated: false,
            status: checkRes.Status,
            errorCode: checkRes.ErrorCode,
            message:
              checkRes.TargetMessage ||
              checkRes.Message ||
              "아직 인증이 완료되지 않았습니다. 모바일 앱에서 인증을 완료한 뒤 다시 눌러 주세요."
          });
        }

        const bizRes = await callTilko(env.TILKO_API_KEY, "/api/v2.0/HometaxSimpleAuth/MyBusinessRegistrations2", async (aesKey) => ({
          Auth: await authPayload(body, aesKey)
        }));
        const bizSummary = summarizeBiz(bizRes);

        // 사업장 선택 (요청 bizNo 우선, 없으면 첫 사업장)
        const wanted = digits(body.bizNo);
        const selected =
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo) === wanted) ||
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo)) ||
          null;
        const bizNo = selected ? digits(selected.bizNo) : "";

        const collected = bizNo
          ? await collectHometax(env.TILKO_API_KEY, body, bizNo)
          : { ok: false, message: "홈택스에 등록된 사업장이 없습니다.", years: [], cash: {}, taxDocs: {}, taxPaidTotal: 0, help: null, payroll: {}, notes: [] };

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
          bizStatus: bizRes?.Status,
          bizMessage: bizRes?.TargetMessage || bizRes?.Message || null,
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
