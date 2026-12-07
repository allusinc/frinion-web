/**
 * Frinion Tax Refund Backend Worker (Cloudflare Workers)
 * - Serves static assets via env.ASSETS
 * - Provides /api/health, /api/hometax/auth, /api/hometax/check (Tilko v2.0 integration)
 *
 * Required Worker Secret:
 * - TILKO_API_KEY : Tilko API Key (32-char hex)
 */

const TILKO_BASE = "https://api.tilko.net";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    }
  });
}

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
  for (let i = 0; i < numBytes; i++) {
    len = (len << 8) | bytes[offset + 1 + i];
  }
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
  for (let i = 0; i < psLen; i++) {
    while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
  }
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x02;
  em.set(ps, 2);
  em[2 + psLen] = 0x00;
  em.set(dataBytes, 3 + psLen);

  let hex = "";
  for (const b of em) hex += b.toString(16).padStart(2, "0");
  const m = BigInt("0x" + hex);
  const c = modPow(m, e, n);
  const cHex = c.toString(16).padStart(k * 2, "0");
  const out = new Uint8Array(k);
  for (let i = 0; i < k; i++) out[i] = parseInt(cHex.slice(i * 2, i * 2 + 2), 16);
  return bytesToB64(out);
}

async function aesEncrypt(plainText, aesKeyBytes) {
  const iv = new Uint8Array(16); // Tilko spec: 16 bytes of 0x00
  const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  const encoded = new TextEncoder().encode(plainText || "");
  const cipher = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, encoded);
  return bytesToB64(new Uint8Array(cipher));
}

async function getTilkoPublicKey(apiKey) {
  const res = await fetch(`${TILKO_BASE}/api/Auth/GetPublicKey?APIkey=${encodeURIComponent(apiKey)}`);
  const data = await res.json();
  if (data.Status !== "OK" || !data.PublicKey) {
    throw new Error(data.Message || "Tilko PublicKey lookup failed");
  }
  return data.PublicKey;
}

async function encryptObjectFields(obj, aesKey) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined && v !== null) {
      out[k] = await aesEncrypt(String(v), aesKey);
    }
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
    headers: {
      "Content-Type": "application/json",
      "API-KEY": apiKey,
      "ENC-KEY": encKey
    },
    body: JSON.stringify(payload)
  });
  return res.json();
}

function deepFind(obj, targetKeys) {
  if (!obj || typeof obj !== "object") return undefined;
  for (const k of targetKeys) {
    if (obj[k] !== undefined && obj[k] !== null && obj[k] !== "") return obj[k];
  }
  const values = Array.isArray(obj) ? obj : Object.values(obj);
  for (const v of values) {
    if (v && typeof v === "object") {
      const found = deepFind(v, targetKeys);
      if (found !== undefined) return found;
    }
  }
  return undefined;
}

function summarizeBiz(bizRes) {
  const root = bizRes?.Result || bizRes?.ResultData || bizRes;
  if (!root || typeof root !== "object") return null;
  const list = deepFind(root, ["bmanBscInfrInqrDVOList"]);
  const primary = Array.isArray(list) && list.length ? list[0] : root;
  return {
    bizName: deepFind(primary, ["fnm", "rprsKrnTxprNm", "txprNm", "userNm"]) || deepFind(root, ["fnm", "txprNm", "userNm"]) || null,
    bizNo: deepFind(primary, ["txprDscmNo", "rprsTxprDscmNo"]) || deepFind(root, ["txprDscmNo"]) || null,
    emplCnt: deepFind(primary, ["emplCnt"]) || deepFind(root, ["emplCnt"]) || null,
    addr: deepFind(primary, ["roadBscAdr", "rprsRoadBscAdr", "ldAdr", "rprsLdAdr", "bunjAdr"]) || null,
    openDate: deepFind(primary, ["bmanRgtDt", "bmanOfbDt"]) || null,
    item: deepFind(primary, ["itmNm"]) || null,
    bizCount: Array.isArray(list) ? list.length : (deepFind(primary, ["txprDscmNo"]) ? 1 : 0),
    allBiz: Array.isArray(list) ? list.map(b => ({
      bizName: b.fnm || b.txprNm || null,
      bizNo: b.txprDscmNo || null,
      emplCnt: b.emplCnt || null,
      addr: b.roadBscAdr || b.ldAdr || null,
      item: b.itmNm || null,
      openDate: b.bmanRgtDt || null
    })) : [],
    rawKeys: Object.keys(root).slice(0, 12)
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return json({ ok: true });
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({
        ok: true,
        tilko_configured: Boolean(env.TILKO_API_KEY)
      });
    }

    if (url.pathname === "/api/hometax/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) {
        return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 아직 설정되지 않았습니다." }, 503);
      }
      try {
        const body = await request.json();
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v2.0/HometaxSimpleAuth/SimpleAuthRequest",
          async (aesKey) => ({
            PrivateAuthType: String(body.authType ?? "0"),
            ...(await encryptObjectFields({
              UserName: body.userName,
              BirthDate: String(body.birthDate || "").replace(/[^0-9]/g, ""),
              UserCellphoneNumber: String(body.phone || "").replace(/[^0-9]/g, "")
            }, aesKey))
          })
        );
        return json({
          ok: result.Status === "OK" && Boolean(result.ResultData),
          status: result.Status,
          errorCode: result.ErrorCode,
          message: result.Message,
          errorLog: result.ErrorLog,
          targetMessage: result.TargetMessage,
          auth: result.ResultData || null
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    if (url.pathname === "/api/hometax/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) {
        return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 아직 설정되지 않았습니다." }, 503);
      }
      try {
        const body = await request.json();
        const authRaw = {
          PrivateAuthType: String(body.authType ?? "0"),
          UserName: body.userName,
          BirthDate: String(body.birthDate || "").replace(/[^0-9]/g, ""),
          UserCellphoneNumber: String(body.phone || "").replace(/[^0-9]/g, ""),
          Token: body.token,
          CxId: body.cxId,
          TxId: body.txId,
          ReqTxId: body.reqTxId
        };

        const buildAuth = async (aesKey) => ({
          PrivateAuthType: String(body.authType ?? "0"),
          Token: authRaw.Token,
          CxId: authRaw.CxId,
          TxId: authRaw.TxId,
          ReqTxId: authRaw.ReqTxId,
          ...(await encryptObjectFields({
            UserName: authRaw.UserName,
            BirthDate: authRaw.BirthDate,
            UserCellphoneNumber: authRaw.UserCellphoneNumber
          }, aesKey))
        });

        // 1. Check simple-auth completion
        const checkRes = await callTilko(
          env.TILKO_API_KEY,
          "/api/v2.0/HometaxSimpleAuth/LoginCheck",
          async (aesKey) => ({ Auth: await buildAuth(aesKey) })
        );

        if (checkRes.Status !== "OK" || checkRes.Result !== true) {
          return json({
            ok: false,
            authenticated: false,
            message: checkRes.TargetMessage || checkRes.Message || "아직 인증이 완료되지 않았습니다. 모바일 앱에서 인증을 완료한 뒤 다시 눌러 주세요."
          });
        }

        // 2. Fetch business profile (MyBizInfo) & income tax reports in parallel
        const today = new Date().toISOString().slice(0, 10).replace(/-/g, "");
        const fiveYearsAgo = `${new Date().getFullYear() - 5}0101`;

        const [bizRes, taxRes] = await Promise.all([
          callTilko(
            env.TILKO_API_KEY,
            "/api/v2.0/HometaxSimpleAuth/MyBizInfo",
            async (aesKey) => ({ Auth: await buildAuth(aesKey) })
          ).catch((e) => ({ Status: "ERROR", Message: e.message })),
          callTilko(
            env.TILKO_API_KEY,
            "/api/v1.0/hometaxsimpleauth/uternaaz110/jonghabsodeugse/singo",
            async (aesKey) => ({
              Auth: await buildAuth(aesKey),
              StartDate: fiveYearsAgo,
              EndDate: today
            })
          ).catch((e) => ({ Status: "ERROR", Message: e.message }))
        ]);

        return json({
          ok: true,
          authenticated: true,
          bizInfo: bizRes?.Result || bizRes?.ResultData || null,
          bizSummary: summarizeBiz(bizRes),
          taxReport: taxRes?.Result || taxRes?.ResultData || null,
          bizStatus: bizRes?.Status,
          bizMessage: bizRes?.TargetMessage || bizRes?.Message || null,
          taxStatus: taxRes?.Status,
          taxMessage: taxRes?.Message || taxRes?.TargetMessage || null
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
