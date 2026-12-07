/**
 * Frinion Tax Refund Backend Worker (Cloudflare Workers)
 * - Serves static assets via env.ASSETS
 * - Provides /api/health, /api/hometax/auth, /api/hometax/report (Tilko v1.0 integration)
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

// Tilko RSA PublicKey (SubjectPublicKeyInfo DER Base64) -> RSA-OAEP / RSAES-PKCS1-v1_5
// Note: Tilko uses PKCS#1 v1.5 RSA encryption. Web Crypto does not natively support RSA-PKCS1-v1_5 encryption,
// so we implement standard PKCS#1 v1.5 padding + modular exponentiation via BigInt for Cloudflare Workers.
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
  let idx = 0;
  // Find BIT STRING (0x03) or SEQUENCE inside SPKI
  function readModExp(buf, start) {
    // Expect SEQUENCE (0x30)
    if (buf[start] !== 0x30) return null;
    const seq = parseDerLength(buf, start + 1);
    let p = seq.next;
    if (buf[p] === 0x02) {
      // Modulus INTEGER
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

  // Direct PKCS#1 RSAPublicKey or X.509 SubjectPublicKeyInfo
  let direct = readModExp(der, 0);
  if (!direct) {
    // Scan for BIT STRING (0x03) followed by 0x00 padding byte and 0x30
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
  let cHex = c.toString(16).padStart(k * 2, "0");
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

async function callTilko(apiKey, path, bodyObj, encryptedFields = []) {
  const pubKey = await getTilkoPublicKey(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);

  const payload = { ...bodyObj };
  for (const field of encryptedFields) {
    if (payload[field] !== undefined && payload[field] !== null) {
      payload[field] = await aesEncrypt(String(payload[field]), aesKey);
    }
  }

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
        // PrivateAuthType: "0"(카카오톡), "1"(페이코), "2"(국민은행), "3"(삼성패스), "4"(통신사PASS), "5"(신한), "6"(네이버)
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v1.0/hometaxsimpleauth/simpleauthrequest",
          {
            PrivateAuthType: String(body.authType || "0"),
            UserName: body.userName,
            BirthDate: body.birthDate, // YYYYMMDD
            UserCellphoneNumber: body.phone // 01012345678
          },
          ["UserName", "BirthDate", "UserCellphoneNumber"]
        );
        return json({ ok: result.Status === "OK", data: result });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    if (url.pathname === "/api/hometax/report" && request.method === "POST") {
      if (!env.TILKO_API_KEY) {
        return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 아직 설정되지 않았습니다." }, 503);
      }
      try {
        const body = await request.json();
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v1.0/hometaxsimpleauth/uternaaz110/jonghabsodeugse/singo",
          {
            CxId: body.cxId,
            PrivateAuthType: String(body.authType || "0"),
            ReqTxId: body.reqTxId,
            Token: body.token,
            TxId: body.txId,
            UserName: body.userName,
            BirthDate: body.birthDate,
            UserCellphoneNumber: body.phone,
            IdentityNumber: body.identityNumber,
            StartDate: body.startDate,
            EndDate: body.endDate
          },
          ["UserName", "BirthDate", "UserCellphoneNumber", "IdentityNumber"]
        );
        return json({ ok: result.Status === "OK", data: result });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
