const PROJECT_ID = "gael-tech";
const ADMIN_EMAIL = "gaelmpango080@gmail.com";

const FIREBASE_ISSUER =
  `https://securetoken.google.com/${PROJECT_ID}`;

const FIREBASE_KEYS =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const GOOGLE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

const FIRESTORE_URL =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

const ALLOWED_ORIGIN =
  "https://gaelpro1.github.io";

let googleTokenCache = null;

function json(data, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Cache-Control": "no-store"
    }
  });
}

function base64url(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : new Uint8Array(input);

  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64Url(value) {
  let text = value.replace(/-/g, "+").replace(/_/g, "/");

  while (text.length % 4) {
    text += "=";
  }

  const binary = atob(text);

  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodePem(pem) {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);

  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodeFirestoreValue(value) {
  if (!value) return null;

  if ("stringValue" in value) return value.stringValue;
  if ("integerValue" in value) return Number(value.integerValue);
  if ("doubleValue" in value) return value.doubleValue;
  if ("booleanValue" in value) return value.booleanValue;
  if ("timestampValue" in value) return value.timestampValue;
  if ("nullValue" in value) return null;

  if ("arrayValue" in value) {
    return (value.arrayValue.values || [])
      .map(decodeFirestoreValue);
  }

  if ("mapValue" in value) {
    return decodeFields(value.mapValue.fields || {});
  }

  return null;
}

function decodeFields(fields = {}) {
  const result = {};

  for (const [key, value] of Object.entries(fields)) {
    result[key] = decodeFirestoreValue(value);
  }

  return result;
}

function encodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(encodeFirestoreValue)
      }
    };
  }

  if (typeof value === "object") {
    return {
      mapValue: {
        fields: encodeFields(value)
      }
    };
  }

  return { nullValue: null };
}

function encodeFields(data) {
  const fields = {};

  for (const [key, value] of Object.entries(data)) {
    fields[key] = encodeFirestoreValue(value);
  }

  return fields;
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid login token.");
  }

  const header = JSON.parse(
    new TextDecoder().decode(decodeBase64Url(parts[0]))
  );

  const claims = JSON.parse(
    new TextDecoder().decode(decodeBase64Url(parts[1]))
  );

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid token signature.");
  }

  const keysResponse = await fetch(FIREBASE_KEYS);

  if (!keysResponse.ok) {
    throw new Error("Could not verify Firebase security keys.");
  }

  const keysData = await keysResponse.json();
  const jwk = keysData.keys.find(key => key.kid === header.kid);

  if (!jwk) {
    throw new Error("Firebase signing key not found.");
  }

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const validSignature = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    decodeBase64Url(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!validSignature) {
    throw new Error("Login verification failed.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    claims.iss !== FIREBASE_ISSUER ||
    claims.aud !== PROJECT_ID ||
    !claims.sub ||
    claims.sub.length > 128 ||
    !claims.exp ||
    claims.exp <= now ||
    claims.iat > now ||
    claims.auth_time > now ||
    !claims.auth_time ||
    claims.email !== ADMIN_EMAIL ||
    claims.email_verified !== true
  ) {
    throw new Error("You are not authorized to access this dashboard.");
  }

  return claims;
}

async function getGoogleAccessToken(env) {
  if (
    googleTokenCache &&
    googleTokenCache.expiresAt > Date.now() + 60000
  ) {
    return googleTokenCache.token;
  }

  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error("Missing FIREBASE_SERVICE_ACCOUNT secret.");
  }

  const serviceAccount = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsignedToken =
    `${base64url(JSON.stringify(header))}.` +
    `${base64url(JSON.stringify(payload))}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    decodePem(serviceAccount.private_key),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsignedToken)
  );

  const assertion =
    `${unsignedToken}.${base64url(signature)}`;

  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    throw new Error("Google service account authentication failed.");
  }

  googleTokenCache = {
    token: result.access_token,
    expiresAt: Date.now() + (result.expires_in * 1000)
  };

  return result.access_token;
}
async function firestoreRequest(env, path, options = {}) {
  const accessToken = await getGoogleAccessToken(env);

  const response = await fetch(
    `${FIRESTORE_URL}${path}`,
    {
      ...options,
      headers: {
        "Authorization": `Bearer ${accessToken}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const raw = await response.text();

  let result;

  try {
    result = raw ? JSON.parse(raw) : {};
  } catch {
    throw new Error("Invalid Firestore response: " + raw.substring(0, 300));
  }

  if (!response.ok) {
    throw new Error(
      result.error?.message || "Firestore request failed."
    );
  }

  return result;
}

async function getCollection(env, collection) {
  let documents = [];
  let pageToken = "";

  do {
    let path = `/${collection}?pageSize=100`;

    if (pageToken) {
      path += `&pageToken=${encodeURIComponent(pageToken)}`;
    }

    const result = await firestoreRequest(env, path);

    for (const document of result.documents || []) {
      const id = document.name.split("/").pop();

      documents.push({
        id,
        ...decodeFields(document.fields || {})
      });
    }

    pageToken = result.nextPageToken || "";
  } while (pageToken);

  return documents;
}

async function getDocument(env, collection, documentId) {
  return await firestoreRequest(
    env,
    `/${collection}/${encodeURIComponent(documentId)}`
  );
}

async function writeAdminLog(env, action, targetId, adminEmail) {
  const logId = crypto.randomUUID();

  const logData = {
    action,
    targetId: targetId || "",
    adminEmail,
    createdAt: new Date().toISOString()
  };

  await firestoreRequest(
    env,
    `/adminLogs?documentId=${encodeURIComponent(logId)}`,
    {
      method: "POST",
      body: JSON.stringify({
        fields: encodeFields(logData)
      })
    }
  );
}

async function updateUserStatus(env, uid, status, adminEmail) {
  if (!uid) {
    throw new Error("User ID is missing.");
  }

  const document = await getDocument(env, "users", uid);

  const fields = {
    status,
    updatedAt: new Date().toISOString()
  };

  await firestoreRequest(
    env,
    `/users/${encodeURIComponent(uid)}?updateMask.fieldPaths=status&updateMask.fieldPaths=updatedAt`,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields: encodeFields(fields)
      })
    }
  );

  await writeAdminLog(
    env,
    status === "suspended" ? "suspendUser" : "activateUser",
    uid,
    adminEmail
  );

  return {
    success: true,
    message: `User ${status} successfully.`
  };
}

async function setWithdrawalStatus(
  env,
  withdrawalId,
  status,
  adminEmail
) {
  if (!withdrawalId) {
    throw new Error("Withdrawal ID is missing.");
  }

  if (!["approved", "rejected"].includes(status)) {
    throw new Error("Invalid withdrawal status.");
  }

  const existing = await getDocument(
    env,
    "withdrawals",
    withdrawalId
  );

  const current = decodeFields(existing.fields || {});

  if (String(current.status || "").toLowerCase() !== "pending") {
    throw new Error("This withdrawal has already been reviewed.");
  }

  const updateTime = existing.updateTime;

  if (!updateTime) {
    throw new Error("Could not verify withdrawal update time.");
  }

  const fields = {
    status,
    reviewedAt: new Date().toISOString(),
    reviewedBy: adminEmail
  };

  const path =
    `/withdrawals/${encodeURIComponent(withdrawalId)}` +
    `?updateMask.fieldPaths=status` +
    `&updateMask.fieldPaths=reviewedAt` +
    `&updateMask.fieldPaths=reviewedBy`;

  await firestoreRequest(env, path, {
    method: "PATCH",
    body: JSON.stringify({
      fields: encodeFields(fields),
      currentDocument: {
        updateTime
      }
    })
  });

  await writeAdminLog(
    env,
    status === "approved"
      ? "approveWithdrawal"
      : "rejectWithdrawal",
    withdrawalId,
    adminEmail
  );

  return {
    success: true,
    message: `Withdrawal ${status} successfully.`
  };
  
}async function handleAdminRequest(request, env) {
  const authorization = request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return json({
      success: false,
      error: "Authentication required."
    }, 401);
  }

  const token = authorization.slice(7);

  let claims;

  try {
    claims = await verifyFirebaseToken(token);
  } catch (error) {
    return json({
      success: false,
      error: error.message
    }, 401);
  }

  const adminEmail = claims.email;

  if (request.method === "GET") {
    try {
      const [
        users,
        referrals,
        withdrawals,
        adminLogs
      ] = await Promise.all([
        getCollection(env, "users"),
        getCollection(env, "referrals"),
        getCollection(env, "withdrawals"),
        getCollection(env, "adminLogs")
      ]);

      return json({
        success: true,
        users,
        referrals,
        withdrawals,
        adminLogs
      });
    } catch (error) {
      return json({
        success: false,
        error: error.message
      }, 500);
    }
  }

  if (request.method === "POST") {
    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        error: "Invalid JSON request."
      }, 400);
    }

    try {
      let result;

      switch (body.action) {
        case "suspend":
          result = await updateUserStatus(
            env,
            body.uid,
            "suspended",
            adminEmail
          );
          break;

        case "activate":
          result = await updateUserStatus(
            env,
            body.uid,
            "active",
            adminEmail
          );
          break;

        case "approveWithdrawal":
          result = await setWithdrawalStatus(
            env,
            body.withdrawalId,
            "approved",
            adminEmail
          );
          break;

        case "rejectWithdrawal":
          result = await setWithdrawalStatus(
            env,
            body.withdrawalId,
            "rejected",
            adminEmail
          );
          break;

        default:
          return json({
            success: false,
            error: "Unknown admin action."
          }, 400);
      }

      return json(result);
    } catch (error) {
      return json({
        success: false,
        error: error.message
      }, 400);
    }
  }

  return json({
    success: false,
    error: "Method not allowed."
  }, 405);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";

    const allowedOrigin =
      origin === ALLOWED_ORIGIN
        ? origin
        : ALLOWED_ORIGIN;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": allowedOrigin,
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "86400"
        }
      });
    }

    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return json({
        success: true,
        service: "GAEL TECH Admin API",
        version: "2.1"
      }, 200, allowedOrigin);
    }

    if (url.pathname === "/admin") {
      const response = await handleAdminRequest(request, env);
      const headers = new Headers(response.headers);

      headers.set("Access-Control-Allow-Origin", allowedOrigin);

      return new Response(response.body, {
        status: response.status,
        headers
      });
    }

    return json({
      success: false,
      error: "Endpoint not found."
    }, 404, allowedOrigin);
  }
};
