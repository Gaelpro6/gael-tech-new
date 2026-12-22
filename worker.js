/* =========================================================
   GAEL TECH WORKER v11.0
   PART 1/10
   CONFIGURATION, SECURITY AND AUTHENTICATION
   ========================================================= */

const CONFIG = {
  VERSION: "11.0",

  PROJECT_ID: "gael-tech",

  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGINS: [
    "https://gaelpro1.github.io"
  ],

  FIREBASE_AUTH_DOMAIN:
    "gael-tech.firebaseapp.com",

  FIREBASE_JWK_URL:
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",

  FIRESTORE_BASE:
    "https://firestore.googleapis.com/v1/projects/gael-tech/databases/(default)/documents",

  TOKEN_URL:
    "https://oauth2.googleapis.com/token",

  REGISTRATION_FEE: 5000,

  MIN_WITHDRAWAL: 10000,

  TASK_REWARD: 50,

  MAX_DAILY_TASKS: 3,

  REFERRAL_COMMISSIONS: {
    1: 1500,
    2: 750,
    3: 300
  },

  SUPPORTED_PAYMENT_METHODS: [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ],

  COLLECTIONS: {
    USERS: "users",
    REFERRAL_CODES: "referralCodes",
    REFERRALS: "referrals",
    REFERRAL_COMMISSIONS: "referralCommissions",
    REGISTRATION_PAYMENTS: "registrationPayments",
    DEPOSITS: "deposits",
    WITHDRAWALS: "withdrawals",
    TRANSACTIONS: "transactions",
    TASKS: "tasks",
    TASK_SUBMISSIONS: "taskSubmissions",
    NOTIFICATIONS: "notifications",
    ADMIN_LOGS: "adminLogs"
  },

  MAX_REQUEST_SIZE: 1024 * 1024,

  MAX_QUERY_RESULTS: 500,

  TOKEN_CLOCK_TOLERANCE: 60
};


/* =========================================================
   GLOBAL CACHES
   ========================================================= */

let firebaseJwkCache = {
  keys: null,
  expiresAt: 0
};

let googleAccessTokenCache = {
  token: null,
  expiresAt: 0
};


/* =========================================================
   API ERROR HANDLING
   ========================================================= */

class APIError extends Error {
  constructor(message, status = 400, code = "API_ERROR") {
    super(message);

    this.name = "APIError";
    this.status = status;
    this.code = code;
  }
}


function throwError(
  message,
  status = 400,
  code = "API_ERROR"
) {
  throw new APIError(message, status, code);
}


/* =========================================================
   JSON RESPONSE
   ========================================================= */

function jsonResponse(
  data,
  status = 200,
  headers = {}
) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...headers
      }
    }
  );
}


function successResponse(data = {}, status = 200) {
  return jsonResponse({
    success: true,
    ...data
  }, status);
}


function errorResponse(
  message,
  status = 400,
  code = "API_ERROR"
) {
  return jsonResponse({
    success: false,
    error: message,
    code
  }, status);
}


/* =========================================================
   CORS
   ========================================================= */

function getCorsHeaders(request) {
  const origin = request.headers.get("Origin") || "";

  const headers = {
    "Access-Control-Allow-Methods":
      "GET, POST, PATCH, DELETE, OPTIONS",

    "Access-Control-Allow-Headers":
      "Authorization, Content-Type",

    "Access-Control-Max-Age": "86400",

    "Vary": "Origin"
  };

  if (CONFIG.ALLOWED_ORIGINS.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return headers;
}


function applyCors(request, response) {
  const headers = new Headers(response.headers);

  const cors = getCorsHeaders(request);

  for (const [key, value] of Object.entries(cors)) {
    headers.set(key, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}


function handleOptions(request) {
  const origin = request.headers.get("Origin") || "";

  if (
    origin &&
    !CONFIG.ALLOWED_ORIGINS.includes(origin)
  ) {
    return new Response(null, {
      status: 403
    });
  }

  return new Response(null, {
    status: 204,
    headers: getCorsHeaders(request)
  });
}


/* =========================================================
   REQUEST UTILITIES
   ========================================================= */

async function readJSON(request) {
  const contentLength = Number(
    request.headers.get("Content-Length") || 0
  );

  if (
    contentLength &&
    contentLength > CONFIG.MAX_REQUEST_SIZE
  ) {
    throwError(
      "Request body is too large.",
      413,
      "REQUEST_TOO_LARGE"
    );
  }

  const text = await request.text();

  if (!text) {
    return {};
  }

  if (text.length > CONFIG.MAX_REQUEST_SIZE) {
    throwError(
      "Request body is too large.",
      413,
      "REQUEST_TOO_LARGE"
    );
  }

  try {
    return JSON.parse(text);
  } catch {
    throwError(
      "Invalid JSON request.",
      400,
      "INVALID_JSON"
    );
  }
}


function getRequestPath(request) {
  const url = new URL(request.url);

  return url.pathname.replace(/\/+$/, "") || "/";
}


function getRequestMethod(request) {
  return request.method.toUpperCase();
}


function getBearerToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(
    /^Bearer\s+(.+)$/i
  );

  if (!match) {
    throwError(
      "Authentication required.",
      401,
      "AUTH_REQUIRED"
    );
  }

  return match[1].trim();
}


/* =========================================================
   VALIDATION UTILITIES
   ========================================================= */

function requireString(
  value,
  field,
  maxLength = 200
) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > maxLength
  ) {
    throwError(
      `Invalid ${field}.`,
      400,
      "INVALID_FIELD"
    );
  }

  return value.trim();
}


function requirePositiveAmount(value, field = "amount") {
  const amount = Number(value);

  if (
    !Number.isSafeInteger(amount) ||
    amount <= 0
  ) {
    throwError(
      `Invalid ${field}.`,
      400,
      "INVALID_AMOUNT"
    );
  }

  return amount;
}


function normalizeEmail(email) {
  return String(email || "")
    .trim()
    .toLowerCase();
}


function normalizePhone(phone) {
  return String(phone || "")
    .replace(/[^\d+]/g, "")
    .trim();
}


function safeNumber(value) {
  const number = Number(value);

  return Number.isFinite(number) ? number : 0;
}


function createId(prefix = "GT") {
  return (
    prefix +
    "_" +
    crypto.randomUUID().replace(/-/g, "")
  );
}


function timestamp() {
  return new Date().toISOString();
}


/* =========================================================
   BASE64URL UTILITIES
   ========================================================= */

function decodeBase64Url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded =
    normalized +
    "=".repeat((4 - normalized.length % 4) % 4);

  return Uint8Array.from(
    atob(padded),
    character => character.charCodeAt(0)
  );
}


function decodeJWTPart(value) {
  const bytes = decodeBase64Url(value);

  return JSON.parse(
    new TextDecoder().decode(bytes)
  );
}


/* =========================================================
   FIREBASE PUBLIC SIGNING KEYS
   ========================================================= */

async function getFirebasePublicKeys() {
  const now = Date.now();

  if (
    firebaseJwkCache.keys &&
    firebaseJwkCache.expiresAt > now
  ) {
    return firebaseJwkCache.keys;
  }

  const response = await fetch(
    CONFIG.FIREBASE_JWK_URL,
    {
      headers: {
        "Accept": "application/json"
      }
    }
  );

  if (!response.ok) {
    throwError(
      "Unable to retrieve Firebase signing keys.",
      503,
      "FIREBASE_KEY_SERVICE_UNAVAILABLE"
    );
  }

  const data = await response.json();

  if (!Array.isArray(data.keys)) {
    throwError(
      "Invalid Firebase signing-key response.",
      503,
      "INVALID_FIREBASE_KEYS"
    );
  }

  firebaseJwkCache = {
    keys: data.keys,
    expiresAt: now + 60 * 60 * 1000
  };

  return data.keys;
}


/* =========================================================
   FIREBASE TOKEN VERIFICATION
   ========================================================= */

async function verifyFirebaseToken(token) {
  if (
    typeof token !== "string" ||
    token.split(".").length !== 3
  ) {
    throwError(
      "Invalid authentication token.",
      401,
      "INVALID_TOKEN"
    );
  }

  let header;
  let payload;

  try {
    const parts = token.split(".");

    header = decodeJWTPart(parts[0]);
    payload = decodeJWTPart(parts[1]);

  } catch {
    throwError(
      "Invalid authentication token.",
      401,
      "INVALID_TOKEN"
    );
  }

  if (header.alg !== "RS256") {
    throwError(
      "Unsupported token algorithm.",
      401,
      "INVALID_TOKEN_ALGORITHM"
    );
  }

  if (header.typ && header.typ !== "JWT") {
    throwError(
      "Invalid token type.",
      401,
      "INVALID_TOKEN_TYPE"
    );
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    !payload.exp ||
    payload.exp <= now - CONFIG.TOKEN_CLOCK_TOLERANCE
  ) {
    throwError(
      "Authentication token has expired.",
      401,
      "TOKEN_EXPIRED"
    );
  }

  if (
    !payload.iat ||
    payload.iat > now + CONFIG.TOKEN_CLOCK_TOLERANCE
  ) {
    throwError(
      "Invalid token issue time.",
      401,
      "INVALID_TOKEN_TIME"
    );
  }

  if (
    !payload.auth_time ||
    payload.auth_time > now + CONFIG.TOKEN_CLOCK_TOLERANCE
  ) {
    throwError(
      "Invalid authentication time.",
      401,
      "INVALID_AUTH_TIME"
    );
  }

  if (
    payload.aud !== CONFIG.PROJECT_ID
  ) {
    throwError(
      "Invalid Firebase project.",
      401,
      "INVALID_TOKEN_AUDIENCE"
    );
  }

  if (
    payload.iss !==
    `https://securetoken.google.com/${CONFIG.PROJECT_ID}`
  ) {
    throwError(
      "Invalid token issuer.",
      401,
      "INVALID_TOKEN_ISSUER"
    );
  }

  if (
    typeof payload.sub !== "string" ||
    !payload.sub ||
    payload.sub.length > 128
  ) {
    throwError(
      "Invalid user identity.",
      401,
      "INVALID_USER_ID"
    );
  }

  if (typeof payload.email !== "string") {
    throwError(
      "Firebase account email is missing.",
      401,
      "MISSING_EMAIL"
    );
  }

  const keys = await getFirebasePublicKeys();

  const jwk = keys.find(
    key => key.kid === header.kid
  );

  if (!jwk) {
    firebaseJwkCache.expiresAt = 0;

    throwError(
      "Unknown Firebase signing key.",
      401,
      "UNKNOWN_SIGNING_KEY"
    );
  }

  let publicKey;

  try {
    publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256"
      },
      false,
      ["verify"]
    );

  } catch {
    throwError(
      "Unable to verify Firebase signing key.",
      401,
      "SIGNING_KEY_ERROR"
    );
  }

  const parts = token.split(".");

  const signedData = new TextEncoder().encode(
    `${parts[0]}.${parts[1]}`
  );

  const signature = decodeBase64Url(parts[2]);

  let validSignature = false;

  try {
    validSignature = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      signature,
      signedData
    );

  } catch {
    validSignature = false;
  }

  if (!validSignature) {
    throwError(
      "Firebase token signature is invalid.",
      401,
      "INVALID_SIGNATURE"
    );
  }

  return {
    uid: payload.sub,

    email: normalizeEmail(payload.email),

    emailVerified: payload.email_verified === true,

    name: payload.name || "",

    picture: payload.picture || "",

    authTime: payload.auth_time,

    issuedAt: payload.iat,

    expiresAt: payload.exp
  };
}


/* =========================================================
   AUTHENTICATION MIDDLEWARE
   ========================================================= */

async function requireAuthentication(request) {
  const token = getBearerToken(request);

  return await verifyFirebaseToken(token);
}


async function requireAdmin(request) {
  const user = await requireAuthentication(request);

  if (
    normalizeEmail(user.email) !==
    normalizeEmail(CONFIG.ADMIN_EMAIL)
  ) {
    throwError(
      "Administrator access denied.",
      403,
      "ADMIN_ACCESS_DENIED"
    );
  }

  return user;
}


/* =========================================================
   END OF PART 1/10
   NEXT: FIREBASE SERVICE ACCOUNT AND FIRESTORE
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 2/10
   SERVICE ACCOUNT, GOOGLE AUTHENTICATION AND FIRESTORE
   ========================================================= */


/* =========================================================
   BASE64 ENCODING
   ========================================================= */

function encodeBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}


function encodeBase64UrlJSON(value) {
  const bytes = new TextEncoder().encode(
    JSON.stringify(value)
  );

  return encodeBase64Url(bytes);
}


/* =========================================================
   SERVICE ACCOUNT CONFIGURATION
   ========================================================= */

function getServiceAccount(env) {
  const raw = env.FIREBASE_SERVICE_ACCOUNT;

  if (!raw) {
    throwError(
      "Firebase service account secret is missing.",
      500,
      "MISSING_SERVICE_ACCOUNT"
    );
  }

  let account;

  try {
    account = typeof raw === "string"
      ? JSON.parse(raw)
      : raw;
  } catch {
    throwError(
      "Firebase service account JSON is invalid.",
      500,
      "INVALID_SERVICE_ACCOUNT"
    );
  }

  if (
    !account.client_email ||
    !account.private_key ||
    !account.project_id
  ) {
    throwError(
      "Firebase service account is incomplete.",
      500,
      "INCOMPLETE_SERVICE_ACCOUNT"
    );
  }

  if (account.project_id !== CONFIG.PROJECT_ID) {
    throwError(
      "Service account belongs to another Firebase project.",
      500,
      "WRONG_SERVICE_ACCOUNT_PROJECT"
    );
  }

  return account;
}


/* =========================================================
   PEM PRIVATE KEY IMPORT
   ========================================================= */

function pemToArrayBuffer(pem) {
  const base64 = String(pem)
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(base64);

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}


async function importServiceAccountKey(privateKey) {
  try {
    const keyData = pemToArrayBuffer(privateKey);

    return await crypto.subtle.importKey(
      "pkcs8",
      keyData,
      {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256"
      },
      false,
      ["sign"]
    );

  } catch {
    throwError(
      "Unable to import Firebase private key.",
      500,
      "PRIVATE_KEY_IMPORT_FAILED"
    );
  }
}


/* =========================================================
   GOOGLE SERVICE ACCOUNT JWT
   ========================================================= */

async function createGoogleAssertion(account) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: account.client_email,

    scope:
      "https://www.googleapis.com/auth/datastore",

    aud: CONFIG.TOKEN_URL,

    iat: now,

    exp: now + 3600
  };

  const unsignedToken =
    encodeBase64UrlJSON(header) +
    "." +
    encodeBase64UrlJSON(payload);

  const privateKey =
    await importServiceAccountKey(account.private_key);

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsignedToken)
  );

  return (
    unsignedToken +
    "." +
    encodeBase64Url(new Uint8Array(signature))
  );
}


/* =========================================================
   GOOGLE ACCESS TOKEN
   ========================================================= */

async function getGoogleAccessToken(env) {
  const now = Date.now();

  if (
    googleAccessTokenCache.token &&
    googleAccessTokenCache.expiresAt > now + 60000
  ) {
    return googleAccessTokenCache.token;
  }

  const account = getServiceAccount(env);

  const assertion =
    await createGoogleAssertion(account);

  const form = new URLSearchParams();

  form.set(
    "grant_type",
    "urn:ietf:params:oauth:grant-type:jwt-bearer"
  );

  form.set("assertion", assertion);

  const response = await fetch(
    CONFIG.TOKEN_URL,
    {
      method: "POST",

      headers: {
        "Content-Type":
          "application/x-www-form-urlencoded"
      },

      body: form.toString()
    }
  );

  const result = await response.json();

  if (
    !response.ok ||
    !result.access_token
  ) {
    throwError(
      "Google authentication failed.",
      502,
      "GOOGLE_AUTHENTICATION_FAILED"
    );
  }

  googleAccessTokenCache = {
    token: result.access_token,

    expiresAt:
      now +
      Math.max(
        60,
        Number(result.expires_in || 3600)
      ) * 1000
  };

  return result.access_token;
}


/* =========================================================
   FIRESTORE URL HELPERS
   ========================================================= */

function firestoreCollectionURL(collection) {
  if (
    typeof collection !== "string" ||
    !/^[a-zA-Z0-9_-]+$/.test(collection)
  ) {
    throwError(
      "Invalid Firestore collection.",
      400,
      "INVALID_COLLECTION"
    );
  }

  return (
    CONFIG.FIRESTORE_BASE +
    "/" +
    collection
  );
}


function firestoreDocumentURL(collection, documentId) {
  if (
    typeof documentId !== "string" ||
    !documentId ||
    documentId.includes("/")
  ) {
    throwError(
      "Invalid Firestore document ID.",
      400,
      "INVALID_DOCUMENT_ID"
    );
  }

  return (
    firestoreCollectionURL(collection) +
    "/" +
    encodeURIComponent(documentId)
  );
}


/* =========================================================
   FIRESTORE REQUEST
   ========================================================= */

async function firestoreRequest(
  env,
  method,
  path,
  body = null,
  extraHeaders = {}
) {
  const accessToken =
    await getGoogleAccessToken(env);

  const url = path.startsWith("https://")
    ? path
    : CONFIG.FIRESTORE_BASE + path;

  const headers = {
    "Authorization": `Bearer ${accessToken}`,

    "Accept": "application/json",

    ...extraHeaders
  };

  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(url, {
    method,

    headers,

    body: body === null
      ? undefined
      : JSON.stringify(body)
  });

  const text = await response.text();

  let result = {};

  if (text) {
    try {
      result = JSON.parse(text);
    } catch {
      result = {
        raw: text
      };
    }
  }

  if (!response.ok) {
    const message =
      result?.error?.message ||
      "Firestore request failed.";

    const status =
      response.status === 404
        ? 404
        : response.status === 409
          ? 409
          : response.status === 412
            ? 409
            : response.status >= 500
              ? 502
              : 400;

    throwError(
      message,
      status,
      "FIRESTORE_ERROR"
    );
  }

  return result;
}


/* =========================================================
   FIRESTORE VALUE ENCODING
   ========================================================= */

function encodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return {
      nullValue: null
    };
  }

  if (typeof value === "boolean") {
    return {
      booleanValue: value
    };
  }

  if (typeof value === "string") {
    return {
      stringValue: value
    };
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throwError(
        "Firestore cannot store a non-finite number.",
        400,
        "INVALID_NUMBER"
      );
    }

    if (Number.isSafeInteger(value)) {
      return {
        integerValue: String(value)
      };
    }

    return {
      doubleValue: value
    };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(encodeFirestoreValue)
      }
    };
  }

  if (value instanceof Date) {
    return {
      timestampValue: value.toISOString()
    };
  }

  if (typeof value === "object") {
    return {
      mapValue: {
        fields: encodeFirestoreFields(value)
      }
    };
  }

  throwError(
    "Unsupported Firestore value.",
    400,
    "UNSUPPORTED_FIRESTORE_VALUE"
  );
}


function encodeFirestoreFields(object) {
  const fields = {};

  for (const [key, value] of Object.entries(object)) {
    if (
      value === undefined ||
      key === "__proto__" ||
      key === "constructor" ||
      key === "prototype"
    ) {
      continue;
    }

    fields[key] = encodeFirestoreValue(value);
  }

  return fields;
}


/* =========================================================
   FIRESTORE VALUE DECODING
   ========================================================= */

function decodeFirestoreValue(value) {
  if (!value || typeof value !== "object") {
    return null;
  }

  if ("nullValue" in value) {
    return null;
  }

  if ("stringValue" in value) {
    return value.stringValue;
  }

  if ("booleanValue" in value) {
    return value.booleanValue;
  }

  if ("integerValue" in value) {
    return Number(value.integerValue);
  }

  if ("doubleValue" in value) {
    return Number(value.doubleValue);
  }

  if ("timestampValue" in value) {
    return value.timestampValue;
  }

  if ("referenceValue" in value) {
    return value.referenceValue;
  }

  if ("arrayValue" in value) {
    return (
      value.arrayValue.values || []
    ).map(decodeFirestoreValue);
  }

  if ("mapValue" in value) {
    return decodeFirestoreFields(
      value.mapValue.fields || {}
    );
  }

  return null;
}


function decodeFirestoreFields(fields = {}) {
  const result = {};

  for (const [key, value] of Object.entries(fields)) {
    result[key] = decodeFirestoreValue(value);
  }

  return result;
}


/* =========================================================
   FIRESTORE DOCUMENT CONVERSION
   ========================================================= */

function firestoreDocumentToObject(document) {
  if (!document) {
    return null;
  }

  const name = document.name || "";

  const documentId = name.split("/").pop();

  return {
    id: documentId,

    ...decodeFirestoreFields(
      document.fields || {}
    ),

    _updateTime: document.updateTime || null,

    _createTime: document.createTime || null
  };
}


/* =========================================================
   FIRESTORE DOCUMENT OPERATIONS
   ========================================================= */

async function dbGet(
  env,
  collection,
  documentId
) {
  try {
    const result = await firestoreRequest(
      env,
      "GET",
      firestoreDocumentURL(collection, documentId)
    );

    return firestoreDocumentToObject(result);

  } catch (error) {
    if (error.status === 404) {
      return null;
    }

    throw error;
  }
}


async function dbCreate(
  env,
  collection,
  documentId,
  data
) {
  const body = {
    fields: encodeFirestoreFields(data)
  };

  const path =
    firestoreDocumentURL(collection, documentId);

  return await firestoreRequest(
    env,
    "PATCH",
    path,
    body,
    {
      "If-None-Match": "*"
    }
  );
}


async function dbSet(
  env,
  collection,
  documentId,
  data
) {
  const body = {
    fields: encodeFirestoreFields(data)
  };

  return await firestoreRequest(
    env,
    "PATCH",
    firestoreDocumentURL(collection, documentId),
    body
  );
}


async function dbDelete(
  env,
  collection,
  documentId
) {
  return await firestoreRequest(
    env,
    "DELETE",
    firestoreDocumentURL(collection, documentId)
  );
}


/* =========================================================
   FIRESTORE QUERY
   ========================================================= */

async function dbQuery(
  env,
  collection,
  filters = [],
  limit = 100
) {
  const safeLimit = Math.min(
    Math.max(1, Number(limit) || 100),
    CONFIG.MAX_QUERY_RESULTS
  );

  const structuredQuery = {
    from: [
      {
        collectionId: collection
      }
    ],

    limit: safeLimit
  };

  if (filters.length === 1) {
    structuredQuery.where = {
      fieldFilter: filters[0]
    };
  }

  if (filters.length > 1) {
    structuredQuery.where = {
      compositeFilter: {
        op: "AND",

        filters: filters.map(filter => ({
          fieldFilter: filter
        }))
      }
    };
  }

  const result = await firestoreRequest(
    env,
    "POST",
    ":runQuery",
    {
      structuredQuery
    }
  );

  return (Array.isArray(result) ? result : [])
    .filter(item => item.document)
    .map(item =>
      firestoreDocumentToObject(item.document)
    );
}


/* =========================================================
   QUERY FILTER HELPERS
   ========================================================= */

function firestoreEqualFilter(field, value) {
  return {
    field: {
      fieldPath: field
    },

    op: "EQUAL",

    value: encodeFirestoreValue(value)
  };
}


function firestoreGreaterThanFilter(field, value) {
  return {
    field: {
      fieldPath: field
    },

    op: "GREATER_THAN",

    value: encodeFirestoreValue(value)
  };
}


function firestoreLessThanFilter(field, value) {
  return {
    field: {
      fieldPath: field
    },

    op: "LESS_THAN",

    value: encodeFirestoreValue(value)
  };
}


function normalizeLimit(value, fallback = 100) {
  const number = Number(value);

  if (
    !Number.isInteger(number) ||
    number <= 0
  ) {
    return fallback;
  }

  return Math.min(
    number,
    CONFIG.MAX_QUERY_RESULTS
  );
}


/* =========================================================
   END OF PART 2/10
   NEXT: MEMBER PROFILES AND ACCOUNT MANAGEMENT
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 3/10
   MEMBER PROFILES AND ACCOUNT MANAGEMENT
   ========================================================= */


/* =========================================================
   MEMBER COLLECTION
   ========================================================= */

const USER_COLLECTION = CONFIG.COLLECTIONS.USERS;


/* =========================================================
   MEMBER PROFILE RETRIEVAL
   ========================================================= */

async function getMemberProfile(env, uid) {
  if (!uid) {
    throwError(
      "Member ID is required.",
      400,
      "MISSING_MEMBER_ID"
    );
  }

  return await dbGet(
    env,
    USER_COLLECTION,
    uid
  );
}


/* =========================================================
   DEFAULT MEMBER PROFILE
   ========================================================= */

function createDefaultMemberProfile(authUser, data = {}) {
  const now = timestamp();

  const email = normalizeEmail(
    data.email || authUser.email
  );

  const name = requireString(
    data.fullName || data.name || authUser.name || email,
    "full name",
    120
  );

  const phone = normalizePhone(
    data.phone || ""
  );

  return {
    uid: authUser.uid,

    email,

    fullName: name,

    phone,

    photoURL: authUser.picture || "",

    role: "member",

    accountStatus: "pending",

    registrationStatus: "pending",

    paymentStatus: "unpaid",

    registrationFee: CONFIG.REGISTRATION_FEE,

    cashBalance: 0,

    referralBalance: 0,

    referralEarnings: 0,

    pointsBalance: 0,

    entertainmentPoints: 0,

    referralCode: "",

    referredBy: data.referralCode
      ? String(data.referralCode).trim().toUpperCase()
      : "",

    createdAt: now,

    updatedAt: now,

    lastLoginAt: now
  };
}


/* =========================================================
   MEMBER PROFILE CREATION
   ========================================================= */

async function createMemberProfile(
  env,
  authUser,
  data = {}
) {
  if (!authUser || !authUser.uid) {
    throwError(
      "Authenticated member information is missing.",
      401,
      "AUTH_REQUIRED"
    );
  }

  const existing = await getMemberProfile(
    env,
    authUser.uid
  );

  if (existing) {
    return {
      created: false,
      member: existing
    };
  }

  const profile = createDefaultMemberProfile(
    authUser,
    data
  );

  await dbSet(
    env,
    USER_COLLECTION,
    authUser.uid,
    profile
  );

  const saved = await getMemberProfile(
    env,
    authUser.uid
  );

  if (!saved) {
    throwError(
      "Member profile could not be created.",
      500,
      "PROFILE_CREATION_FAILED"
    );
  }

  return {
    created: true,
    member: saved
  };
}


/* =========================================================
   MEMBER ACCOUNT STATUS
   ========================================================= */

function isMemberSuspended(member) {
  return (
    member.accountStatus === "suspended" ||
    member.accountStatus === "blocked" ||
    member.status === "suspended" ||
    member.status === "blocked"
  );
}


function isMemberRegistrationApproved(member) {
  return (
    member.registrationStatus === "approved" &&
    member.paymentStatus === "approved"
  );
}


function isMemberActive(member) {
  return (
    member.accountStatus === "active" &&
    isMemberRegistrationApproved(member) &&
    !isMemberSuspended(member)
  );
}


/* =========================================================
   MEMBER AUTHORIZATION
   ========================================================= */

async function requireMember(request, env) {
  const authUser = await requireAuthentication(request);

  const member = await getMemberProfile(
    env,
    authUser.uid
  );

  if (!member) {
    throwError(
      "Member profile not found. Complete registration first.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (isMemberSuspended(member)) {
    throwError(
      "Your account has been suspended. Contact support.",
      403,
      "ACCOUNT_SUSPENDED"
    );
  }

  return {
    ...authUser,
    member
  };
}


async function requireActiveMember(request, env) {
  const auth = await requireMember(request, env);

  if (!isMemberActive(auth.member)) {
    throwError(
      "Your account is not active. Complete registration payment and wait for administrator approval.",
      403,
      "ACCOUNT_NOT_ACTIVE"
    );
  }

  return auth;
}


/* =========================================================
   ADMIN AUTHORIZATION WITH PROFILE
   ========================================================= */

async function requireAdminWithProfile(request, env) {
  const admin = await requireAdmin(request);

  const profile = await getMemberProfile(
    env,
    admin.uid
  );

  return {
    ...admin,
    member: profile
  };
}


/* =========================================================
   PUBLIC MEMBER DATA
   ========================================================= */

function publicMemberData(member) {
  if (!member) {
    return null;
  }

  return {
    uid: member.uid,

    email: member.email || "",

    fullName: member.fullName || member.name || "",

    phone: member.phone || "",

    photoURL: member.photoURL || "",

    role: member.role || "member",

    accountStatus: member.accountStatus || "pending",

    registrationStatus:
      member.registrationStatus || "pending",

    paymentStatus:
      member.paymentStatus || "unpaid",

    registrationFee:
      safeNumber(member.registrationFee) ||
      CONFIG.REGISTRATION_FEE,

    cashBalance: safeNumber(
      member.cashBalance ??
      member.balance ??
      member.balanceFc
    ),

    referralBalance: safeNumber(
      member.referralBalance ??
      member.referralEarnings
    ),

    pointsBalance: safeNumber(
      member.pointsBalance ??
      member.entertainmentPoints
    ),

    referralCode: member.referralCode || "",

    referredBy: member.referredBy || "",

    createdAt: member.createdAt || null,

    updatedAt: member.updatedAt || null
  };
}


/* =========================================================
   SAFE MEMBER PROFILE UPDATE
   ========================================================= */

async function updateMemberProfile(
  env,
  uid,
  updates = {}
) {
  const allowedFields = [
    "fullName",
    "phone",
    "photoURL"
  ];

  const cleanUpdates = {};

  for (const field of allowedFields) {
    if (
      Object.prototype.hasOwnProperty.call(
        updates,
        field
      )
    ) {
      if (field === "fullName") {
        cleanUpdates.fullName = requireString(
          updates.fullName,
          "full name",
          120
        );
      }

      if (field === "phone") {
        const phone = normalizePhone(updates.phone);

        if (
          phone.length < 8 ||
          phone.length > 20
        ) {
          throwError(
            "Invalid phone number.",
            400,
            "INVALID_PHONE"
          );
        }

        cleanUpdates.phone = phone;
      }

      if (field === "photoURL") {
        const photoURL = String(
          updates.photoURL || ""
        ).trim();

        if (
          photoURL &&
          !/^https:\/\//i.test(photoURL)
        ) {
          throwError(
            "Profile image must use HTTPS.",
            400,
            "INVALID_PHOTO_URL"
          );
        }

        cleanUpdates.photoURL = photoURL;
      }
    }
  }

  if (!Object.keys(cleanUpdates).length) {
    throwError(
      "No valid profile changes were provided.",
      400,
      "NO_PROFILE_CHANGES"
    );
  }

  cleanUpdates.updatedAt = timestamp();

  const existing = await getMemberProfile(
    env,
    uid
  );

  if (!existing) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  await dbUpdateFields(
    env,
    USER_COLLECTION,
    uid,
    cleanUpdates
  );

  return await getMemberProfile(
    env,
    uid
  );
}


/* =========================================================
   FIRESTORE PARTIAL UPDATE
   ========================================================= */

async function dbUpdateFields(
  env,
  collection,
  documentId,
  updates
) {
  if (
    !updates ||
    typeof updates !== "object" ||
    Array.isArray(updates)
  ) {
    throwError(
      "Invalid update data.",
      400,
      "INVALID_UPDATE_DATA"
    );
  }

  const fields = encodeFirestoreFields(updates);

  const parameters = [];

  for (const key of Object.keys(fields)) {
    parameters.push(
      "updateMask.fieldPaths=" +
      encodeURIComponent(key)
    );
  }

  const baseURL = firestoreDocumentURL(
    collection,
    documentId
  );

  const url =
    baseURL +
    "?" +
    parameters.join("&");

  return await firestoreRequest(
    env,
    "PATCH",
    url,
    {
      fields
    }
  );
}


/* =========================================================
   WALLET SUMMARY
   ========================================================= */

function getWalletSummary(member) {
  return {
    cashBalance: safeNumber(
      member.cashBalance ??
      member.balance ??
      member.balanceFc
    ),

    referralBalance: safeNumber(
      member.referralBalance ??
      member.referralEarnings
    ),

    pointsBalance: safeNumber(
      member.pointsBalance ??
      member.entertainmentPoints
    ),

    minimumWithdrawal: CONFIG.MIN_WITHDRAWAL,

    pointsAreWithdrawable: false,

    conversionEnabled: false
  };
}


/* =========================================================
   MEMBER DASHBOARD DATA
   ========================================================= */

async function getMemberDashboard(env, uid) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  return {
    member: publicMemberData(member),

    wallet: getWalletSummary(member),

    settings: {
      registrationFee: CONFIG.REGISTRATION_FEE,

      minimumWithdrawal: CONFIG.MIN_WITHDRAWAL,

      taskReward: CONFIG.TASK_REWARD,

      maximumDailyTasks: CONFIG.MAX_DAILY_TASKS,

      referralCommissions:
        CONFIG.REFERRAL_COMMISSIONS
    },

    account: {
      isActive: isMemberActive(member),

      isSuspended: isMemberSuspended(member),

      registrationApproved:
        isMemberRegistrationApproved(member)
    }
  };
}


/* =========================================================
   MEMBER LAST LOGIN
   ========================================================= */

async function updateMemberLastLogin(env, uid) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    return false;
  }

  await dbUpdateFields(
    env,
    USER_COLLECTION,
    uid,
    {
      lastLoginAt: timestamp()
    }
  );

  return true;
}


/* =========================================================
   END OF PART 3/10
   NEXT: REGISTRATION PAYMENTS AND APPROVAL
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 4/10
   REGISTRATION PAYMENTS AND DEPOSITS
   ========================================================= */


/* =========================================================
   PAYMENT VALIDATION
   ========================================================= */

function validatePaymentMethod(method) {
  const value = requireString(
    method,
    "payment method",
    50
  );

  if (
    !CONFIG.SUPPORTED_PAYMENT_METHODS.includes(value)
  ) {
    throwError(
      "Unsupported payment method.",
      400,
      "INVALID_PAYMENT_METHOD"
    );
  }

  return value;
}


function validatePaymentReference(reference) {
  const value = requireString(
    reference,
    "payment reference",
    100
  );

  if (
    !/^[a-zA-Z0-9_-]{4,100}$/.test(value)
  ) {
    throwError(
      "Invalid payment reference.",
      400,
      "INVALID_PAYMENT_REFERENCE"
    );
  }

  return value;
}


function validatePaymentPhone(phone) {
  const value = normalizePhone(phone);

  if (
    value.length < 8 ||
    value.length > 20
  ) {
    throwError(
      "Invalid payment phone number.",
      400,
      "INVALID_PAYMENT_PHONE"
    );
  }

  return value;
}


/* =========================================================
   DUPLICATE PAYMENT REFERENCE CHECK
   ========================================================= */

async function findPaymentReference(
  env,
  reference
) {
  const collections = [
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    CONFIG.COLLECTIONS.DEPOSITS
  ];

  const normalized = String(reference)
    .trim()
    .toLowerCase();

  for (const collection of collections) {
    const results = await dbQuery(
      env,
      collection,
      [
        firestoreEqualFilter(
          "reference",
          reference
        )
      ],
      10
    );

    const match = results.find(item =>
      String(item.reference || "")
        .trim()
        .toLowerCase() === normalized
    );

    if (match) {
      return match;
    }
  }

  return null;
}


/* =========================================================
   CREATE TRANSACTION RECORD
   ========================================================= */

async function createTransactionRecord(
  env,
  data
) {
  const transactionId = createId("TX");

  const record = {
    id: transactionId,

    uid: data.uid,

    type: data.type,

    amount: requirePositiveAmount(data.amount),

    status: data.status || "pending",

    description: data.description || "",

    reference: data.reference || "",

    createdAt: timestamp(),

    updatedAt: timestamp()
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    transactionId,
    record
  );

  return record;
}


/* =========================================================
   REGISTRATION PAYMENT SUBMISSION
   ========================================================= */

async function submitRegistrationPayment(
  env,
  auth,
  data
) {
  const member = await getMemberProfile(
    env,
    auth.uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (isMemberSuspended(member)) {
    throwError(
      "Your account is suspended.",
      403,
      "ACCOUNT_SUSPENDED"
    );
  }

  if (
    member.paymentStatus === "approved" &&
    member.registrationStatus === "approved"
  ) {
    throwError(
      "Your registration payment has already been approved.",
      409,
      "REGISTRATION_ALREADY_APPROVED"
    );
  }

  const method = validatePaymentMethod(
    data.method
  );

  const reference = validatePaymentReference(
    data.reference
  );

  const phone = validatePaymentPhone(
    data.phone
  );

  const duplicate = await findPaymentReference(
    env,
    reference
  );

  if (duplicate) {
    throwError(
      "This payment reference has already been submitted.",
      409,
      "DUPLICATE_PAYMENT_REFERENCE"
    );
  }

  const existing = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    [
      firestoreEqualFilter(
        "uid",
        auth.uid
      ),

      firestoreEqualFilter(
        "status",
        "pending"
      )
    ],
    20
  );

  if (existing.length) {
    throwError(
      "You already have a registration payment awaiting review.",
      409,
      "REGISTRATION_PAYMENT_PENDING"
    );
  }

  const paymentId = createId("REG");

  const now = timestamp();

  const payment = {
    id: paymentId,

    uid: auth.uid,

    email: auth.email,

    fullName:
      member.fullName ||
      member.name ||
      auth.email,

    amount: CONFIG.REGISTRATION_FEE,

    currency: "FC",

    method,

    phone,

    reference,

    status: "pending",

    createdAt: now,

    updatedAt: now,

    reviewedAt: null,

    reviewedBy: null,

    rejectionReason: ""
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    payment
  );

  await createTransactionRecord(
    env,
    {
      uid: auth.uid,

      type: "registration_payment",

      amount: CONFIG.REGISTRATION_FEE,

      status: "pending",

      reference,

      description: "Registration fee submission"
    }
  );

  return {
    message:
      "Registration payment submitted successfully. Await administrator review.",

    payment: {
      id: paymentId,

      amount: payment.amount,

      currency: payment.currency,

      method: payment.method,

      reference: payment.reference,

      status: payment.status,

      createdAt: payment.createdAt
    }
  };
}


/* =========================================================
   REGISTRATION PAYMENT HISTORY
   ========================================================= */

async function getRegistrationPaymentHistory(
  env,
  uid
) {
  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    [
      firestoreEqualFilter(
        "uid",
        uid
      )
    ],
    100
  );

  return records
    .sort((a, b) =>
      String(b.createdAt || "")
        .localeCompare(String(a.createdAt || ""))
    )
    .map(payment => ({
      id: payment.id,

      amount: safeNumber(payment.amount),

      currency: payment.currency || "FC",

      method: payment.method || "",

      reference: payment.reference || "",

      status: payment.status || "pending",

      createdAt: payment.createdAt || null,

      reviewedAt: payment.reviewedAt || null,

      rejectionReason:
        payment.rejectionReason || ""
    }));
}


/* =========================================================
   REGULAR DEPOSIT SUBMISSION
   ========================================================= */

async function submitDeposit(
  env,
  auth,
  data
) {
  const member = await getMemberProfile(
    env,
    auth.uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (!isMemberActive(member)) {
    throwError(
      "Your account must be active before making a deposit.",
      403,
      "ACCOUNT_NOT_ACTIVE"
    );
  }

  const amount = requirePositiveAmount(
    data.amount
  );

  const method = validatePaymentMethod(
    data.method
  );

  const reference = validatePaymentReference(
    data.reference
  );

  const phone = validatePaymentPhone(
    data.phone
  );

  const duplicate = await findPaymentReference(
    env,
    reference
  );

  if (duplicate) {
    throwError(
      "This payment reference has already been submitted.",
      409,
      "DUPLICATE_PAYMENT_REFERENCE"
    );
  }

  const pending = await dbQuery(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    [
      firestoreEqualFilter(
        "uid",
        auth.uid
      ),

      firestoreEqualFilter(
        "status",
        "pending"
      )
    ],
    100
  );

  if (
    pending.some(item =>
      String(item.reference || "")
        .toLowerCase() === reference.toLowerCase()
    )
  ) {
    throwError(
      "This deposit is already awaiting review.",
      409,
      "DEPOSIT_ALREADY_PENDING"
    );
  }

  const depositId = createId("DEP");

  const now = timestamp();

  const deposit = {
    id: depositId,

    uid: auth.uid,

    email: auth.email,

    fullName:
      member.fullName ||
      member.name ||
      auth.email,

    amount,

    currency: "FC",

    method,

    phone,

    reference,

    status: "pending",

    createdAt: now,

    updatedAt: now,

    reviewedAt: null,

    reviewedBy: null,

    rejectionReason: "",

    creditedAt: null
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    depositId,
    deposit
  );

  await createTransactionRecord(
    env,
    {
      uid: auth.uid,

      type: "deposit",

      amount,

      status: "pending",

      reference,

      description: "Wallet deposit submission"
    }
  );

  return {
    message:
      "Deposit submitted successfully. Your wallet will be credited after administrator approval.",

    deposit: {
      id: depositId,

      amount,

      currency: "FC",

      method,

      reference,

      status: "pending",

      createdAt: now
    }
  };
}


/* =========================================================
   MEMBER DEPOSIT HISTORY
   ========================================================= */

async function getDepositHistory(
  env,
  uid
) {
  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    [
      firestoreEqualFilter(
        "uid",
        uid
      )
    ],
    100
  );

  return records
    .sort((a, b) =>
      String(b.createdAt || "")
        .localeCompare(String(a.createdAt || ""))
    )
    .map(deposit => ({
      id: deposit.id,

      amount: safeNumber(deposit.amount),

      currency: deposit.currency || "FC",

      method: deposit.method || "",

      reference: deposit.reference || "",

      status: deposit.status || "pending",

      createdAt: deposit.createdAt || null,

      reviewedAt: deposit.reviewedAt || null,

      rejectionReason:
        deposit.rejectionReason || ""
    }));
}


/* =========================================================
   ADMIN REGISTRATION PAYMENT LIST
   ========================================================= */

async function getAdminRegistrationPayments(
  env,
  status = ""
) {
  const filters = [];

  if (status) {
    filters.push(
      firestoreEqualFilter(
        "status",
        status
      )
    );
  }

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    filters,
    300
  );

  return records.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );
}


/* =========================================================
   ADMIN DEPOSIT LIST
   ========================================================= */

async function getAdminDeposits(
  env,
  status = ""
) {
  const filters = [];

  if (status) {
    filters.push(
      firestoreEqualFilter(
        "status",
        status
      )
    );
  }

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    filters,
    300
  );

  return records.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );
}


/* =========================================================
   PAYMENT REVIEW VALIDATION
   ========================================================= */

function validateReviewReason(reason) {
  const value = String(reason || "").trim();

  if (value.length > 500) {
    throwError(
      "Review reason is too long.",
      400,
      "INVALID_REVIEW_REASON"
    );
  }

  return value;
}


/* =========================================================
   PAYMENT STATUS RESPONSE
   ========================================================= */

function publicPaymentRecord(payment) {
  return {
    id: payment.id,

    uid: payment.uid,

    fullName: payment.fullName || "",

    email: payment.email || "",

    amount: safeNumber(payment.amount),

    currency: payment.currency || "FC",

    method: payment.method || "",

    phone: payment.phone || "",

    reference: payment.reference || "",

    status: payment.status || "pending",

    createdAt: payment.createdAt || null,

    reviewedAt: payment.reviewedAt || null,

    reviewedBy: payment.reviewedBy || null,

    rejectionReason:
      payment.rejectionReason || ""
  };
}


/* =========================================================
   END OF PART 4/10
   NEXT: WITHDRAWALS AND WALLET PROCESSING
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 5/10
   WITHDRAWALS AND WALLET PROCESSING
   ========================================================= */


/* =========================================================
   WITHDRAWAL VALIDATION
   ========================================================= */

function validateWithdrawalAmount(value) {
  const amount = requirePositiveAmount(value);

  if (amount < CONFIG.MIN_WITHDRAWAL) {
    throwError(
      `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL} FC.`,
      400,
      "BELOW_MINIMUM_WITHDRAWAL"
    );
  }

  return amount;
}


function validateWithdrawalMethod(method) {
  return validatePaymentMethod(method);
}


function validateWithdrawalPhone(phone) {
  return validatePaymentPhone(phone);
}


/* =========================================================
   WALLET BALANCE
   ========================================================= */

function getMemberCashBalance(member) {
  return safeNumber(
    member.cashBalance ??
    member.balance ??
    member.balanceFc
  );
}


function getMemberReferralBalance(member) {
  return safeNumber(
    member.referralBalance ??
    member.referralEarnings
  );
}


function getMemberPoints(member) {
  return safeNumber(
    member.pointsBalance ??
    member.entertainmentPoints
  );
}


/* =========================================================
   WALLET VALIDATION
   ========================================================= */

function validateWalletBalance(member) {
  const balance = getMemberCashBalance(member);

  if (
    !Number.isSafeInteger(balance) ||
    balance < 0
  ) {
    throwError(
      "Invalid wallet balance. Contact support.",
      409,
      "INVALID_WALLET_BALANCE"
    );
  }

  return balance;
}


/* =========================================================
   WITHDRAWAL SUBMISSION
   ========================================================= */

async function submitWithdrawal(
  env,
  auth,
  data
) {
  const member = await getMemberProfile(
    env,
    auth.uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (!isMemberActive(member)) {
    throwError(
      "Your account must be active to request a withdrawal.",
      403,
      "ACCOUNT_NOT_ACTIVE"
    );
  }

  const amount = validateWithdrawalAmount(
    data.amount
  );

  const method = validateWithdrawalMethod(
    data.method
  );

  const phone = validateWithdrawalPhone(
    data.phone
  );

  const recipientName = requireString(
    data.recipientName || member.fullName,
    "recipient name",
    120
  );

  const balance = validateWalletBalance(member);

  if (balance < amount) {
    throwError(
      "Insufficient wallet balance.",
      400,
      "INSUFFICIENT_BALANCE"
    );
  }

  const pending = await dbQuery(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    [
      firestoreEqualFilter(
        "uid",
        auth.uid
      ),

      firestoreEqualFilter(
        "status",
        "pending"
      )
    ],
    100
  );

  if (pending.length > 0) {
    throwError(
      "You already have a withdrawal awaiting review.",
      409,
      "WITHDRAWAL_ALREADY_PENDING"
    );
  }

  const withdrawalId = createId("WDR");

  const now = timestamp();

  const withdrawal = {
    id: withdrawalId,

    uid: auth.uid,

    email: auth.email,

    fullName:
      member.fullName ||
      member.name ||
      auth.email,

    recipientName,

    amount,

    currency: "FC",

    method,

    phone,

    status: "pending",

    createdAt: now,

    updatedAt: now,

    reviewedAt: null,

    reviewedBy: null,

    paidAt: null,

    paidBy: null,

    transferReference: "",

    rejectionReason: ""
  };

  /*
   * NOTE:
   * The actual wallet reservation must be committed
   * atomically with creation of this withdrawal.
   * The atomic financial operation is implemented
   * in Part 10 and used by the final API routes.
   */

  const reserved = await reserveWithdrawalFunds(
    env,
    auth.uid,
    withdrawal
  );

  return {
    message:
      "Withdrawal request submitted successfully.",

    withdrawal: publicWithdrawalRecord(
      reserved
    ),

    wallet: {
      cashBalance: getMemberCashBalance(
        await getMemberProfile(env, auth.uid)
      )
    }
  };
}


/* =========================================================
   WITHDRAWAL FUND RESERVATION
   ========================================================= */

async function reserveWithdrawalFunds(
  env,
  uid,
  withdrawal
) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  const balance = validateWalletBalance(member);

  if (balance < withdrawal.amount) {
    throwError(
      "Insufficient wallet balance.",
      400,
      "INSUFFICIENT_BALANCE"
    );
  }

  const existing = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawal.id
  );

  if (existing) {
    throwError(
      "Withdrawal already exists.",
      409,
      "DUPLICATE_WITHDRAWAL"
    );
  }

  const updatedBalance =
    balance - withdrawal.amount;

  /*
   * This is a preliminary reservation implementation.
   * Production deployment must use the atomic
   * transaction commit in Part 10.
   */

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      cashBalance: updatedBalance,

      updatedAt: timestamp()
    }
  );

  try {
    await dbCreate(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      withdrawal.id,
      withdrawal
    );

  } catch (error) {
    /*
     * Attempt to restore the reserved amount if
     * withdrawal creation fails.
     *
     * A production-safe implementation must use
     * an atomic Firestore commit instead.
     */

    const latest = await getMemberProfile(
      env,
      uid
    );

    if (
      latest &&
      getMemberCashBalance(latest) === updatedBalance
    ) {
      await dbUpdateFields(
        env,
        CONFIG.COLLECTIONS.USERS,
        uid,
        {
          cashBalance: balance,

          updatedAt: timestamp()
        }
      );
    }

    throw error;
  }

  return withdrawal;
}


/* =========================================================
   PUBLIC WITHDRAWAL RECORD
   ========================================================= */

function publicWithdrawalRecord(withdrawal) {
  return {
    id: withdrawal.id,

    uid: withdrawal.uid,

    amount: safeNumber(withdrawal.amount),

    currency: withdrawal.currency || "FC",

    method: withdrawal.method || "",

    phone: withdrawal.phone || "",

    recipientName:
      withdrawal.recipientName || "",

    status: withdrawal.status || "pending",

    createdAt: withdrawal.createdAt || null,

    updatedAt: withdrawal.updatedAt || null,

    reviewedAt: withdrawal.reviewedAt || null,

    paidAt: withdrawal.paidAt || null,

    transferReference:
      withdrawal.transferReference || "",

    rejectionReason:
      withdrawal.rejectionReason || ""
  };
}


/* =========================================================
   MEMBER WITHDRAWAL HISTORY
   ========================================================= */

async function getWithdrawalHistory(
  env,
  uid
) {
  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    [
      firestoreEqualFilter(
        "uid",
        uid
      )
    ],
    100
  );

  return records
    .sort((a, b) =>
      String(b.createdAt || "")
        .localeCompare(String(a.createdAt || ""))
    )
    .map(publicWithdrawalRecord);
}


/* =========================================================
   ADMIN WITHDRAWAL LIST
   ========================================================= */

async function getAdminWithdrawals(
  env,
  status = ""
) {
  const filters = [];

  if (status) {
    filters.push(
      firestoreEqualFilter(
        "status",
        status
      )
    );
  }

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    filters,
    300
  );

  return records.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );
}


/* =========================================================
   WITHDRAWAL REVIEW VALIDATION
   ========================================================= */

function validateWithdrawalReason(reason) {
  const value = String(reason || "").trim();

  if (value.length > 500) {
    throwError(
      "Withdrawal review reason is too long.",
      400,
      "INVALID_WITHDRAWAL_REASON"
    );
  }

  return value;
}


/* =========================================================
   WITHDRAWAL STATUS CHECK
   ========================================================= */

function assertWithdrawalPending(withdrawal) {
  if (!withdrawal) {
    throwError(
      "Withdrawal not found.",
      404,
      "WITHDRAWAL_NOT_FOUND"
    );
  }

  if (withdrawal.status !== "pending") {
    throwError(
      "This withdrawal has already been reviewed.",
      409,
      "WITHDRAWAL_ALREADY_REVIEWED"
    );
  }
}


/* =========================================================
   WITHDRAWAL APPROVAL
   ========================================================= */

async function approveWithdrawal(
  env,
  admin,
  withdrawalId
) {
  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  assertWithdrawalPending(withdrawal);

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      status: "approved",

      reviewedAt: timestamp(),

      reviewedBy: admin.uid,

      updatedAt: timestamp()
    }
  );

  const updated = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  return publicWithdrawalRecord(updated);
}


/* =========================================================
   WITHDRAWAL REJECTION AND REFUND
   ========================================================= */

async function rejectWithdrawal(
  env,
  admin,
  withdrawalId,
  reason
) {
  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  if (!withdrawal) {
    throwError(
      "Withdrawal not found.",
      404,
      "WITHDRAWAL_NOT_FOUND"
    );
  }

  if (withdrawal.status !== "pending") {
    throwError(
      "Only pending withdrawals can be rejected.",
      409,
      "WITHDRAWAL_ALREADY_REVIEWED"
    );
  }

  const rejectionReason =
    validateWithdrawalReason(reason);

  const member = await getMemberProfile(
    env,
    withdrawal.uid
  );

  if (!member) {
    throwError(
      "Withdrawal member no longer exists.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  const restoredBalance =
    validateWalletBalance(member) +
    safeNumber(withdrawal.amount);

  if (!Number.isSafeInteger(restoredBalance)) {
    throwError(
      "Refund amount exceeds the safe balance limit.",
      409,
      "INVALID_REFUND_AMOUNT"
    );
  }

  /*
   * Refund and status change must be atomic.
   * Part 10 provides the atomic financial commit
   * used by the final router.
   */

  await refundRejectedWithdrawal(
    env,
    admin,
    withdrawal,
    restoredBalance,
    rejectionReason
  );

  const updated = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  return publicWithdrawalRecord(updated);
}


/* =========================================================
   WITHDRAWAL REFUND
   ========================================================= */

async function refundRejectedWithdrawal(
  env,
  admin,
  withdrawal,
  restoredBalance,
  reason
) {
  const member = await getMemberProfile(
    env,
    withdrawal.uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (withdrawal.status !== "pending") {
    throwError(
      "Withdrawal is no longer pending.",
      409,
      "WITHDRAWAL_ALREADY_REVIEWED"
    );
  }

  /*
   * Part 10 will replace this operation with
   * a single atomic Firestore transaction.
   */

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    withdrawal.uid,
    {
      cashBalance: restoredBalance,

      updatedAt: timestamp()
    }
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawal.id,
    {
      status: "rejected",

      rejectionReason: reason,

      reviewedAt: timestamp(),

      reviewedBy: admin.uid,

      updatedAt: timestamp()
    }
  );

  await createTransactionRecord(
    env,
    {
      uid: withdrawal.uid,

      type: "withdrawal_refund",

      amount: withdrawal.amount,

      status: "completed",

      description:
        "Refund of rejected withdrawal"
    }
  );

  return true;
}


/* =========================================================
   MARK WITHDRAWAL AS PAID
   ========================================================= */

async function markWithdrawalPaid(
  env,
  admin,
  withdrawalId,
  transferReference
) {
  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  if (!withdrawal) {
    throwError(
      "Withdrawal not found.",
      404,
      "WITHDRAWAL_NOT_FOUND"
    );
  }

  if (withdrawal.status !== "approved") {
    throwError(
      "Only approved withdrawals can be marked as paid.",
      409,
      "WITHDRAWAL_NOT_APPROVED"
    );
  }

  const reference = validatePaymentReference(
    transferReference
  );

  const now = timestamp();

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      status: "paid",

      transferReference: reference,

      paidAt: now,

      paidBy: admin.uid,

      updatedAt: now
    }
  );

  await createTransactionRecord(
    env,
    {
      uid: withdrawal.uid,

      type: "withdrawal_paid",

      amount: withdrawal.amount,

      status: "completed",

      reference,

      description:
        "Withdrawal transfer confirmed by administrator"
    }
  );

  const updated = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  return publicWithdrawalRecord(updated);
}


/* =========================================================
   MEMBER FINANCIAL SUMMARY
   ========================================================= */

async function getMemberFinancialSummary(
  env,
  uid
) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  const [
    deposits,
    withdrawals,
    transactions
  ] = await Promise.all([
    dbQuery(
      env,
      CONFIG.COLLECTIONS.DEPOSITS,
      [
        firestoreEqualFilter("uid", uid)
      ],
      200
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      [
        firestoreEqualFilter("uid", uid)
      ],
      200
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      [
        firestoreEqualFilter("uid", uid)
      ],
      300
    )
  ]);

  return {
    wallet: getWalletSummary(member),

    deposits: {
      total: deposits.length,

      pending: deposits.filter(
        item => item.status === "pending"
      ).length,

      approved: deposits.filter(
        item => item.status === "approved"
      ).length,

      rejected: deposits.filter(
        item => item.status === "rejected"
      ).length
    },

    withdrawals: {
      total: withdrawals.length,

      pending: withdrawals.filter(
        item => item.status === "pending"
      ).length,

      approved: withdrawals.filter(
        item => item.status === "approved"
      ).length,

      paid: withdrawals.filter(
        item => item.status === "paid"
      ).length,

      rejected: withdrawals.filter(
        item => item.status === "rejected"
      ).length
    },

    transactionCount: transactions.length
  };
}


/* =========================================================
   END OF PART 5/10
   NEXT: REFERRAL SYSTEM AND COMMISSIONS
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 6/10
   REFERRAL SYSTEM AND COMMISSIONS
   ========================================================= */


/* =========================================================
   REFERRAL CODE GENERATION
   ========================================================= */

function generateReferralCode() {
  const characters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  const random = new Uint8Array(12);

  crypto.getRandomValues(random);

  let code = "GT";

  for (let i = 0; i < 10; i++) {
    code += characters[
      random[i] % characters.length
    ];
  }

  return code;
}


/* =========================================================
   REFERRAL CODE VALIDATION
   ========================================================= */

function validateReferralCode(code) {
  const value = String(code || "")
    .trim()
    .toUpperCase();

  if (!/^GT[A-Z0-9]{10}$/.test(value)) {
    throwError(
      "Invalid referral code.",
      400,
      "INVALID_REFERRAL_CODE"
    );
  }

  return value;
}


/* =========================================================
   REFERRAL CODE LOOKUP
   ========================================================= */

async function getReferralCodeRecord(
  env,
  code
) {
  const normalized = validateReferralCode(code);

  return await dbGet(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    normalized
  );
}


/* =========================================================
   CREATE MEMBER REFERRAL CODE
   ========================================================= */

async function createMemberReferralCode(
  env,
  uid
) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (member.referralCode) {
    return member.referralCode;
  }

  for (let attempt = 0; attempt < 10; attempt++) {
    const code = generateReferralCode();

    const existing = await dbGet(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      code
    );

    if (existing) {
      continue;
    }

    const record = {
      code,

      uid,

      createdAt: timestamp(),

      status: "active"
    };

    try {
      await dbCreate(
        env,
        CONFIG.COLLECTIONS.REFERRAL_CODES,
        code,
        record
      );

      await dbUpdateFields(
        env,
        CONFIG.COLLECTIONS.USERS,
        uid,
        {
          referralCode: code,

          updatedAt: timestamp()
        }
      );

      return code;

    } catch (error) {
      if (error.status === 409) {
        continue;
      }

      throw error;
    }
  }

  throwError(
    "Unable to generate a unique referral code.",
    500,
    "REFERRAL_CODE_GENERATION_FAILED"
  );
}


/* =========================================================
   REFERRAL CODE OWNER
   ========================================================= */

async function getReferralCodeOwner(
  env,
  code
) {
  const record = await getReferralCodeRecord(
    env,
    code
  );

  if (!record || record.status !== "active") {
    throwError(
      "Referral code does not exist or is inactive.",
      404,
      "REFERRAL_CODE_NOT_FOUND"
    );
  }

  const member = await getMemberProfile(
    env,
    record.uid
  );

  if (!member || !isMemberActive(member)) {
    throwError(
      "Referral account is not active.",
      400,
      "REFERRER_NOT_ACTIVE"
    );
  }

  return member;
}


/* =========================================================
   REFERRAL REGISTRATION
   ========================================================= */

async function registerMemberReferral(
  env,
  newMemberUid,
  referralCode
) {
  if (!referralCode) {
    return {
      assigned: false,
      message: "No referral code provided."
    };
  }

  const normalizedCode = validateReferralCode(
    referralCode
  );

  const newMember = await getMemberProfile(
    env,
    newMemberUid
  );

  if (!newMember) {
    throwError(
      "New member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (newMember.referredBy) {
    throwError(
      "A referral sponsor has already been assigned.",
      409,
      "REFERRER_ALREADY_ASSIGNED"
    );
  }

  const referrer = await getReferralCodeOwner(
    env,
    normalizedCode
  );

  if (referrer.uid === newMemberUid) {
    throwError(
      "You cannot use your own referral code.",
      400,
      "SELF_REFERRAL_NOT_ALLOWED"
    );
  }

  const existingReferral = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    [
      firestoreEqualFilter(
        "referredUid",
        newMemberUid
      )
    ],
    10
  );

  if (existingReferral.length) {
    throwError(
      "This member already has a referral record.",
      409,
      "REFERRAL_ALREADY_EXISTS"
    );
  }

  const referralId = createId("REF");

  const referral = {
    id: referralId,

    referrerUid: referrer.uid,

    referredUid: newMemberUid,

    referralCode: normalizedCode,

    level: 1,

    status: "registered",

    commissionProcessed: false,

    createdAt: timestamp(),

    updatedAt: timestamp()
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    referralId,
    referral
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    newMemberUid,
    {
      referredBy: normalizedCode,

      referrerUid: referrer.uid,

      updatedAt: timestamp()
    }
  );

  return {
    assigned: true,

    referralId,

    referrerUid: referrer.uid,

    referralCode: normalizedCode
  };
}


/* =========================================================
   REFERRAL CHAIN
   ========================================================= */

async function getReferralChain(
  env,
  memberUid
) {
  const chain = [];

  const visited = new Set([memberUid]);

  let current = await getMemberProfile(
    env,
    memberUid
  );

  for (let level = 1; level <= 3; level++) {
    if (!current || !current.referredBy) {
      break;
    }

    const code = current.referredBy;

    const codeRecord = await dbGet(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      code
    );

    if (!codeRecord || !codeRecord.uid) {
      break;
    }

    const sponsorUid = codeRecord.uid;

    if (visited.has(sponsorUid)) {
      throwError(
        "Referral cycle detected.",
        409,
        "REFERRAL_CYCLE_DETECTED"
      );
    }

    visited.add(sponsorUid);

    const sponsor = await getMemberProfile(
      env,
      sponsorUid
    );

    if (!sponsor) {
      break;
    }

    chain.push({
      uid: sponsor.uid,

      level,

      referralCode: sponsor.referralCode || "",

      accountStatus:
        sponsor.accountStatus || "pending"
    });

    current = sponsor;
  }

  return chain;
}


/* =========================================================
   REFERRAL COMMISSION ID
   ========================================================= */

function createReferralCommissionId(
  referredUid,
  sponsorUid,
  level
) {
  return [
    "RC",
    referredUid,
    sponsorUid,
    level
  ].join("_");
}


/* =========================================================
   COMMISSION RECORD
   ========================================================= */

function buildReferralCommission(
  referredUid,
  sponsorUid,
  level
) {
  const amount =
    CONFIG.REFERRAL_COMMISSIONS[level];

  if (!amount) {
    throwError(
      "Invalid referral commission level.",
      400,
      "INVALID_COMMISSION_LEVEL"
    );
  }

  const id = createReferralCommissionId(
    referredUid,
    sponsorUid,
    level
  );

  return {
    id,

    referredUid,

    sponsorUid,

    level,

    amount,

    currency: "FC",

    status: "pending",

    createdAt: timestamp(),

    creditedAt: null
  };
}


/* =========================================================
   REFERRAL COMMISSION PROCESSING
   ========================================================= */

async function processReferralCommissions(
  env,
  referredUid
) {
  const referred = await getMemberProfile(
    env,
    referredUid
  );

  if (!referred) {
    throwError(
      "Referred member not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  if (!isMemberActive(referred)) {
    throwError(
      "Referral commissions require an active referred member.",
      400,
      "REFERRED_MEMBER_NOT_ACTIVE"
    );
  }

  const chain = await getReferralChain(
    env,
    referredUid
  );

  const results = [];

  for (const sponsor of chain) {
    const level = sponsor.level;

    if (!CONFIG.REFERRAL_COMMISSIONS[level]) {
      continue;
    }

    const commissionId =
      createReferralCommissionId(
        referredUid,
        sponsor.uid,
        level
      );

    const existing = await dbGet(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      commissionId
    );

    if (existing) {
      results.push({
        level,

        sponsorUid: sponsor.uid,

        status: "already_processed"
      });

      continue;
    }

    const sponsorMember = await getMemberProfile(
      env,
      sponsor.uid
    );

    if (
      !sponsorMember ||
      !isMemberActive(sponsorMember)
    ) {
      results.push({
        level,

        sponsorUid: sponsor.uid,

        status: "sponsor_not_active"
      });

      continue;
    }

    const commission = buildReferralCommission(
      referredUid,
      sponsor.uid,
      level
    );

    /*
     * Commission creation and wallet credit
     * must be one atomic Firestore operation.
     * The atomic commit is implemented in Part 10.
     */

    await creditReferralCommission(
      env,
      commission
    );

    results.push({
      level,

      sponsorUid: sponsor.uid,

      amount: commission.amount,

      status: "credited"
    });
  }

  return results;
}


/* =========================================================
   CREDIT REFERRAL COMMISSION
   ========================================================= */

async function creditReferralCommission(
  env,
  commission
) {
  const existing = await dbGet(
    env,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    commission.id
  );

  if (existing) {
    return {
      credited: false,
      reason: "already_processed"
    };
  }

  const sponsor = await getMemberProfile(
    env,
    commission.sponsorUid
  );

  if (!sponsor || !isMemberActive(sponsor)) {
    throwError(
      "Referral sponsor is not active.",
      400,
      "SPONSOR_NOT_ACTIVE"
    );
  }

  const newReferralBalance =
    getMemberReferralBalance(sponsor) +
    commission.amount;

  if (!Number.isSafeInteger(newReferralBalance)) {
    throwError(
      "Referral balance exceeds safe limits.",
      409,
      "INVALID_REFERRAL_BALANCE"
    );
  }

  const record = {
    ...commission,

    status: "credited",

    creditedAt: timestamp()
  };

  /*
   * Part 10 must replace this multi-step write
   * with an atomic commit to prevent duplicate credits.
   */

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    commission.id,
    record
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    commission.sponsorUid,
    {
      referralBalance: newReferralBalance,

      referralEarnings: newReferralBalance,

      updatedAt: timestamp()
    }
  );

  await createTransactionRecord(
    env,
    {
      uid: commission.sponsorUid,

      type: "referral_commission",

      amount: commission.amount,

      status: "completed",

      description:
        `Level ${commission.level} referral commission`
    }
  );

  return {
    credited: true,

    amount: commission.amount,

    level: commission.level
  };
}


/* =========================================================
   MEMBER REFERRAL SUMMARY
   ========================================================= */

async function getMemberReferralSummary(
  env,
  uid
) {
  const member = await getMemberProfile(
    env,
    uid
  );

  if (!member) {
    throwError(
      "Member profile not found.",
      404,
      "MEMBER_NOT_FOUND"
    );
  }

  const code = member.referralCode ||
    await createMemberReferralCode(env, uid);

  const referrals = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    [
      firestoreEqualFilter(
        "referrerUid",
        uid
      )
    ],
    300
  );

  const commissions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    [
      firestoreEqualFilter(
        "sponsorUid",
        uid
      )
    ],
    300
  );

  const levelCounts = {
    1: 0,
    2: 0,
    3: 0
  };

  for (const referral of referrals) {
    const level = Number(referral.level);

    if (levelCounts[level] !== undefined) {
      levelCounts[level]++;
    }
  }

  const totalEarned = commissions
    .filter(item => item.status === "credited")
    .reduce(
      (sum, item) => sum + safeNumber(item.amount),
      0
    );

  return {
    referralCode: code,

    referralLink:
      "https://gaelpro1.github.io/gael-tech-new/register.html?ref=" +
      encodeURIComponent(code),

    commissions: {
      level1: CONFIG.REFERRAL_COMMISSIONS[1],

      level2: CONFIG.REFERRAL_COMMISSIONS[2],

      level3: CONFIG.REFERRAL_COMMISSIONS[3]
    },

    referralCounts: levelCounts,

    totalReferrals: referrals.length,

    totalEarned,

    referralBalance:
      getMemberReferralBalance(member),

    referrals: referrals.map(item => ({
      id: item.id,

      referredUid: item.referredUid,

      level: item.level,

      status: item.status,

      createdAt: item.createdAt
    })),

    commissionHistory: commissions.map(item => ({
      id: item.id,

      referredUid: item.referredUid,

      level: item.level,

      amount: item.amount,

      status: item.status,

      creditedAt: item.creditedAt
    }))
  };
}


/* =========================================================
   ADMIN REFERRAL OVERVIEW
   ========================================================= */

async function getAdminReferrals(env) {
  const [
    referrals,
    commissions
  ] = await Promise.all([
    dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      [],
      500
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      [],
      500
    )
  ]);

  const credited = commissions.filter(
    item => item.status === "credited"
  );

  const totalCommission = credited.reduce(
    (sum, item) =>
      sum + safeNumber(item.amount),
    0
  );

  return {
    totalReferrals: referrals.length,

    totalCommissions: commissions.length,

    creditedCommissions: credited.length,

    totalCommissionPaid: totalCommission,

    referrals: referrals.sort((a, b) =>
      String(b.createdAt || "")
        .localeCompare(String(a.createdAt || ""))
    ),

    commissions: commissions.sort((a, b) =>
      String(b.createdAt || "")
        .localeCompare(String(a.createdAt || ""))
    )
  };
}


/* =========================================================
   END OF PART 6/10
   NEXT: TASKS AND ENTERTAINMENT POINTS
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 7/10
   TASK MANAGEMENT AND ENTERTAINMENT POINTS
   ========================================================= */

const TASK_COLLECTION = CONFIG.COLLECTIONS.tasks;
const TASK_SUBMISSION_COLLECTION = CONFIG.COLLECTIONS.taskSubmissions;

/* ---------------------------------------------------------
   TASK VALIDATION
   --------------------------------------------------------- */

function validateTaskTitle(value) {
  return requireString(value, "Task title", 120);
}

function validateTaskDescription(value) {
  return requireString(value, "Task description", 3000);
}

function validateTaskType(value) {
  const allowed = [
    "daily",
    "video",
    "social",
    "survey",
    "other"
  ];

  const type = String(value || "").toLowerCase();

  if (!allowed.includes(type)) {
    throwError(400, "Invalid task type.");
  }

  return type;
}

function validateTaskReward(value) {
  const reward = Number(value);

  if (!Number.isFinite(reward) || reward !== CONFIG.TASK_REWARD) {
    throwError(
      400,
      `Task reward must be exactly ${CONFIG.TASK_REWARD} entertainment points.`
    );
  }

  return reward;
}

function validateTaskStatus(value) {
  const allowed = ["active", "inactive"];

  const status = String(value || "").toLowerCase();

  if (!allowed.includes(status)) {
    throwError(400, "Invalid task status.");
  }

  return status;
}

/* ---------------------------------------------------------
   TASK PUBLIC DATA
   --------------------------------------------------------- */

function publicTaskData(task) {
  return {
    id: task.id,
    title: task.title || "",
    description: task.description || "",
    type: task.type || "other",
    rewardPoints: Number(task.rewardPoints || CONFIG.TASK_REWARD),
    status: task.status || "inactive",
    instructions: task.instructions || "",
    targetUrl: task.targetUrl || "",
    dailyLimit: Number(task.dailyLimit || CONFIG.MAX_DAILY_TASKS),
    createdAt: task.createdAt || null,
    updatedAt: task.updatedAt || null
  };
}

function publicTaskSubmissionData(submission) {
  return {
    id: submission.id,
    taskId: submission.taskId,
    taskTitle: submission.taskTitle || "",
    taskType: submission.taskType || "other",
    status: submission.status || "pending",
    rewardPoints: Number(submission.rewardPoints || CONFIG.TASK_REWARD),
    submittedAt: submission.submittedAt || null,
    reviewedAt: submission.reviewedAt || null,
    reviewReason: submission.reviewReason || "",
    proofText: submission.proofText || "",
    proofUrl: submission.proofUrl || ""
  };
}

/* ---------------------------------------------------------
   CREATE TASK — ADMIN
   --------------------------------------------------------- */

async function createTask(env, admin, input) {
  const title = validateTaskTitle(input.title);
  const description = validateTaskDescription(input.description);
  const type = validateTaskType(input.type);
  const rewardPoints = validateTaskReward(
    input.rewardPoints === undefined
      ? CONFIG.TASK_REWARD
      : input.rewardPoints
  );

  const status = validateTaskStatus(
    input.status || "active"
  );

  const taskId = createId("task");

  const now = timestamp();

  const task = {
    id: taskId,
    title,
    description,
    type,
    rewardPoints,
    status,
    instructions: String(input.instructions || "").slice(0, 3000),
    targetUrl: String(input.targetUrl || "").slice(0, 1000),
    dailyLimit: CONFIG.MAX_DAILY_TASKS,
    createdBy: admin.uid,
    createdAt: now,
    updatedAt: now
  };

  await dbCreate(env, TASK_COLLECTION, taskId, task);

  await writeAdminLog(env, admin, {
    action: "TASK_CREATED",
    targetId: taskId,
    details: {
      title,
      type,
      rewardPoints,
      status
    }
  });

  return publicTaskData(task);
}

/* ---------------------------------------------------------
   UPDATE TASK — ADMIN
   --------------------------------------------------------- */

async function updateTask(env, admin, taskId, input) {
  const existing = await dbGet(env, TASK_COLLECTION, taskId);

  if (!existing) {
    throwError(404, "Task not found.");
  }

  const updates = {
    updatedAt: timestamp()
  };

  if (input.title !== undefined) {
    updates.title = validateTaskTitle(input.title);
  }

  if (input.description !== undefined) {
    updates.description = validateTaskDescription(input.description);
  }

  if (input.type !== undefined) {
    updates.type = validateTaskType(input.type);
  }

  if (input.status !== undefined) {
    updates.status = validateTaskStatus(input.status);
  }

  if (input.rewardPoints !== undefined) {
    updates.rewardPoints = validateTaskReward(input.rewardPoints);
  }

  if (input.instructions !== undefined) {
    updates.instructions = String(input.instructions).slice(0, 3000);
  }

  if (input.targetUrl !== undefined) {
    updates.targetUrl = String(input.targetUrl).slice(0, 1000);
  }

  await dbUpdateFields(env, TASK_COLLECTION, taskId, updates);

  await writeAdminLog(env, admin, {
    action: "TASK_UPDATED",
    targetId: taskId,
    details: updates
  });

  return publicTaskData({
    ...existing,
    ...updates,
    id: taskId
  });
}

/* ---------------------------------------------------------
   GET ACTIVE TASKS — MEMBER
   --------------------------------------------------------- */

async function getMemberTasks(env, member) {
  const tasks = await dbQuery(
    env,
    TASK_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("status", "active")
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  const submissions = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid)
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  const today = new Date().toISOString().slice(0, 10);

  const todayApproved = submissions.filter(item => {
    return (
      item.status === "approved" &&
      String(item.approvedDate || "") === today
    );
  }).length;

  const todayPending = submissions.filter(item => {
    return (
      item.status === "pending" &&
      String(item.submittedDate || "") === today
    );
  }).length;

  return {
    tasks: tasks.map(publicTaskData),
    dailyLimit: CONFIG.MAX_DAILY_TASKS,
    approvedToday: todayApproved,
    pendingToday: todayPending,
    remainingApprovals: Math.max(
      0,
      CONFIG.MAX_DAILY_TASKS - todayApproved
    )
  };
}

/* ---------------------------------------------------------
   SUBMIT TASK — MEMBER
   --------------------------------------------------------- */

async function submitTask(env, member, input) {
  const taskId = requireString(input.taskId, "Task ID", 150);

  const task = await dbGet(env, TASK_COLLECTION, taskId);

  if (!task || task.status !== "active") {
    throwError(404, "This task is not available.");
  }

  const proofText = String(input.proofText || "").trim().slice(0, 3000);
  const proofUrl = String(input.proofUrl || "").trim().slice(0, 1000);

  if (!proofText && !proofUrl) {
    throwError(400, "Please provide task proof.");
  }

  if (
    proofUrl &&
    !/^https:\/\/\S+$/i.test(proofUrl)
  ) {
    throwError(400, "The proof URL must use HTTPS.");
  }

  const today = new Date().toISOString().slice(0, 10);

  const existing = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid),
        firestoreEqualFilter("taskId", taskId),
        firestoreEqualFilter("submittedDate", today)
      ],
      limit: 10
    }
  );

  if (existing.some(item => item.status === "pending")) {
    throwError(
      409,
      "You already have a pending submission for this task today."
    );
  }

  if (existing.some(item => item.status === "approved")) {
    throwError(
      409,
      "You have already completed this task today."
    );
  }

  const submissionId = createId("submission");
  const now = timestamp();

  const submission = {
    id: submissionId,
    userId: member.uid,
    taskId,
    taskTitle: task.title || "",
    taskType: task.type || "other",
    rewardPoints: CONFIG.TASK_REWARD,
    status: "pending",
    proofText,
    proofUrl,
    submittedDate: today,
    submittedAt: now,
    reviewedAt: null,
    reviewedBy: null,
    reviewReason: "",
    approvedDate: null,
    pointsCredited: false
  };

  await dbCreate(
    env,
    TASK_SUBMISSION_COLLECTION,
    submissionId,
    submission
  );

  return publicTaskSubmissionData(submission);
}

/* ---------------------------------------------------------
   MEMBER TASK HISTORY
   --------------------------------------------------------- */

async function getMemberTaskHistory(env, member) {
  const submissions = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid)
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  submissions.sort((a, b) => {
    return String(b.submittedAt || "")
      .localeCompare(String(a.submittedAt || ""));
  });

  return submissions.map(publicTaskSubmissionData);
}

/* ---------------------------------------------------------
   ADMIN TASK LIST
   --------------------------------------------------------- */

async function getAdminTasks(env) {
  const tasks = await dbQuery(
    env,
    TASK_COLLECTION,
    {
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  tasks.sort((a, b) => {
    return String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""));
  });

  return tasks.map(publicTaskData);
}

/* ---------------------------------------------------------
   ADMIN TASK SUBMISSIONS
   --------------------------------------------------------- */

async function getAdminTaskSubmissions(env, status = null) {
  const filters = [];

  if (status) {
    const allowed = ["pending", "approved", "rejected"];

    if (!allowed.includes(status)) {
      throwError(400, "Invalid submission status.");
    }

    filters.push(
      firestoreEqualFilter("status", status)
    );
  }

  const submissions = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters,
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  submissions.sort((a, b) => {
    return String(b.submittedAt || "")
      .localeCompare(String(a.submittedAt || ""));
  });

  return submissions.map(publicTaskSubmissionData);
}

/* ---------------------------------------------------------
   TASK REVIEW VALIDATION
   --------------------------------------------------------- */

function validateTaskReviewDecision(value) {
  const decision = String(value || "").toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    throwError(400, "Invalid task review decision.");
  }

  return decision;
}

function validateTaskReviewReason(value) {
  return String(value || "").trim().slice(0, 1000);
}

/* ---------------------------------------------------------
   APPROVE OR REJECT TASK — ADMIN
   --------------------------------------------------------- */

async function reviewTaskSubmission(env, admin, submissionId, input) {
  const decision = validateTaskReviewDecision(input.decision);

  const reason = validateTaskReviewReason(input.reason);

  const submission = await dbGet(
    env,
    TASK_SUBMISSION_COLLECTION,
    submissionId
  );

  if (!submission) {
    throwError(404, "Task submission not found.");
  }

  if (submission.status !== "pending") {
    throwError(
      409,
      "This task submission has already been reviewed."
    );
  }

  const now = timestamp();

  if (decision === "rejected") {
    if (!reason) {
      throwError(
        400,
        "A reason is required when rejecting a task."
      );
    }

    await dbUpdateFields(
      env,
      TASK_SUBMISSION_COLLECTION,
      submissionId,
      {
        status: "rejected",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: reason
      }
    );

    await writeAdminLog(env, admin, {
      action: "TASK_SUBMISSION_REJECTED",
      targetId: submissionId,
      details: {
        userId: submission.userId,
        reason
      }
    });

    return {
      id: submissionId,
      status: "rejected",
      pointsCredited: false
    };
  }

  /*
   * IMPORTANT:
   * Approval must credit exactly 50 entertainment points.
   * Points must never be added to the cash wallet.
   * Part 10 replaces this preliminary write with an atomic
   * Firestore commit to prevent duplicate point credits.
   */

  const member = await dbGet(
    env,
    USER_COLLECTION,
    submission.userId
  );

  if (!member) {
    throwError(404, "Member account not found.");
  }

  if (submission.pointsCredited === true) {
    throwError(409, "Task points have already been credited.");
  }

  const today = new Date().toISOString().slice(0, 10);

  const approvedToday = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", submission.userId),
        firestoreEqualFilter("status", "approved"),
        firestoreEqualFilter("approvedDate", today)
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  if (approvedToday.length >= CONFIG.MAX_DAILY_TASKS) {
    throwError(
      409,
      "The member has reached the daily task approval limit."
    );
  }

  const currentPoints = safeNumber(
    member.entertainmentPoints || member.pointsBalance || 0
  );

  const newPoints = currentPoints + CONFIG.TASK_REWARD;

  await dbUpdateFields(
    env,
    USER_COLLECTION,
    submission.userId,
    {
      entertainmentPoints: newPoints,
      pointsBalance: newPoints,
      updatedAt: now
    }
  );

  await dbUpdateFields(
    env,
    TASK_SUBMISSION_COLLECTION,
    submissionId,
    {
      status: "approved",
      reviewedAt: now,
      reviewedBy: admin.uid,
      reviewReason: reason,
      approvedDate: today,
      pointsCredited: true,
      pointsCreditedAt: now
    }
  );

  await createTransactionRecord(env, {
    userId: submission.userId,
    type: "task_reward",
    amount: CONFIG.TASK_REWARD,
    currency: "POINTS",
    status: "completed",
    reference: submissionId,
    description: `Approved task: ${submission.taskTitle || submission.taskId}`,
    createdAt: now
  });

  await writeAdminLog(env, admin, {
    action: "TASK_SUBMISSION_APPROVED",
    targetId: submissionId,
    details: {
      userId: submission.userId,
      points: CONFIG.TASK_REWARD
    }
  });

  return {
    id: submissionId,
    status: "approved",
    pointsCredited: true,
    pointsAwarded: CONFIG.TASK_REWARD,
    entertainmentPointsBalance: newPoints
  };
}

/* ---------------------------------------------------------
   MEMBER TASK SUMMARY
   --------------------------------------------------------- */

async function getMemberTaskSummary(env, member) {
  const submissions = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid)
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  const today = new Date().toISOString().slice(0, 10);

  const approved = submissions.filter(item => {
    return item.status === "approved";
  });

  const pending = submissions.filter(item => {
    return item.status === "pending";
  });

  const rejected = submissions.filter(item => {
    return item.status === "rejected";
  });

  const approvedToday = approved.filter(item => {
    return item.approvedDate === today;
  }).length;

  return {
    totalSubmitted: submissions.length,
    totalApproved: approved.length,
    totalPending: pending.length,
    totalRejected: rejected.length,
    approvedToday,
    dailyLimit: CONFIG.MAX_DAILY_TASKS,
    remainingToday: Math.max(
      0,
      CONFIG.MAX_DAILY_TASKS - approvedToday
    ),
    pointsEarned: approved.reduce((total, item) => {
      return total + Number(item.rewardPoints || CONFIG.TASK_REWARD);
    }, 0),
    pointsPerApprovedTask: CONFIG.TASK_REWARD
  };
}

/* =========================================================
   END OF PART 7/10
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 8/10
   ADMIN DASHBOARD, MEMBER MANAGEMENT AND NOTIFICATIONS
   ========================================================= */

/* ---------------------------------------------------------
   ADMIN OVERVIEW
   --------------------------------------------------------- */

async function getAdminOverview(env) {
  const [
    users,
    registrationPayments,
    deposits,
    withdrawals,
    referrals,
    taskSubmissions,
    transactions
  ] = await Promise.all([
    dbQuery(env, CONFIG.COLLECTIONS.users, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.registrationPayments, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.deposits, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.withdrawals, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.referrals, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.taskSubmissions, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.transactions, { limit: CONFIG.MAX_QUERY_RESULTS })
  ]);

  const sum = (items, predicate, field = "amount") =>
    items
      .filter(predicate)
      .reduce((total, item) => total + safeNumber(item[field] || 0), 0);

  return {
    users: {
      total: users.length,
      active: users.filter(isMemberActive).length,
      suspended: users.filter(isMemberSuspended).length,
      pending: users.filter(user => !isMemberRegistrationApproved(user)).length
    },

    registrationPayments: {
      total: registrationPayments.length,
      pending: registrationPayments.filter(p => p.status === "pending").length,
      approved: registrationPayments.filter(p => p.status === "approved").length,
      rejected: registrationPayments.filter(p => p.status === "rejected").length,
      approvedAmount: sum(registrationPayments, p => p.status === "approved")
    },

    deposits: {
      total: deposits.length,
      pending: deposits.filter(p => p.status === "pending").length,
      approved: deposits.filter(p => p.status === "approved").length,
      rejected: deposits.filter(p => p.status === "rejected").length,
      approvedAmount: sum(deposits, p => p.status === "approved")
    },

    withdrawals: {
      total: withdrawals.length,
      pending: withdrawals.filter(w => w.status === "pending").length,
      approved: withdrawals.filter(w => w.status === "approved").length,
      rejected: withdrawals.filter(w => w.status === "rejected").length,
      paid: withdrawals.filter(w => w.status === "paid").length,
      requestedAmount: sum(withdrawals, w => w.status !== "rejected")
    },

    referrals: {
      total: referrals.length
    },

    tasks: {
      submissions: taskSubmissions.length,
      pending: taskSubmissions.filter(s => s.status === "pending").length,
      approved: taskSubmissions.filter(s => s.status === "approved").length,
      rejected: taskSubmissions.filter(s => s.status === "rejected").length
    },

    transactions: {
      total: transactions.length
    },

    generatedAt: timestamp()
  };
}

/* ---------------------------------------------------------
   ADMIN USER LIST
   --------------------------------------------------------- */

async function getAdminUsers(env, options = {}) {
  const users = await dbQuery(
    env,
    CONFIG.COLLECTIONS.users,
    {
      limit: normalizeLimit(options.limit || 100)
    }
  );

  const search = String(options.search || "").trim().toLowerCase();
  const status = String(options.status || "").trim().toLowerCase();

  let result = users;

  if (search) {
    result = result.filter(user => {
      return [
        user.uid,
        user.id,
        user.email,
        user.fullName,
        user.name,
        user.phone,
        user.referralCode
      ].some(value =>
        String(value || "").toLowerCase().includes(search)
      );
    });
  }

  if (status === "active") {
    result = result.filter(isMemberActive);
  } else if (status === "suspended") {
    result = result.filter(isMemberSuspended);
  } else if (status === "pending") {
    result = result.filter(user => !isMemberRegistrationApproved(user));
  }

  result.sort((a, b) =>
    String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
  );

  return result.map(publicMemberData);
}

/* ---------------------------------------------------------
   ADMIN USER DETAILS
   --------------------------------------------------------- */

async function getAdminUserDetails(env, userId) {
  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.users,
    userId
  );

  if (!user) {
    throwError(404, "Member not found.");
  }

  const [
    registrationPayments,
    deposits,
    withdrawals,
    referrals,
    transactions,
    taskSubmissions
  ] = await Promise.all([
    dbQuery(env, CONFIG.COLLECTIONS.registrationPayments, {
      filters: [firestoreEqualFilter("userId", userId)],
      limit: 100
    }),
    dbQuery(env, CONFIG.COLLECTIONS.deposits, {
      filters: [firestoreEqualFilter("userId", userId)],
      limit: 100
    }),
    dbQuery(env, CONFIG.COLLECTIONS.withdrawals, {
      filters: [firestoreEqualFilter("userId", userId)],
      limit: 100
    }),
    dbQuery(env, CONFIG.COLLECTIONS.referrals, {
      filters: [firestoreEqualFilter("referrerId", userId)],
      limit: 100
    }),
    dbQuery(env, CONFIG.COLLECTIONS.transactions, {
      filters: [firestoreEqualFilter("userId", userId)],
      limit: 100
    }),
    dbQuery(env, CONFIG.COLLECTIONS.taskSubmissions, {
      filters: [firestoreEqualFilter("userId", userId)],
      limit: 100
    })
  ]);

  return {
    member: publicMemberData(user),
    registrationPayments: registrationPayments.map(publicPaymentRecord),
    deposits: deposits.map(publicPaymentRecord),
    withdrawals: withdrawals.map(publicWithdrawalRecord),
    referrals,
    transactions,
    taskSubmissions: taskSubmissions.map(publicTaskSubmissionData)
  };
}

/* ---------------------------------------------------------
   SUSPEND MEMBER
   --------------------------------------------------------- */

async function suspendMember(env, admin, userId, input = {}) {
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  if (normalizeEmail(user.email) === CONFIG.ADMIN_EMAIL) {
    throwError(403, "The administrator account cannot be suspended.");
  }

  const reason = String(input.reason || "").trim().slice(0, 1000);

  if (!reason) {
    throwError(400, "A suspension reason is required.");
  }

  const now = timestamp();

  await dbUpdateFields(env, USER_COLLECTION, userId, {
    status: "suspended",
    accountStatus: "suspended",
    suspensionReason: reason,
    suspendedAt: now,
    suspendedBy: admin.uid,
    updatedAt: now
  });

  await createNotification(env, userId, {
    title: "Account suspended",
    message: reason,
    type: "account",
    status: "unread"
  });

  await writeAdminLog(env, admin, {
    action: "MEMBER_SUSPENDED",
    targetId: userId,
    details: { reason }
  });

  return {
    userId,
    status: "suspended"
  };
}

/* ---------------------------------------------------------
   REACTIVATE MEMBER
   --------------------------------------------------------- */

async function reactivateMember(env, admin, userId) {
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  if (!isMemberRegistrationApproved(user)) {
    throwError(
      409,
      "Registration payment and registration approval are required before activation."
    );
  }

  const now = timestamp();

  await dbUpdateFields(env, USER_COLLECTION, userId, {
    status: "active",
    accountStatus: "active",
    suspensionReason: "",
    reactivatedAt: now,
    reactivatedBy: admin.uid,
    updatedAt: now
  });

  await createNotification(env, userId, {
    title: "Account reactivated",
    message: "Your GAEL TECH account is active again.",
    type: "account",
    status: "unread"
  });

  await writeAdminLog(env, admin, {
    action: "MEMBER_REACTIVATED",
    targetId: userId,
    details: {}
  });

  return {
    userId,
    status: "active"
  };
}

/* ---------------------------------------------------------
   ADMIN ACTIVITY LOGS
   --------------------------------------------------------- */

async function writeAdminLog(env, admin, data) {
  const logId = createId("adminlog");

  const log = {
    id: logId,
    adminId: admin.uid,
    adminEmail: normalizeEmail(admin.email),
    action: String(data.action || "ADMIN_ACTION"),
    targetId: String(data.targetId || ""),
    details: data.details || {},
    createdAt: timestamp()
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.adminLogs,
    logId,
    log
  );

  return log;
}

async function getAdminActivityLogs(env, options = {}) {
  const logs = await dbQuery(
    env,
    CONFIG.COLLECTIONS.adminLogs,
    {
      limit: normalizeLimit(options.limit || 100)
    }
  );

  logs.sort((a, b) =>
    String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
  );

  return logs;
}

/* ---------------------------------------------------------
   NOTIFICATIONS
   --------------------------------------------------------- */

async function createNotification(env, userId, input) {
  const notificationId = createId("notification");

  const notification = {
    id: notificationId,
    userId,
    title: requireString(input.title, "Notification title", 150),
    message: requireString(input.message, "Notification message", 2000),
    type: String(input.type || "general").slice(0, 50),
    status: "unread",
    createdAt: timestamp(),
    readAt: null
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.notifications,
    notificationId,
    notification
  );

  return notification;
}

async function getMemberNotifications(env, member) {
  const notifications = await dbQuery(
    env,
    CONFIG.COLLECTIONS.notifications,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid)
      ],
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  notifications.sort((a, b) =>
    String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
  );

  return notifications;
}

async function markNotificationRead(env, member, notificationId) {
  const notification = await dbGet(
    env,
    CONFIG.COLLECTIONS.notifications,
    notificationId
  );

  if (!notification) {
    throwError(404, "Notification not found.");
  }

  if (notification.userId !== member.uid) {
    throwError(403, "You cannot access this notification.");
  }

  if (notification.status !== "read") {
    await dbUpdateFields(
      env,
      CONFIG.COLLECTIONS.notifications,
      notificationId,
      {
        status: "read",
        readAt: timestamp()
      }
    );
  }

  return {
    id: notificationId,
    status: "read"
  };
}

/* ---------------------------------------------------------
   ADMIN SEND NOTIFICATION
   --------------------------------------------------------- */

async function sendAdminNotification(env, admin, input) {
  const userId = requireString(input.userId, "Member ID", 150);

  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  const notification = await createNotification(env, userId, {
    title: input.title,
    message: input.message,
    type: input.type || "admin"
  });

  await writeAdminLog(env, admin, {
    action: "NOTIFICATION_SENT",
    targetId: userId,
    details: {
      notificationId: notification.id
    }
  });

  return notification;
}

/* ---------------------------------------------------------
   ADMIN BROADCAST NOTIFICATION
   --------------------------------------------------------- */

async function broadcastAdminNotification(env, admin, input) {
  const title = requireString(input.title, "Notification title", 150);
  const message = requireString(input.message, "Notification message", 2000);

  const users = await dbQuery(
    env,
    CONFIG.COLLECTIONS.users,
    {
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  const eligibleUsers = users.filter(user =>
    !isMemberSuspended(user)
  );

  const results = await Promise.all(
    eligibleUsers.map(user =>
      createNotification(env, user.uid || user.id, {
        title,
        message,
        type: "announcement"
      })
    )
  );

  await writeAdminLog(env, admin, {
    action: "NOTIFICATION_BROADCAST",
    targetId: "all-members",
    details: {
      recipients: results.length
    }
  });

  return {
    sent: results.length
  };
}

/* ---------------------------------------------------------
   ADMIN FINANCIAL SUMMARY
   --------------------------------------------------------- */

async function getAdminFinancialSummary(env) {
  const [
    deposits,
    withdrawals,
    registrationPayments,
    transactions
  ] = await Promise.all([
    dbQuery(env, CONFIG.COLLECTIONS.deposits, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.withdrawals, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.registrationPayments, { limit: CONFIG.MAX_QUERY_RESULTS }),
    dbQuery(env, CONFIG.COLLECTIONS.transactions, { limit: CONFIG.MAX_QUERY_RESULTS })
  ]);

  const total = (items, statuses) =>
    items
      .filter(item => statuses.includes(item.status))
      .reduce((sum, item) => sum + safeNumber(item.amount || 0), 0);

  return {
    registrationFeesApproved: total(
      registrationPayments,
      ["approved"]
    ),

    depositsApproved: total(
      deposits,
      ["approved"]
    ),

    withdrawalsPaid: total(
      withdrawals,
      ["paid"]
    ),

    withdrawalsPending: total(
      withdrawals,
      ["pending", "approved"]
    ),

    transactionCount: transactions.length,

    generatedAt: timestamp()
  };
}

/* =========================================================
   END OF PART 8/10
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 9/10
   PAYMENT REVIEWS, TRANSACTIONS AND ADMIN OPERATIONS
   ========================================================= */

/* ---------------------------------------------------------
   TRANSACTION HISTORY — MEMBER
   --------------------------------------------------------- */

async function getMemberTransactions(env, member, options = {}) {
  const transactions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.transactions,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid)
      ],
      limit: normalizeLimit(options.limit || 100)
    }
  );

  transactions.sort((a, b) =>
    String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
  );

  return transactions.map(transaction => ({
    id: transaction.id,
    type: transaction.type || "general",
    amount: safeNumber(transaction.amount || 0),
    currency: transaction.currency || "FC",
    status: transaction.status || "pending",
    reference: transaction.reference || "",
    description: transaction.description || "",
    createdAt: transaction.createdAt || null
  }));
}

/* ---------------------------------------------------------
   ADMIN TRANSACTION HISTORY
   --------------------------------------------------------- */

async function getAdminTransactions(env, options = {}) {
  const transactions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.transactions,
    {
      limit: normalizeLimit(options.limit || 200)
    }
  );

  transactions.sort((a, b) =>
    String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
  );

  return transactions;
}

/* ---------------------------------------------------------
   PAYMENT REVIEW HELPERS
   --------------------------------------------------------- */

function validatePaymentDecision(value) {
  const decision = String(value || "").toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    throwError(400, "Invalid payment review decision.");
  }

  return decision;
}

function validatePaymentReviewReason(value, decision) {
  const reason = String(value || "").trim().slice(0, 1000);

  if (decision === "rejected" && !reason) {
    throwError(400, "A reason is required when rejecting a payment.");
  }

  return reason;
}

async function getPaymentForReview(env, collection, paymentId) {
  const payment = await dbGet(env, collection, paymentId);

  if (!payment) {
    throwError(404, "Payment record not found.");
  }

  if (payment.status !== "pending") {
    throwError(409, "This payment has already been reviewed.");
  }

  return payment;
}

/* ---------------------------------------------------------
   REGISTRATION PAYMENT REVIEW — ADMIN
   --------------------------------------------------------- */

async function reviewRegistrationPayment(
  env,
  admin,
  paymentId,
  input
) {
  const decision = validatePaymentDecision(input.decision);
  const reason = validatePaymentReviewReason(input.reason, decision);

  const payment = await getPaymentForReview(
    env,
    CONFIG.COLLECTIONS.registrationPayments,
    paymentId
  );

  const userId = requireString(payment.userId, "Payment member ID", 150);
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member account not found.");
  }

  if (safeNumber(payment.amount) !== CONFIG.REGISTRATION_FEE) {
    throwError(400, "Invalid registration payment amount.");
  }

  const now = timestamp();

  if (decision === "rejected") {
    await dbUpdateFields(
      env,
      CONFIG.COLLECTIONS.registrationPayments,
      paymentId,
      {
        status: "rejected",
        reviewReason: reason,
        reviewedAt: now,
        reviewedBy: admin.uid
      }
    );

    await createNotification(env, userId, {
      title: "Registration payment rejected",
      message: reason,
      type: "registration"
    });

    await writeAdminLog(env, admin, {
      action: "REGISTRATION_PAYMENT_REJECTED",
      targetId: paymentId,
      details: { userId, reason }
    });

    return {
      id: paymentId,
      status: "rejected"
    };
  }

  /*
   * Preliminary approval.
   * Part 10 replaces this with an atomic Firestore commit.
   */

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.registrationPayments,
    paymentId,
    {
      status: "approved",
      reviewedAt: now,
      reviewedBy: admin.uid,
      reviewReason: ""
    }
  );

  await dbUpdateFields(
    env,
    USER_COLLECTION,
    userId,
    {
      paymentStatus: "approved",
      registrationStatus: "approved",
      registrationApprovedAt: now,
      updatedAt: now
    }
  );

  await createTransactionRecord(env, {
    userId,
    type: "registration_payment",
    amount: CONFIG.REGISTRATION_FEE,
    currency: "FC",
    status: "completed",
    reference: paymentId,
    description: "Registration fee approved",
    createdAt: now
  });

  await createNotification(env, userId, {
    title: "Registration approved",
    message: "Your registration payment has been approved. Your account can now be activated.",
    type: "registration"
  });

  await writeAdminLog(env, admin, {
    action: "REGISTRATION_PAYMENT_APPROVED",
    targetId: paymentId,
    details: { userId }
  });

  return {
    id: paymentId,
    status: "approved",
    registrationStatus: "approved"
  };
}

/* ---------------------------------------------------------
   DEPOSIT REVIEW — ADMIN
   --------------------------------------------------------- */

async function reviewDeposit(env, admin, depositId, input) {
  const decision = validatePaymentDecision(input.decision);
  const reason = validatePaymentReviewReason(input.reason, decision);

  const deposit = await getPaymentForReview(
    env,
    CONFIG.COLLECTIONS.deposits,
    depositId
  );

  const userId = requireString(deposit.userId, "Deposit member ID", 150);
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member account not found.");
  }

  const amount = requirePositiveAmount(deposit.amount);
  const now = timestamp();

  if (decision === "rejected") {
    await dbUpdateFields(
      env,
      CONFIG.COLLECTIONS.deposits,
      depositId,
      {
        status: "rejected",
        reviewReason: reason,
        reviewedAt: now,
        reviewedBy: admin.uid
      }
    );

    await createNotification(env, userId, {
      title: "Deposit rejected",
      message: reason,
      type: "deposit"
    });

    await writeAdminLog(env, admin, {
      action: "DEPOSIT_REJECTED",
      targetId: depositId,
      details: { userId, amount, reason }
    });

    return {
      id: depositId,
      status: "rejected"
    };
  }

  /*
   * Preliminary approval.
   * Part 10 replaces this with an atomic Firestore commit.
   */

  const currentBalance = safeNumber(user.cashBalance || user.balanceFc || 0);
  const newBalance = currentBalance + amount;

  await dbUpdateFields(
    env,
    USER_COLLECTION,
    userId,
    {
      cashBalance: newBalance,
      balanceFc: newBalance,
      updatedAt: now
    }
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.deposits,
    depositId,
    {
      status: "approved",
      reviewedAt: now,
      reviewedBy: admin.uid,
      reviewReason: ""
    }
  );

  await createTransactionRecord(env, {
    userId,
    type: "deposit",
    amount,
    currency: "FC",
    status: "completed",
    reference: depositId,
    description: "Deposit approved",
    createdAt: now
  });

  await createNotification(env, userId, {
    title: "Deposit approved",
    message: `${amount.toLocaleString("en-US")} FC has been credited to your wallet.`,
    type: "deposit"
  });

  await writeAdminLog(env, admin, {
    action: "DEPOSIT_APPROVED",
    targetId: depositId,
    details: { userId, amount }
  });

  return {
    id: depositId,
    status: "approved",
    creditedAmount: amount,
    cashBalance: newBalance
  };
}

/* ---------------------------------------------------------
   ADMIN PAYMENT QUEUE
   --------------------------------------------------------- */

async function getAdminPaymentQueue(env) {
  const [
    registrationPayments,
    deposits
  ] = await Promise.all([
    getAdminRegistrationPayments(env),
    getAdminDeposits(env)
  ]);

  return {
    registrationPayments: registrationPayments.map(publicPaymentRecord),
    deposits: deposits.map(publicPaymentRecord),

    pendingRegistrationPayments: registrationPayments
      .filter(item => item.status === "pending")
      .length,

    pendingDeposits: deposits
      .filter(item => item.status === "pending")
      .length
  };
}

/* ---------------------------------------------------------
   ADMIN WITHDRAWAL QUEUE
   --------------------------------------------------------- */

async function getAdminWithdrawalQueue(env) {
  const withdrawals = await getAdminWithdrawals(env);

  return {
    withdrawals: withdrawals.map(publicWithdrawalRecord),

    pending: withdrawals.filter(item =>
      item.status === "pending"
    ).length,

    approved: withdrawals.filter(item =>
      item.status === "approved"
    ).length,

    paid: withdrawals.filter(item =>
      item.status === "paid"
    ).length,

    rejected: withdrawals.filter(item =>
      item.status === "rejected"
    ).length
  };
}

/* ---------------------------------------------------------
   ADMIN REFERRAL COMMISSION OVERVIEW
   --------------------------------------------------------- */

async function getAdminReferralCommissionOverview(env) {
  const commissions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.referralCommissions,
    {
      limit: CONFIG.MAX_QUERY_RESULTS
    }
  );

  const credited = commissions.filter(item =>
    item.status === "credited"
  );

  const pending = commissions.filter(item =>
    item.status === "pending"
  );

  const totalCredited = credited.reduce(
    (sum, item) => sum + safeNumber(item.amount || 0),
    0
  );

  const totalPending = pending.reduce(
    (sum, item) => sum + safeNumber(item.amount || 0),
    0
  );

  return {
    totalCommissions: commissions.length,
    creditedCount: credited.length,
    pendingCount: pending.length,
    totalCredited,
    totalPending,
    commissions
  };
}

/* ---------------------------------------------------------
   ADMIN MEMBER STATUS
   --------------------------------------------------------- */

async function getAdminMemberStatus(env, userId) {
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  return {
    userId,
    status: user.status || user.accountStatus || "pending",
    paymentStatus: user.paymentStatus || "unpaid",
    registrationStatus: user.registrationStatus || "pending",
    suspended: isMemberSuspended(user),
    active: isMemberActive(user),
    registrationApproved: isMemberRegistrationApproved(user)
  };
}

/* ---------------------------------------------------------
   MEMBER WALLET TRANSACTION SUMMARY
   --------------------------------------------------------- */

async function getMemberWalletTransactions(env, member) {
  const transactions = await getMemberTransactions(env, member, {
    limit: 100
  });

  const cashTransactions = transactions.filter(transaction =>
    transaction.currency === "FC"
  );

  const pointsTransactions = transactions.filter(transaction =>
    transaction.currency === "POINTS"
  );

  return {
    transactions,
    cashTransactionCount: cashTransactions.length,
    pointsTransactionCount: pointsTransactions.length
  };
}

/* ---------------------------------------------------------
   MEMBER COMPLETE ACCOUNT SUMMARY
   --------------------------------------------------------- */

async function getMemberAccountSummary(env, member) {
  const [
    dashboard,
    wallet,
    taskSummary,
    referralSummary,
    notifications
  ] = await Promise.all([
    getMemberDashboard(env, member),
    getWalletSummary(env, member),
    getMemberTaskSummary(env, member),
    getMemberReferralSummary(env, member),
    getMemberNotifications(env, member)
  ]);

  return {
    dashboard,
    wallet,
    tasks: taskSummary,
    referrals: referralSummary,

    notifications: {
      total: notifications.length,
      unread: notifications.filter(item =>
        item.status !== "read"
      ).length
    }
  };
}

/* =========================================================
   END OF PART 9/10
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v11.0
   PART 10/10
   ATOMIC OPERATIONS, FINAL ROUTER AND HEALTH CHECK
   ========================================================= */

/* ---------------------------------------------------------
   ATOMIC FIRESTORE COMMIT
   --------------------------------------------------------- */

async function firestoreAtomicCommit(env, writes) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throwError(400, "No atomic operations supplied.");
  }

  const result = await firestoreRequest(
    env,
    "POST",
    ":commit",
    { writes }
  );

  return result;
}

/* ---------------------------------------------------------
   ATOMIC DOCUMENT CREATE
   --------------------------------------------------------- */

function atomicCreateWrite(collection, documentId, data) {
  const fields = encodeFirestoreFields(data);

  return {
    update: {
      name: `${CONFIG.PROJECT_ID}/documents/${collection}/${documentId}`,
      fields
    },
    currentDocument: {
      exists: false
    }
  };
}

/* ---------------------------------------------------------
   ATOMIC DOCUMENT UPDATE
   --------------------------------------------------------- */

function atomicUpdateWrite(collection, documentId, data) {
  const fields = encodeFirestoreFields(data);

  const updateMask = Object.keys(data).map(fieldPath => ({
    fieldPath
  }));

  return {
    update: {
      name: `${CONFIG.PROJECT_ID}/documents/${collection}/${documentId}`,
      fields
    },
    updateMask: {
      fieldPaths: updateMask.map(item => item.fieldPath)
    },
    currentDocument: {
      exists: true
    }
  };
}

/* ---------------------------------------------------------
   IDEMPOTENCY LOCK
   --------------------------------------------------------- */

function atomicLockWrite(lockId, details = {}) {
  return atomicCreateWrite(
    "operationLocks",
    lockId,
    {
      id: lockId,
      ...details,
      createdAt: timestamp()
    }
  );
}

/* ---------------------------------------------------------
   ATOMIC TRANSACTION RECORD
   --------------------------------------------------------- */

function atomicTransactionWrite(transaction) {
  const id = String(transaction.id || createId("transaction"));

  return {
    id,
    write: atomicCreateWrite(
      CONFIG.COLLECTIONS.transactions,
      id,
      {
        ...transaction,
        id
      }
    )
  };
}

/* ---------------------------------------------------------
   ATOMIC TASK APPROVAL
   --------------------------------------------------------- */

async function approveTaskSubmissionAtomic(env, admin, submissionId, input = {}) {
  const submission = await dbGet(
    env,
    CONFIG.COLLECTIONS.taskSubmissions,
    submissionId
  );

  if (!submission) {
    throwError(404, "Task submission not found.");
  }

  if (submission.status !== "pending") {
    throwError(409, "This submission has already been reviewed.");
  }

  const userId = submission.userId;

  const member = await dbGet(env, USER_COLLECTION, userId);

  if (!member) {
    throwError(404, "Member not found.");
  }

  const today = new Date().toISOString().slice(0, 10);
  const now = timestamp();

  const lockId = `task-approval-${submissionId}`;

  const currentPoints = safeNumber(
    member.entertainmentPoints || member.pointsBalance || 0
  );

  const newPoints = currentPoints + CONFIG.TASK_REWARD;

  const transactionId = `task-reward-${submissionId}`;

  const writes = [
    atomicLockWrite(lockId, {
      type: "task_approval",
      submissionId,
      userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.taskSubmissions,
      submissionId,
      {
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: String(input.reason || ""),
        approvedDate: today,
        pointsCredited: true,
        pointsCreditedAt: now
      }
    ),

    atomicUpdateWrite(
      USER_COLLECTION,
      userId,
      {
        entertainmentPoints: newPoints,
        pointsBalance: newPoints,
        updatedAt: now
      }
    ),

    atomicCreateWrite(
      CONFIG.COLLECTIONS.transactions,
      transactionId,
      {
        id: transactionId,
        userId,
        type: "task_reward",
        amount: CONFIG.TASK_REWARD,
        currency: "POINTS",
        status: "completed",
        reference: submissionId,
        description: `Approved task: ${submission.taskTitle || submission.taskId}`,
        createdAt: now
      }
    )
  ];

  await firestoreAtomicCommit(env, writes);

  await createNotification(env, userId, {
    title: "Task approved",
    message: `${CONFIG.TASK_REWARD} entertainment points have been added to your account.`,
    type: "task"
  });

  await writeAdminLog(env, admin, {
    action: "TASK_SUBMISSION_APPROVED",
    targetId: submissionId,
    details: {
      userId,
      points: CONFIG.TASK_REWARD
    }
  });

  return {
    id: submissionId,
    status: "approved",
    pointsCredited: true,
    pointsAwarded: CONFIG.TASK_REWARD,
    entertainmentPointsBalance: newPoints
  };
}

/* ---------------------------------------------------------
   ATOMIC DEPOSIT APPROVAL
   --------------------------------------------------------- */

async function approveDepositAtomic(env, admin, depositId) {
  const deposit = await dbGet(
    env,
    CONFIG.COLLECTIONS.deposits,
    depositId
  );

  if (!deposit) {
    throwError(404, "Deposit not found.");
  }

  if (deposit.status !== "pending") {
    throwError(409, "Deposit has already been reviewed.");
  }

  const userId = deposit.userId;
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  const amount = requirePositiveAmount(deposit.amount);
  const now = timestamp();

  const balance = safeNumber(user.cashBalance || user.balanceFc || 0);
  const newBalance = balance + amount;

  const transactionId = `deposit-${depositId}`;

  const writes = [
    atomicLockWrite(`deposit-approval-${depositId}`, {
      type: "deposit_approval",
      depositId,
      userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.deposits,
      depositId,
      {
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: ""
      }
    ),

    atomicUpdateWrite(
      USER_COLLECTION,
      userId,
      {
        cashBalance: newBalance,
        balanceFc: newBalance,
        updatedAt: now
      }
    ),

    atomicCreateWrite(
      CONFIG.COLLECTIONS.transactions,
      transactionId,
      {
        id: transactionId,
        userId,
        type: "deposit",
        amount,
        currency: "FC",
        status: "completed",
        reference: depositId,
        description: "Deposit approved",
        createdAt: now
      }
    )
  ];

  await firestoreAtomicCommit(env, writes);

  await createNotification(env, userId, {
    title: "Deposit approved",
    message: `${amount.toLocaleString("en-US")} FC has been credited to your wallet.`,
    type: "deposit"
  });

  await writeAdminLog(env, admin, {
    action: "DEPOSIT_APPROVED",
    targetId: depositId,
    details: { userId, amount }
  });

  return {
    id: depositId,
    status: "approved",
    creditedAmount: amount,
    cashBalance: newBalance
  };
}

/* ---------------------------------------------------------
   ATOMIC REGISTRATION PAYMENT APPROVAL
   --------------------------------------------------------- */

async function approveRegistrationPaymentAtomic(env, admin, paymentId) {
  const payment = await dbGet(
    env,
    CONFIG.COLLECTIONS.registrationPayments,
    paymentId
  );

  if (!payment) {
    throwError(404, "Registration payment not found.");
  }

  if (payment.status !== "pending") {
    throwError(409, "Registration payment already reviewed.");
  }

  if (safeNumber(payment.amount) !== CONFIG.REGISTRATION_FEE) {
    throwError(400, "Invalid registration fee.");
  }

  const userId = payment.userId;
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  const now = timestamp();

  const writes = [
    atomicLockWrite(`registration-approval-${paymentId}`, {
      type: "registration_approval",
      paymentId,
      userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.registrationPayments,
      paymentId,
      {
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: ""
      }
    ),

    atomicUpdateWrite(
      USER_COLLECTION,
      userId,
      {
        paymentStatus: "approved",
        registrationStatus: "approved",
        registrationApprovedAt: now,
        updatedAt: now
      }
    )
  ];

  await firestoreAtomicCommit(env, writes);

  await createNotification(env, userId, {
    title: "Registration approved",
    message: "Your registration payment has been approved.",
    type: "registration"
  });

  await writeAdminLog(env, admin, {
    action: "REGISTRATION_PAYMENT_APPROVED",
    targetId: paymentId,
    details: { userId }
  });

  return {
    id: paymentId,
    status: "approved",
    registrationStatus: "approved"
  };
}

/* ---------------------------------------------------------
   ATOMIC WITHDRAWAL REJECTION AND REFUND
   --------------------------------------------------------- */

async function rejectWithdrawalAtomic(env, admin, withdrawalId, reason) {
  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.withdrawals,
    withdrawalId
  );

  if (!withdrawal) {
    throwError(404, "Withdrawal not found.");
  }

  if (withdrawal.status !== "pending" && withdrawal.status !== "approved") {
    throwError(409, "Withdrawal cannot be rejected in its current state.");
  }

  const userId = withdrawal.userId;
  const user = await dbGet(env, USER_COLLECTION, userId);

  if (!user) {
    throwError(404, "Member not found.");
  }

  const amount = requirePositiveAmount(withdrawal.amount);
  const now = timestamp();

  const currentBalance = safeNumber(
    user.cashBalance || user.balanceFc || 0
  );

  const newBalance = currentBalance + amount;

  const writes = [
    atomicLockWrite(`withdrawal-rejection-${withdrawalId}`, {
      type: "withdrawal_rejection",
      withdrawalId,
      userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.withdrawals,
      withdrawalId,
      {
        status: "rejected",
        reviewReason: reason,
        reviewedAt: now,
        reviewedBy: admin.uid,
        refundedAt: now
      }
    ),

    atomicUpdateWrite(
      USER_COLLECTION,
      userId,
      {
        cashBalance: newBalance,
        balanceFc: newBalance,
        updatedAt: now
      }
    ),

    atomicCreateWrite(
      CONFIG.COLLECTIONS.transactions,
      `withdrawal-refund-${withdrawalId}`,
      {
        id: `withdrawal-refund-${withdrawalId}`,
        userId,
        type: "withdrawal_refund",
        amount,
        currency: "FC",
        status: "completed",
        reference: withdrawalId,
        description: "Rejected withdrawal refunded",
        createdAt: now
      }
    )
  ];

  await firestoreAtomicCommit(env, writes);

  await createNotification(env, userId, {
    title: "Withdrawal rejected",
    message: `${reason} Your reserved funds have been returned to your wallet.`,
    type: "withdrawal"
  });

  await writeAdminLog(env, admin, {
    action: "WITHDRAWAL_REJECTED",
    targetId: withdrawalId,
    details: { userId, amount, reason }
  });

  return {
    id: withdrawalId,
    status: "rejected",
    refundedAmount: amount,
    cashBalance: newBalance
  };
}

/* ---------------------------------------------------------
   ATOMIC WITHDRAWAL PAID STATUS
   --------------------------------------------------------- */

async function markWithdrawalPaidAtomic(env, admin, withdrawalId, input) {
  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.withdrawals,
    withdrawalId
  );

  if (!withdrawal) {
    throwError(404, "Withdrawal not found.");
  }

  if (withdrawal.status !== "approved") {
    throwError(409, "Only approved withdrawals can be marked paid.");
  }

  const transferReference = requireString(
    input.transferReference,
    "Transfer reference",
    150
  );

  const now = timestamp();

  await firestoreAtomicCommit(env, [
    atomicLockWrite(`withdrawal-paid-${withdrawalId}`, {
      type: "withdrawal_paid",
      withdrawalId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.withdrawals,
      withdrawalId,
      {
        status: "paid",
        transferReference,
        paidAt: now,
        paidBy: admin.uid
      }
    ),

    atomicCreateWrite(
      CONFIG.COLLECTIONS.transactions,
      `withdrawal-paid-${withdrawalId}`,
      {
        id: `withdrawal-paid-${withdrawalId}`,
        userId: withdrawal.userId,
        type: "withdrawal_paid",
        amount: safeNumber(withdrawal.amount),
        currency: "FC",
        status: "completed",
        reference: withdrawalId,
        description: "Withdrawal marked as paid by administrator",
        transferReference,
        createdAt: now
      }
    )
  ]);

  await createNotification(env, withdrawal.userId, {
    title: "Withdrawal marked as paid",
    message: "Your withdrawal has been marked as paid. Please contact support if you have not received the transfer.",
    type: "withdrawal"
  });

  await writeAdminLog(env, admin, {
    action: "WITHDRAWAL_MARKED_PAID",
    targetId: withdrawalId,
    details: { transferReference }
  });

  return {
    id: withdrawalId,
    status: "paid",
    transferReference
  };
}

/* ---------------------------------------------------------
   ATOMIC TASK SUBMISSION CREATION
   --------------------------------------------------------- */

async function submitTaskAtomic(env, member, input) {
  const taskId = requireString(input.taskId, "Task ID", 150);

  const task = await dbGet(env, TASK_COLLECTION, taskId);

  if (!task || task.status !== "active") {
    throwError(404, "Task is not available.");
  }

  const proofText = String(input.proofText || "").trim().slice(0, 3000);
  const proofUrl = String(input.proofUrl || "").trim().slice(0, 1000);

  if (!proofText && !proofUrl) {
    throwError(400, "Task proof is required.");
  }

  if (proofUrl && !/^https:\/\/\S+$/i.test(proofUrl)) {
    throwError(400, "Proof URL must use HTTPS.");
  }

  const today = new Date().toISOString().slice(0, 10);

  const existing = await dbQuery(
    env,
    TASK_SUBMISSION_COLLECTION,
    {
      filters: [
        firestoreEqualFilter("userId", member.uid),
        firestoreEqualFilter("taskId", taskId),
        firestoreEqualFilter("submittedDate", today)
      ],
      limit: 20
    }
  );

  if (existing.some(item =>
    item.status === "pending" || item.status === "approved"
  )) {
    throwError(409, "You have already submitted this task today.");
  }

  const submissionId = createId("submission");
  const now = timestamp();

  const submission = {
    id: submissionId,
    userId: member.uid,
    taskId,
    taskTitle: task.title || "",
    taskType: task.type || "other",
    rewardPoints: CONFIG.TASK_REWARD,
    status: "pending",
    proofText,
    proofUrl,
    submittedDate: today,
    submittedAt: now,
    reviewedAt: null,
    reviewedBy: null,
    reviewReason: "",
    approvedDate: null,
    pointsCredited: false
  };

  await firestoreAtomicCommit(env, [
    atomicCreateWrite(
      TASK_SUBMISSION_COLLECTION,
      submissionId,
      submission
    ),

    atomicLockWrite(
      `task-submission-${member.uid}-${taskId}-${today}`,
      {
        type: "task_submission",
        userId: member.uid,
        taskId,
        submittedDate: today
      }
    )
  ]);

  return publicTaskSubmissionData(submission);
}

/* ---------------------------------------------------------
   FINAL TASK REVIEW DISPATCH
   --------------------------------------------------------- */

async function reviewTaskSubmissionFinal(env, admin, submissionId, input) {
  const decision = validateTaskReviewDecision(input.decision);

  if (decision === "approved") {
    return approveTaskSubmissionAtomic(
      env,
      admin,
      submissionId,
      input
    );
  }

  const reason = validateTaskReviewReason(input.reason);

  if (!reason) {
    throwError(400, "A rejection reason is required.");
  }

  const submission = await dbGet(
    env,
    TASK_SUBMISSION_COLLECTION,
    submissionId
  );

  if (!submission || submission.status !== "pending") {
    throwError(409, "Submission not found or already reviewed.");
  }

  const now = timestamp();

  await firestoreAtomicCommit(env, [
    atomicLockWrite(`task-rejection-${submissionId}`, {
      type: "task_rejection",
      submissionId
    }),

    atomicUpdateWrite(
      TASK_SUBMISSION_COLLECTION,
      submissionId,
      {
        status: "rejected",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: reason
      }
    )
  ]);

  await createNotification(env, submission.userId, {
    title: "Task rejected",
    message: reason,
    type: "task"
  });

  await writeAdminLog(env, admin, {
    action: "TASK_SUBMISSION_REJECTED",
    targetId: submissionId,
    details: { reason }
  });

  return {
    id: submissionId,
    status: "rejected",
    pointsCredited: false
  };
}

/* ---------------------------------------------------------
   FINAL PAYMENT REVIEW DISPATCH
   --------------------------------------------------------- */

async function reviewRegistrationPaymentFinal(env, admin, paymentId, input) {
  const decision = validatePaymentDecision(input.decision);

  if (decision === "approved") {
    return approveRegistrationPaymentAtomic(
      env,
      admin,
      paymentId
    );
  }

  const reason = validatePaymentReviewReason(input.reason, decision);

  const payment = await getPaymentForReview(
    env,
    CONFIG.COLLECTIONS.registrationPayments,
    paymentId
  );

  const now = timestamp();

  await firestoreAtomicCommit(env, [
    atomicLockWrite(`registration-rejection-${paymentId}`, {
      type: "registration_rejection",
      paymentId,
      userId: payment.userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.registrationPayments,
      paymentId,
      {
        status: "rejected",
        reviewReason: reason,
        reviewedAt: now,
        reviewedBy: admin.uid
      }
    )
  ]);

  await createNotification(env, payment.userId, {
    title: "Registration payment rejected",
    message: reason,
    type: "registration"
  });

  await writeAdminLog(env, admin, {
    action: "REGISTRATION_PAYMENT_REJECTED",
    targetId: paymentId,
    details: { reason }
  });

  return {
    id: paymentId,
    status: "rejected"
  };
}

/* ---------------------------------------------------------
   FINAL DEPOSIT REVIEW DISPATCH
   --------------------------------------------------------- */

async function reviewDepositFinal(env, admin, depositId, input) {
  const decision = validatePaymentDecision(input.decision);

  if (decision === "approved") {
    return approveDepositAtomic(env, admin, depositId);
  }

  const reason = validatePaymentReviewReason(input.reason, decision);

  const deposit = await getPaymentForReview(
    env,
    CONFIG.COLLECTIONS.deposits,
    depositId
  );

  const now = timestamp();

  await firestoreAtomicCommit(env, [
    atomicLockWrite(`deposit-rejection-${depositId}`, {
      type: "deposit_rejection",
      depositId,
      userId: deposit.userId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.deposits,
      depositId,
      {
        status: "rejected",
        reviewReason: reason,
        reviewedAt: now,
        reviewedBy: admin.uid
      }
    )
  ]);

  await createNotification(env, deposit.userId, {
    title: "Deposit rejected",
    message: reason,
    type: "deposit"
  });

  await writeAdminLog(env, admin, {
    action: "DEPOSIT_REJECTED",
    targetId: depositId,
    details    details: { reason }
  });

  return {
    id: depositId,
    status: "rejected"
  };
}

/* ---------------------------------------------------------
   FINAL WITHDRAWAL REVIEW DISPATCH
   --------------------------------------------------------- */

async function reviewWithdrawalFinal(env, admin, withdrawalId, input) {
  const decision = validatePaymentDecision(input.decision);

  if (decision === "rejected") {
    const reason = validatePaymentReviewReason(input.reason, decision);

    return rejectWithdrawalAtomic(
      env,
      admin,
      withdrawalId,
      reason
    );
  }

  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.withdrawals,
    withdrawalId
  );

  if (!withdrawal || withdrawal.status !== "pending") {
    throwError(409, "Withdrawal not found or already reviewed.");
  }

  const now = timestamp();

  await firestoreAtomicCommit(env, [
    atomicLockWrite(`withdrawal-approval-${withdrawalId}`, {
      type: "withdrawal_approval",
      withdrawalId
    }),

    atomicUpdateWrite(
      CONFIG.COLLECTIONS.withdrawals,
      withdrawalId,
      {
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        reviewReason: ""
      }
    )
  ]);

  await createNotification(env, withdrawal.userId, {
    title: "Withdrawal approved",
    message: "Your withdrawal has been approved and is awaiting manual transfer.",
    type: "withdrawal"
  });

  await writeAdminLog(env, admin, {
    action: "WITHDRAWAL_APPROVED",
    targetId: withdrawalId,
    details: { amount: withdrawal.amount }
  });

  return {
    id: withdrawalId,
    status: "approved"
  };
}

/* ---------------------------------------------------------
   FIRESTORE ERROR RESPONSE
   --------------------------------------------------------- */

function finalErrorResponse(error, request) {
  const status = error instanceof APIError
    ? error.status
    : 500;

  const message = status === 500
    ? "An internal server error occurred. Please try again later."
    : error.message;

  return errorResponse(status, message, request);
}

/* ---------------------------------------------------------
   HEALTH CHECK
   --------------------------------------------------------- */

function getHealthResponse() {
  return {
    success: true,
    service: "GAEL TECH API",
    version: "11.0",
    features: [
      "firebase-authentication",
      "member-profile",
      "member-dashboard",
      "wallet-management",
      "registration-payments",
      "deposit-submission",
      "deposit-review",
      "withdrawal-requests",
      "withdrawal-review",
      "manual-withdrawal-payment",
      "referral-system",
      "referral-commissions",
      "task-management",
      "task-submissions",
      "task-review",
      "entertainment-points",
      "daily-task-limit",
      "admin-overview",
      "admin-user-management",
      "admin-activity-logs",
      "notifications",
      "atomic-financial-operations"
    ]
  };
}

/* ---------------------------------------------------------
   MEMBER ROUTER
   --------------------------------------------------------- */

async function handleMemberRoutes(request, env, auth, path, method) {
  const member = await requireMember(env, auth);

  if (path === "/member" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(
      await getMemberAccountSummary(env, member),
      request
    );
  }

  if (path === "/member/profile" && method === "GET") {
    return successResponse(publicMemberData(member), request);
  }

  if (path === "/member/profile" && method === "PATCH") {
    await requireActiveMember(env, member);
    const input = await readJSON(request);
    return successResponse(
      await updateMemberProfile(env, member, input),
      request
    );
  }

  if (path === "/member/wallet" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(await getWalletSummary(env, member), request);
  }

  if (path === "/member/transactions" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(
      await getMemberWalletTransactions(env, member),
      request
    );
  }

  if (path === "/member/registration-payment" && method === "POST") {
    const input = await readJSON(request);
    return successResponse(
      await submitRegistrationPayment(env, member, input),
      request
    );
  }

  if (path === "/member/registration-payments" && method === "GET") {
    return successResponse(
      await getRegistrationPaymentHistory(env, member),
      request
    );
  }

  if (path === "/member/deposits" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(await getDepositHistory(env, member), request);
  }

  if (path === "/member/deposits" && method === "POST") {
    await requireActiveMember(env, member);
    const input = await readJSON(request);
    return successResponse(
      await submitDeposit(env, member, input),
      request
    );
  }

  if (path === "/member/withdrawals" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(await getWithdrawalHistory(env, member), request);
  }

  if (path === "/member/withdrawals" && method === "POST") {
    await requireActiveMember(env, member);
    const input = await readJSON(request);
    return successResponse(
      await submitWithdrawal(env, member, input),
      request
    );
  }

  if (path === "/member/referrals" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(
      await getMemberReferralSummary(env, member),
      request
    );
  }

  if (path === "/member/tasks" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(await getMemberTasks(env, member), request);
  }

  if (path === "/member/tasks/submit" && method === "POST") {
    await requireActiveMember(env, member);
    const input = await readJSON(request);
    return successResponse(
      await submitTaskAtomic(env, member, input),
      request
    );
  }

  if (path === "/member/tasks/history" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(
      await getMemberTaskHistory(env, member),
      request
    );
  }

  if (path === "/member/tasks/summary" && method === "GET") {
    await requireActiveMember(env, member);
    return successResponse(
      await getMemberTaskSummary(env, member),
      request
    );
  }

  if (path === "/member/notifications" && method === "GET") {
    return successResponse(
      await getMemberNotifications(env, member),
      request
    );
  }

  const notificationMatch = path.match(
    /^\/member\/notifications\/([^/]+)\/read$/
  );

  if (notificationMatch && method === "POST") {
    return successResponse(
      await markNotificationRead(
        env,
        member,
        decodeURIComponent(notificationMatch[1])
      ),
      request
    );
  }

  throwError(404, "Member endpoint not found.");
}

/* ---------------------------------------------------------
   ADMIN ROUTER
--------------------------------------------------------- */

async function handleAdminRoutes(env, request, auth, url) {
  const method = request.method;
  const path = url.pathname;
  const admin = await requireAdmin(env, auth);

  /* ADMIN OVERVIEW */
  if (path === "/admin/overview" && method === "GET") {
    const overview = await getAdminOverview(env);

    return successResponse({
      overview
    });
  }

  /* ADMIN USERS */
  if (path === "/admin/users" && method === "GET") {
    const users = await listAdminUsers(env, url);

    return successResponse({
      users
    });
  }

  /* ADMIN USER DETAILS */
  if (
    path.match(/^\/admin\/users\/[^/]+$/) &&
    method === "GET"
  ) {
    const uid = path.split("/")[3];

    const user = await getAdminUserDetails(env, uid);

    return successResponse({
      user
    });
  }

  /* SUSPEND USER */
  if (
    path.match(/^\/admin\/users\/[^/]+\/suspend$/) &&
    method === "POST"
  ) {
    const uid = path.split("/")[3];
    const body = await readJSON(request);

    await suspendUser(
      env,
      admin,
      uid,
      body.reason || "Suspended by administrator"
    );

    return successResponse({
      message: "User suspended successfully."
    });
  }

  /* REACTIVATE USER */
  if (
    path.match(/^\/admin\/users\/[^/]+\/reactivate$/) &&
    method === "POST"
  ) {
    const uid = path.split("/")[3];

    await reactivateUser(env, admin, uid);

    return successResponse({
      message: "User reactivated successfully."
    });
  }

  /* ADMIN REGISTRATION PAYMENTS */
  if (
    path === "/admin/registration-payments" &&
    method === "GET"
  ) {
    const payments = await getAdminRegistrationPayments(env);

    return successResponse({
      payments
    });
  }

  /* REVIEW REGISTRATION PAYMENT */
  if (
    path.match(/^\/admin\/registration-payments\/[^/]+\/review$/) &&
    method === "POST"
  ) {
    const paymentId = path.split("/")[3];
    const body = await readJSON(request);

    await reviewRegistrationPaymentFinal(
      env,
      admin,
      paymentId,
      body.status,
      body.reason || ""
    );

    return successResponse({
      message: "Registration payment reviewed successfully."
    });
  }

  /* ADMIN DEPOSITS */
  if (path === "/admin/deposits" && method === "GET") {
    const deposits = await getAdminDeposits(env);

    return successResponse({
      deposits
    });
  }

  /* REVIEW DEPOSIT */
  if (
    path.match(/^\/admin\/deposits\/[^/]+\/review$/) &&
    method === "POST"
  ) {
    const depositId = path.split("/")[3];
    const body = await readJSON(request);

    await reviewDepositFinal(
      env,
      admin,
      depositId,
      body.status,
      body.reason || ""
    );

    return successResponse({
      message: "Deposit reviewed successfully."
    });
  }

  /* ADMIN WITHDRAWALS */
  if (path === "/admin/withdrawals" && method === "GET") {
    const withdrawals = await getAdminWithdrawals(env);

    return successResponse({
      withdrawals
    });
  }

  /* REVIEW WITHDRAWAL */
  if (
    path.match(/^\/admin\/withdrawals\/[^/]+\/review$/) &&
    method === "POST"
  ) {
    const withdrawalId = path.split("/")[3];
    const body = await readJSON(request);

    await reviewWithdrawalFinal(
      env,
      admin,
      withdrawalId,
      body.status,
      body.reason || "",
      body.transferReference || ""
    );

    return successResponse({
      message: "Withdrawal reviewed successfully."
    });
  }

  /* ADMIN REFERRALS */
  if (path === "/admin/referrals" && method === "GET") {
    const referrals = await getAdminReferrals(env);

    return successResponse({
      referrals
    });
  }

  /* ADMIN TASK SUBMISSIONS */
  if (path === "/admin/task-submissions" && method === "GET") {
    const submissions = await getAdminTaskSubmissions(env);

    return successResponse({
      submissions
    });
  }

  /* REVIEW TASK SUBMISSION */
  if (
    path.match(/^\/admin\/task-submissions\/[^/]+\/review$/) &&
    method === "POST"
  ) {
    const submissionId = path.split("/")[3];
    const body = await readJSON(request);

    await reviewTaskSubmissionFinal(
      env,
      admin,
      submissionId,
      body.status,
      body.reason || ""
    );

    return successResponse({
      message: "Task submission reviewed successfully."
    });
  }

  /* ADMIN ACTIVITY LOGS */
  if (path === "/admin/activity-logs" && method === "GET") {
    const logs = await getAdminLogs(env, url);

    return successResponse({
      logs
    });
  }

  /* ADMIN NOTIFICATIONS */
  if (path === "/admin/notifications" && method === "GET") {
    const notifications = await getAdminNotifications(env);

    return successResponse({
      notifications
    });
  }

  /* CREATE ADMIN NOTIFICATION */
  if (path === "/admin/notifications" && method === "POST") {
    const body = await readJSON(request);

    const notification = await createAdminNotification(
      env,
      admin,
      body
    );

    return successResponse({
      notification,
      message: "Notification created successfully."
    });
  }

  /* BROADCAST NOTIFICATION */
  if (
    path === "/admin/notifications/broadcast" &&
    method === "POST"
  ) {
    const body = await readJSON(request);

    await broadcastAdminNotification(
      env,
      admin,
      body
    );

    return successResponse({
      message: "Notification broadcast completed."
    });
  }

  throwError(404, "Admin endpoint not found.");
}

/* ---------------------------------------------------------
   MAIN API ROUTER
--------------------------------------------------------- */

async function handleRequest(request, env) {
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return handleOptions(request);
  }

  if (url.pathname === "/health") {
    return getHealthResponse();
  }

  try {
    const origin = request.headers.get("Origin");

    if (
      origin &&
      !CONFIG.ALLOWED_ORIGINS.includes(origin)
    ) {
      throwError(403, "Origin not allowed.");
    }

    if (url.pathname === "/") {
      return successResponse({
        service: "GAEL TECH API",
        version: CONFIG.VERSION,
        status: "online"
      });
    }

    const auth = await requireAuthentication(
      request,
      env
    );

    /* MEMBER ROUTES */
    if (url.pathname.startsWith("/member")) {
      return await handleMemberRoutes(
        env,
        request,
        auth,
        url
      );
    }

    /* ADMIN ROUTES */
    if (url.pathname.startsWith("/admin")) {
      return await handleAdminRoutes(
        env,
        request,
        auth,
        url
      );
    }

    throwError(404, "API endpoint not found.");

  } catch (error) {
    return finalErrorResponse(error);
  }
}

/* ---------------------------------------------------------
   HEALTH RESPONSE
--------------------------------------------------------- */

function getHealthResponse() {
  return successResponse({
    success: true,
    service: "GAEL TECH API",
    version: CONFIG.VERSION,
    features: [
      "firebase-authentication",
      "member-profile",
      "registration-payment-submission",
      "registration-payment-review",
      "deposit-submission",
      "deposit-review",
      "withdrawal-requests",
      "withdrawal-review",
      "referral-commissions",
      "task-submissions",
      "task-review",
      "daily-task-limit",
      "points-ledger",
      "admin-overview",
      "admin-user-management",
      "admin-activity-logs",
      "admin-notifications",
      "firestore-atomic-operations"
    ]
  });
}

/* ---------------------------------------------------------
   WORKER ENTRY POINT
--------------------------------------------------------- */

const worker_default = {
  async fetch(request, env, ctx) {
    return handleRequest(request, env);
  }
};

export {
  worker_default as default
};
