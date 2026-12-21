/* =========================================================
   GAEL TECH WORKER v9.0
   PART 1/5
   CONFIGURATION, SECURITY AND CORE UTILITIES
   ========================================================= */

const CONFIG = {
  VERSION: "9.0",
  PROJECT_ID: "gael-tech",

  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGINS: [
    "https://gaelpro1.github.io"
  ],

  TASK_REWARD_POINTS: 50,
  MAX_APPROVED_TASKS_PER_DAY: 3,

  REGISTRATION_FEE_FC: 5000,
  MIN_WITHDRAWAL_FC: 10000,

  REFERRAL_COMMISSIONS: {
    1: 1500,
    2: 750,
    3: 300
  },

  PAYMENT_METHODS: [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ],

  COLLECTIONS: {
    USERS: "users",
    CAMPAIGNS: "campaigns",
    TASK_SUBMISSIONS: "taskSubmissions",
    POINTS_LEDGER: "pointsLedger",
    WITHDRAWALS: "withdrawals",
    TRANSACTIONS: "transactions",
    REGISTRATION_PAYMENTS: "registrationPayments",
    REFERRALS: "referrals",
    REFERRAL_COMMISSIONS: "referralCommissions",
    REFERRAL_CODES: "referralCodes",
    ADMIN_LOGS: "adminLogs"
  }
};

const FIRESTORE_ROOT =
  `https://firestore.googleapis.com/v1/projects/${CONFIG.PROJECT_ID}/databases/(default)/documents`;

const FIREBASE_CERT_URL =
  "https://www.googleapis.com/service_accounts/v1/metadata/x509/securetoken@system.gserviceaccount.com";

const GOOGLE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let certificateCache = null;
let certificateCacheExpiry = 0;

let serviceTokenCache = {
  token: null,
  expiry: 0
};

/* =========================================================
   1. HTTP RESPONSE HELPERS
   ========================================================= */

function jsonResponse(data, status = 200, request = null) {
  const origin = request?.headers.get("Origin") || "";

  const allowedOrigin = CONFIG.ALLOWED_ORIGINS.includes(origin)
    ? origin
    : CONFIG.ALLOWED_ORIGINS[0];

  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
      "Access-Control-Allow-Headers":
        "Authorization, Content-Type, Accept",
      "Vary": "Origin"
    }
  });
}

function success(data = {}) {
  return {
    success: true,
    ...data
  };
}

function failure(message, code = "REQUEST_FAILED") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function errorResponse(error, request) {
  const statusCodes = {
    UNAUTHENTICATED: 401,
    FORBIDDEN: 403,
    NOT_FOUND: 404,
    INVALID_INPUT: 400,
    CONFLICT: 409,
    INSUFFICIENT_FUNDS: 400,
    LIMIT_REACHED: 400
  };

  const status = statusCodes[error?.code] || 500;

  if (status === 500) {
    console.error("GAEL TECH ERROR:", error);
  }

  return jsonResponse({
    success: false,
    code: error?.code || "INTERNAL_ERROR",
    message: status === 500
      ? "An internal server error occurred. Please try again later."
      : error.message
  }, status, request);
}

/* =========================================================
   2. GENERAL UTILITIES
   ========================================================= */

function nowIso() {
  return new Date().toISOString();
}

function utcDayKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function randomId(prefix = "") {
  return prefix + crypto.randomUUID().replace(/-/g, "");
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function normalizePhone(value) {
  return String(value || "").replace(/[^\d+]/g, "");
}

function cleanString(value, maxLength = 3000) {
  return String(value ?? "").trim().slice(0, maxLength);
}

function toNumber(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function requireValue(value, message) {
  if (
    value === undefined ||
    value === null ||
    String(value).trim() === ""
  ) {
    throw failure(message, "INVALID_INPUT");
  }

  return value;
}

function assertPositiveAmount(value, label = "Amount") {
  const amount = Number(value);

  if (!Number.isFinite(amount) || amount <= 0) {
    throw failure(
      `${label} must be a valid positive number.`,
      "INVALID_INPUT"
    );
  }

  return Math.round(amount);
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    throw failure("Invalid JSON request body.", "INVALID_INPUT");
  }
}

/* =========================================================
   3. BASE64 AND JWT UTILITIES
   ========================================================= */

function base64UrlToBytes(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized +
    "=".repeat((4 - normalized.length % 4) % 4);

  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function decodeJwtPart(value) {
  return JSON.parse(
    decoder.decode(base64UrlToBytes(value))
  );
}

/* =========================================================
   4. FIREBASE CERTIFICATE MANAGEMENT
   ========================================================= */

async function getFirebaseCertificates() {
  if (
    certificateCache &&
    Date.now() < certificateCacheExpiry
  ) {
    return certificateCache;
  }

  const response = await fetch(FIREBASE_CERT_URL);

  if (!response.ok) {
    throw failure(
      "Unable to retrieve Firebase verification certificates."
    );
  }

  const certificates = await response.json();

  const cacheControl =
    response.headers.get("Cache-Control") || "";

  const maxAge = Number(
    cacheControl.match(/max-age=(\d+)/)?.[1] || 1800
  );

  certificateCache = certificates;
  certificateCacheExpiry = Date.now() + maxAge * 1000;

  return certificates;
}

/* =========================================================
   5. X509 PUBLIC KEY EXTRACTION
   ========================================================= */

function extractPublicKeyFromCertificate(certBytes) {
  let offset = 0;

  function readLength() {
    const first = certBytes[offset++];

    if (first < 128) {
      return first;
    }

    const count = first & 127;
    let length = 0;

    for (let i = 0; i < count; i++) {
      length = (length << 8) | certBytes[offset++];
    }

    return length;
  }

  function readTag() {
    const encodedStart = offset;
    const tag = certBytes[offset++];
    const length = readLength();

    const start = offset;
    const end = start + length;

    if (end > certBytes.length) {
      throw failure("Invalid Firebase certificate.");
    }

    return {
      tag,
      encodedStart,
      start,
      end
    };
  }

  const certificate = readTag();

  if (certificate.tag !== 0x30) {
    throw failure("Invalid Firebase certificate.");
  }

  const tbs = readTag();

  if (tbs.tag !== 0x30) {
    throw failure("Invalid Firebase certificate.");
  }

  offset = tbs.start;

  // Optional certificate version.
  if (certBytes[offset] === 0xa0) {
    readTag();
  }

  // Serial, signature, issuer, validity and subject.
  for (let i = 0; i < 5; i++) {
    readTag();
  }

  const publicKey = readTag();

  if (publicKey.tag !== 0x30) {
    throw failure("Invalid Firebase public key.");
  }

  return certBytes.slice(
    publicKey.encodedStart,
    publicKey.end
  );
}

/* =========================================================
   6. FIREBASE ID TOKEN VERIFICATION
   ========================================================= */

async function verifyFirebaseToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    throw failure(
      "Authentication required. Please sign in again.",
      "UNAUTHENTICATED"
    );
  }

  const token = match[1];
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw failure(
      "Invalid authentication token.",
      "UNAUTHENTICATED"
    );
  }

  let header;
  let payload;

  try {
    header = decodeJwtPart(parts[0]);
    payload = decodeJwtPart(parts[1]);
  } catch {
    throw failure(
      "Invalid authentication token.",
      "UNAUTHENTICATED"
    );
  }

  if (
    header.alg !== "RS256" ||
    !header.kid
  ) {
    throw failure(
      "Invalid authentication token.",
      "UNAUTHENTICATED"
    );
  }

  const certificates = await getFirebaseCertificates();
  const certificate = certificates[header.kid];

  if (!certificate) {
    throw failure(
      "Unrecognized authentication token.",
      "UNAUTHENTICATED"
    );
  }

  const pemContents = certificate
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s/g, "");

  const certificateBytes = Uint8Array.from(
    atob(pemContents),
    character => character.charCodeAt(0)
  );

  const publicKeyBytes =
    extractPublicKeyFromCertificate(certificateBytes);

  const publicKey = await crypto.subtle.importKey(
    "spki",
    publicKeyBytes,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signatureValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    base64UrlToBytes(parts[2]),
    encoder.encode(`${parts[0]}.${parts[1]}`)
  );

  const currentTime = Math.floor(Date.now() / 1000);

  if (!signatureValid) {
    throw failure(
      "Invalid authentication signature.",
      "UNAUTHENTICATED"
    );
  }

  if (
    payload.aud !== CONFIG.PROJECT_ID ||
    payload.iss !==
      `https://securetoken.google.com/${CONFIG.PROJECT_ID}` ||
    !payload.sub ||
    payload.sub.length > 128 ||
    !payload.exp ||
    payload.exp <= currentTime ||
    !payload.iat ||
    payload.iat > currentTime + 300
  ) {
    throw failure(
      "Expired or invalid authentication token.",
      "UNAUTHENTICATED"
    );
  }

  return {
    uid: payload.sub,
    email: normalizeEmail(payload.email),
    emailVerified: payload.email_verified === true,
    name: payload.name || "",
    phoneNumber: payload.phone_number || "",
    claims: payload
  };
}

/* =========================================================
   7. AUTHORIZATION
   ========================================================= */

function requireVerifiedEmail(user) {
  if (!user.emailVerified) {
    throw failure(
      "Please verify your Firebase email address first.",
      "FORBIDDEN"
    );
  }
}

function requireAdmin(user) {
  requireVerifiedEmail(user);

  if (user.email !== CONFIG.ADMIN_EMAIL) {
    throw failure(
      "Administrator access denied.",
      "FORBIDDEN"
    );
  }
}

/* =========================================================
   END OF PART 1/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.0
   PART 2/5
   FIREBASE SERVICE ACCOUNT & FIRESTORE DATABASE
   ========================================================= */

/* =========================================================
   1. SERVICE ACCOUNT CONFIGURATION
   ========================================================= */

function getServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw failure(
      "Firebase service account secret is missing."
    );
  }

  let account;

  try {
    account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  } catch {
    throw failure(
      "Firebase service account secret contains invalid JSON."
    );
  }

  if (
    !account.client_email ||
    !account.private_key ||
    !account.project_id
  ) {
    throw failure(
      "Firebase service account credentials are incomplete."
    );
  }

  if (account.project_id !== CONFIG.PROJECT_ID) {
    throw failure(
      "Firebase service account belongs to another project."
    );
  }

  return account;
}

/* =========================================================
   2. BASE64URL ENCODING
   ========================================================= */

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function stringToBase64Url(value) {
  return bytesToBase64Url(
    encoder.encode(value)
  );
}

/* =========================================================
   3. IMPORT SERVICE ACCOUNT PRIVATE KEY
   ========================================================= */

async function importServicePrivateKey(privateKeyPem) {
  const pem = privateKeyPem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(pem);

  const keyBytes = Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );

  return crypto.subtle.importKey(
    "pkcs8",
    keyBytes,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );
}

/* =========================================================
   4. GOOGLE SERVICE ACCOUNT ACCESS TOKEN
   ========================================================= */

async function getGoogleAccessToken(env) {
  if (
    serviceTokenCache.token &&
    Date.now() < serviceTokenCache.expiry
  ) {
    return serviceTokenCache.token;
  }

  const account = getServiceAccount(env);

  const currentTime = Math.floor(Date.now() / 1000);

  const jwtHeader = {
    alg: "RS256",
    typ: "JWT"
  };

  const jwtPayload = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: GOOGLE_TOKEN_URL,
    iat: currentTime,
    exp: currentTime + 3600
  };

  const unsignedToken =
    `${stringToBase64Url(JSON.stringify(jwtHeader))}.` +
    `${stringToBase64Url(JSON.stringify(jwtPayload))}`;

  const privateKey = await importServicePrivateKey(
    account.private_key
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    encoder.encode(unsignedToken)
  );

  const assertion =
    `${unsignedToken}.${bytesToBase64Url(new Uint8Array(signature))}`;

  const form = new URLSearchParams();

  form.set(
    "grant_type",
    "urn:ietf:params:oauth:grant-type:jwt-bearer"
  );

  form.set("assertion", assertion);

  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: form.toString()
  });

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    console.error("Google OAuth error:", result);

    throw failure(
      "Unable to authenticate with Firebase services."
    );
  }

  serviceTokenCache = {
    token: result.access_token,
    expiry: Date.now() +
      Math.max(60, result.expires_in - 120) * 1000
  };

  return serviceTokenCache.token;
}

/* =========================================================
   5. FIRESTORE VALUE ENCODING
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
      throw failure("Invalid numeric database value.");
    }

    if (Number.isInteger(value)) {
      return {
        integerValue: String(value)
      };
    }

    return {
      doubleValue: value
    };
  }

  if (value instanceof Date) {
    return {
      timestampValue: value.toISOString()
    };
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
        fields: encodeFirestoreFields(value)
      }
    };
  }

  return {
    stringValue: String(value)
  };
}

function encodeFirestoreFields(data) {
  const fields = {};

  for (const [key, value] of Object.entries(data || {})) {
    if (value !== undefined) {
      fields[key] = encodeFirestoreValue(value);
    }
  }

  return fields;
}

/* =========================================================
   6. FIRESTORE VALUE DECODING
   ========================================================= */

function decodeFirestoreValue(value) {
  if (!value) return null;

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
    return (value.arrayValue.values || [])
      .map(decodeFirestoreValue);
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
   7. FIRESTORE REQUEST HELPER
   ========================================================= */

async function firestoreRequest(env, path, options = {}) {
  const accessToken = await getGoogleAccessToken(env);

  const response = await fetch(
    `${FIRESTORE_ROOT}${path}`,
    {
      ...options,
      headers: {
        "Authorization": `Bearer ${accessToken}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const text = await response.text();

  let result = {};

  if (text) {
    try {
      result = JSON.parse(text);
    } catch {
      throw failure(
        "Firebase returned an invalid database response."
      );
    }
  }

  if (!response.ok) {
    console.error(
      "Firestore request failed:",
      response.status,
      result
    );

    if (response.status === 404) {
      throw failure(
        "Requested database record was not found.",
        "NOT_FOUND"
      );
    }

    if (
      response.status === 409 ||
      response.status === 412
    ) {
      throw failure(
        "Database record changed. Please try again.",
        "CONFLICT"
      );
    }

    throw failure(
      "Database operation failed."
    );
  }

  return result;
}

/* =========================================================
   8. DOCUMENT PATH HELPERS
   ========================================================= */

function firestoreDocumentPath(collection, documentId) {
  if (
    !/^[A-Za-z0-9_-]+$/.test(collection) ||
    !/^[A-Za-z0-9_-]+$/.test(documentId)
  ) {
    throw failure("Invalid database document path.");
  }

  return `/${collection}/${documentId}`;
}

/* =========================================================
   9. GET DOCUMENT
   ========================================================= */

async function getDocument(env, collection, documentId) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  try {
    const document = await firestoreRequest(
      env,
      path,
      {
        method: "GET"
      }
    );

    return {
      id: documentId,
      ...decodeFirestoreFields(document.fields || {}),
      _updateTime: document.updateTime || null,
      _createTime: document.createTime || null
    };

  } catch (error) {
    if (error.code === "NOT_FOUND") {
      return null;
    }

    throw error;
  }
}

/* =========================================================
   10. CREATE OR REPLACE DOCUMENT
   ========================================================= */

async function setDocument(
  env,
  collection,
  documentId,
  data
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  const document = await firestoreRequest(
    env,
    path,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields: encodeFirestoreFields(data)
      })
    }
  );

  return {
    id: documentId,
    ...decodeFirestoreFields(document.fields || {}),
    _updateTime: document.updateTime || null
  };
}

/* =========================================================
   11. CREATE DOCUMENT ONLY IF IT DOES NOT EXIST
   ========================================================= */

async function createDocument(
  env,
  collection,
  documentId,
  data
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  const document = await firestoreRequest(
    env,
    `${path}?currentDocument.exists=false`,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields: encodeFirestoreFields(data)
      })
    }
  );

  return {
    id: documentId,
    ...decodeFirestoreFields(document.fields || {})
  };
}

/* =========================================================
   12. UPDATE DOCUMENT FIELDS
   ========================================================= */

async function updateDocument(
  env,
  collection,
  documentId,
  updates
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  const fields = encodeFirestoreFields(updates);

  const updateMask = Object.keys(updates)
    .map(key => `updateMask.fieldPaths=${encodeURIComponent(key)}`)
    .join("&");

  const document = await firestoreRequest(
    env,
    `${path}?${updateMask}`,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields
      })
    }
  );

  return {
    id: documentId,
    ...decodeFirestoreFields(document.fields || {}),
    _updateTime: document.updateTime || null
  };
}

/* =========================================================
   13. LIST COLLECTION DOCUMENTS
   ========================================================= */

async function listDocuments(
  env,
  collection,
  pageSize = 100
) {
  if (!/^[A-Za-z0-9_-]+$/.test(collection)) {
    throw failure("Invalid database collection.");
  }

  const safePageSize = Math.min(
    200,
    Math.max(1, Number(pageSize) || 100)
  );

  const result = await firestoreRequest(
    env,
    `/${collection}?pageSize=${safePageSize}`,
    {
      method: "GET"
    }
  );

  return (result.documents || []).map(document => {
    const id = document.name.split("/").pop();

    return {
      id,
      ...decodeFirestoreFields(document.fields || {}),
      _updateTime: document.updateTime || null,
      _createTime: document.createTime || null
    };
  });
}

/* =========================================================
   14. FIRESTORE QUERY
   ========================================================= */

async function queryCollection(
  env,
  collection,
  field,
  operator,
  value,
  limit = 100
) {
  const allowedOperators = [
    "EQUAL",
    "LESS_THAN",
    "LESS_THAN_OR_EQUAL",
    "GREATER_THAN",
    "GREATER_THAN_OR_EQUAL"
  ];

  if (!allowedOperators.includes(operator)) {
    throw failure("Unsupported database query operator.");
  }

  const safeLimit = Math.min(
    200,
    Math.max(1, Number(limit) || 100)
  );

  const body = {
    structuredQuery: {
      from: [
        {
          collectionId: collection
        }
      ],
      where: {
        fieldFilter: {
          field: {
            fieldPath: field
          },
          op: operator,
          value: encodeFirestoreValue(value)
        }
      },
      limit: safeLimit
    }
  };

  const result = await firestoreRequest(
    env,
    ":runQuery",
    {
      method: "POST",
      body: JSON.stringify(body)
    }
  );

  return (result || [])
    .filter(item => item.document)
    .map(item => {
      const document = item.document;
      const id = document.name.split("/").pop();

      return {
        id,
        ...decodeFirestoreFields(document.fields || {})
      };
    });
}

/* =========================================================
   15. USER PROFILE HELPERS
   ========================================================= */

async function getUserProfile(env, uid) {
  return await getDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );
}

function getProfileCashBalance(profile) {
  return toNumber(
    profile?.balances?.cashBalance ??
    profile?.cashBalance ??
    profile?.balanceFc ??
    profile?.availableBalance ??
    profile?.balance,
    0
  );
}

function getProfilePointsBalance(profile) {
  return toNumber(
    profile?.balances?.pointsBalance ??
    profile?.pointsBalance ??
    profile?.entertainmentPoints,
    0
  );
}

function getProfileReferralBalance(profile) {
  return toNumber(
    profile?.balances?.referralBalance ??
    profile?.referralBalance ??
    profile?.referralEarnings,
    0
  );
}

/* =========================================================
   END OF PART 2/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.0
   PART 3/5
   FIRESTORE TRANSACTIONS & ACCOUNT SECURITY
   ========================================================= */

/* =========================================================
   1. BEGIN FIRESTORE TRANSACTION
   ========================================================= */

async function beginFirestoreTransaction(env) {
  const result = await firestoreRequest(
    env,
    ":beginTransaction",
    {
      method: "POST",
      body: JSON.stringify({
        options: {
          readWrite: {}
        }
      })
    }
  );

  if (!result.transaction) {
    throw failure(
      "Unable to start a secure database transaction."
    );
  }

  return result.transaction;
}

/* =========================================================
   2. READ DOCUMENT INSIDE TRANSACTION
   ========================================================= */

async function getTransactionDocument(
  env,
  collection,
  documentId,
  transaction
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  try {
    const result = await firestoreRequest(
      env,
      `${path}?transaction=${encodeURIComponent(transaction)}`,
      {
        method: "GET"
      }
    );

    return {
      id: documentId,
      ...decodeFirestoreFields(result.fields || {}),
      _updateTime: result.updateTime || null,
      _createTime: result.createTime || null
    };

  } catch (error) {
    if (error.code === "NOT_FOUND") {
      return null;
    }

    throw error;
  }
}

/* =========================================================
   3. QUERY DOCUMENTS INSIDE TRANSACTION
   ========================================================= */

async function queryTransactionCollection(
  env,
  collection,
  field,
  operator,
  value,
  transaction,
  limit = 100
) {
  const allowedOperators = [
    "EQUAL",
    "LESS_THAN",
    "LESS_THAN_OR_EQUAL",
    "GREATER_THAN",
    "GREATER_THAN_OR_EQUAL"
  ];

  if (!allowedOperators.includes(operator)) {
    throw failure("Unsupported transaction query operator.");
  }

  const body = {
    structuredQuery: {
      from: [
        {
          collectionId: collection
        }
      ],
      where: {
        fieldFilter: {
          field: {
            fieldPath: field
          },
          op: operator,
          value: encodeFirestoreValue(value)
        }
      },
      limit: Math.min(
        200,
        Math.max(1, Number(limit) || 100)
      )
    },
    transaction
  };

  const result = await firestoreRequest(
    env,
    ":runQuery",
    {
      method: "POST",
      body: JSON.stringify(body)
    }
  );

  return (result || [])
    .filter(item => item.document)
    .map(item => {
      const document = item.document;

      return {
        id: document.name.split("/").pop(),
        ...decodeFirestoreFields(document.fields || {}),
        _updateTime: document.updateTime || null
      };
    });
}

/* =========================================================
   4. TRANSACTION WRITE BUILDERS
   ========================================================= */

function buildFirestoreUpdate(
  collection,
  documentId,
  data
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  return {
    update: {
      name: `${FIRESTORE_ROOT}${path}`,
      fields: encodeFirestoreFields(data)
    }
  };
}

function buildFirestoreCreate(
  collection,
  documentId,
  data
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  return {
    update: {
      name: `${FIRESTORE_ROOT}${path}`,
      fields: encodeFirestoreFields(data)
    },
    currentDocument: {
      exists: false
    }
  };
}

function buildFirestoreDelete(
  collection,
  documentId
) {
  const path = firestoreDocumentPath(
    collection,
    documentId
  );

  return {
    delete: `${FIRESTORE_ROOT}${path}`
  };
}

/* =========================================================
   5. COMMIT TRANSACTION
   ========================================================= */

async function commitFirestoreTransaction(
  env,
  transaction,
  writes
) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throw failure("Transaction contains no database changes.");
  }

  const result = await firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: JSON.stringify({
        transaction,
        writes
      })
    }
  );

  return result;
}

/* =========================================================
   6. ROLLBACK TRANSACTION
   ========================================================= */

async function rollbackFirestoreTransaction(
  env,
  transaction
) {
  if (!transaction) return;

  try {
    await firestoreRequest(
      env,
      ":rollback",
      {
        method: "POST",
        body: JSON.stringify({
          transaction
        })
      }
    );
  } catch (error) {
    console.error("Transaction rollback warning:", error);
  }
}

/* =========================================================
   7. TRANSACTION RETRY DETECTION
   ========================================================= */

function isRetryableTransactionError(error) {
  const message = String(
    error?.message || ""
  ).toLowerCase();

  return (
    message.includes("aborted") ||
    message.includes("deadline exceeded") ||
    message.includes("transaction") ||
    error?.code === "CONFLICT"
  );
}

/* =========================================================
   8. TRANSACTION EXECUTION HELPER
   ========================================================= */

async function runFirestoreTransaction(
  env,
  callback,
  maximumAttempts = 5
) {
  let lastError = null;

  for (
    let attempt = 1;
    attempt <= maximumAttempts;
    attempt++
  ) {
    let transaction = null;

    try {
      transaction = await beginFirestoreTransaction(env);

      const context = {
        transaction,
        writes: [],

        get: async (collection, documentId) => {
          return await getTransactionDocument(
            env,
            collection,
            documentId,
            transaction
          );
        },

        query: async (
          collection,
          field,
          operator,
          value,
          limit = 100
        ) => {
          return await queryTransactionCollection(
            env,
            collection,
            field,
            operator,
            value,
            transaction,
            limit
          );
        },

        create: (collection, documentId, data) => {
          context.writes.push(
            buildFirestoreCreate(
              collection,
              documentId,
              data
            )
          );
        },

        update: (collection, documentId, data) => {
          context.writes.push(
            buildFirestoreUpdate(
              collection,
              documentId,
              data
            )
          );
        },

        delete: (collection, documentId) => {
          context.writes.push(
            buildFirestoreDelete(
              collection,
              documentId
            )
          );
        }
      };

      const callbackResult = await callback(context);

      if (context.writes.length > 0) {
        await commitFirestoreTransaction(
          env,
          transaction,
          context.writes
        );
      } else {
        await rollbackFirestoreTransaction(
          env,
          transaction
        );
      }

      return callbackResult;

    } catch (error) {
      lastError = error;

      await rollbackFirestoreTransaction(
        env,
        transaction
      );

      if (
        !isRetryableTransactionError(error) ||
        attempt === maximumAttempts
      ) {
        throw error;
      }

      await new Promise(resolve =>
        setTimeout(resolve, attempt * 150)
      );
    }
  }

  throw lastError || failure(
    "Database transaction failed."
  );
}

/* =========================================================
   9. MEMBER ACCOUNT STATUS VALIDATION
   ========================================================= */

function isAccountBlocked(profile) {
  const status = String(
    profile?.status || ""
  ).toLowerCase();

  return (
    profile?.isBlocked === true ||
    profile?.blocked === true ||
    status === "blocked" ||
    status === "suspended"
  );
}

function isAccountApproved(profile) {
  if (!profile) return false;

  const status = String(
    profile.status || ""
  ).toLowerCase();

  const paymentStatus = String(
    profile.paymentStatus || ""
  ).toLowerCase();

  const registrationStatus = String(
    profile.registrationStatus || ""
  ).toLowerCase();

  return (
    status === "active" &&
    paymentStatus === "approved" &&
    registrationStatus === "approved" &&
    profile.emailVerified === true
  );
}

async function requireActiveMember(env, user) {
  requireVerifiedEmail(user);

  const profile = await getUserProfile(
    env,
    user.uid
  );

  if (!profile) {
    throw failure(
      "Member account was not found.",
      "NOT_FOUND"
    );
  }

  if (isAccountBlocked(profile)) {
    throw failure(
      "Your GAEL TECH account is suspended or blocked.",
      "FORBIDDEN"
    );
  }

  if (!isAccountApproved(profile)) {
    throw failure(
      "Your account is awaiting registration approval.",
      "FORBIDDEN"
    );
  }

  return profile;
}

/* =========================================================
   10. ADMIN ACCOUNT VALIDATION
   ========================================================= */

async function requireAdminAccount(env, user) {
  requireAdmin(user);

  const profile = await getUserProfile(
    env,
    user.uid
  );

  if (!profile) {
    throw failure(
      "Administrator profile was not found.",
      "FORBIDDEN"
    );
  }

  if (
    String(profile.role || "").toLowerCase() !== "admin" &&
    user.email !== CONFIG.ADMIN_EMAIL
  ) {
    throw failure(
      "Administrator access denied.",
      "FORBIDDEN"
    );
  }

  return profile;
}

/* =========================================================
   11. ADMIN ACTIVITY LOGGING
   ========================================================= */

async function writeAdminLog(
  env,
  admin,
  action,
  targetId = "",
  details = {}
) {
  const id = randomId("LOG_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    id,
    {
      adminUid: admin.uid,
      adminEmail: admin.email,
      action: cleanString(action, 150),
      targetId: cleanString(targetId, 150),
      details,
      createdAt: nowIso()
    }
  );

  return id;
}

/* =========================================================
   12. SAFE MEMBER BALANCE HELPERS
   ========================================================= */

function buildUpdatedBalances(profile, changes = {}) {
  const currentCash = getProfileCashBalance(profile);
  const currentPoints = getProfilePointsBalance(profile);
  const currentReferral = getProfileReferralBalance(profile);

  return {
    cashBalance: Math.max(
      0,
      currentCash + toNumber(changes.cashBalance, 0)
    ),

    pointsBalance: Math.max(
      0,
      currentPoints + toNumber(changes.pointsBalance, 0)
    ),

    referralBalance: Math.max(
      0,
      currentReferral + toNumber(changes.referralBalance, 0)
    )
  };
}

/* =========================================================
   13. TRANSACTION RECORD HELPER
   ========================================================= */

async function createTransactionRecord(
  env,
  uid,
  type,
  amount,
  description,
  status = "completed",
  extra = {}
) {
  const id = randomId("TX_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    id,
    {
      uid,
      type,
      amount: toNumber(amount),
      description: cleanString(description, 500),
      status,
      createdAt: nowIso(),
      ...extra
    }
  );

  return id;
}

/* =========================================================
   14. POINTS LEDGER HELPER
   ========================================================= */

async function createPointsLedgerRecord(
  env,
  uid,
  points,
  description,
  referenceId
) {
  const id = randomId("PTS_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.POINTS_LEDGER,
    id,
    {
      uid,
      points: toNumber(points),
      description: cleanString(description, 500),
      referenceId,
      createdAt: nowIso()
    }
  );

  return id;
}

/* =========================================================
   END OF PART 3/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.0
   PART 4/5
   MEMBER, TASKS, REWARDS AND WITHDRAWALS
   ========================================================= */

/* =========================================================
   1. MEMBER COLLECTION HELPERS
   ========================================================= */

async function getMemberRecords(env, collection, uid) {
  const records = await listDocuments(
    env,
    collection,
    200
  );

  return records.filter(record =>
    record.uid === uid ||
    record.userId === uid ||
    record.memberUid === uid
  );
}

async function getMemberApprovedTasksToday(env, uid) {
  const records = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    uid
  );

  const today = utcDayKey();

  return records.filter(record =>
    String(record.status || "").toLowerCase() === "approved" &&
    (
      record.dayKey === today ||
      String(record.approvedAt || "").startsWith(today)
    )
  ).length;
}

/* =========================================================
   2. MEMBER DASHBOARD
   GET /member
   ========================================================= */

async function handleMember(env, user) {
  const profile = await requireActiveMember(env, user);

  const [
    referrals,
    commissions,
    withdrawals,
    transactions,
    ledger,
    submissions,
    approvedToday,
    registrationPayments
  ] = await Promise.all([
    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      user.uid
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      user.uid
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      user.uid
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      user.uid
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.POINTS_LEDGER,
      user.uid
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      user.uid
    ),

    getMemberApprovedTasksToday(env, user.uid),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      user.uid
    )
  ]);

  const balances = {
    cashBalance: getProfileCashBalance(profile),
    pointsBalance: getProfilePointsBalance(profile),
    referralBalance: getProfileReferralBalance(profile)
  };

  return success({
    profile: {
      ...profile,
      uid: user.uid,
      email: user.email,
      emailVerified: user.emailVerified
    },

    user: {
      ...profile,
      uid: user.uid,
      email: user.email
    },

    member: {
      ...profile,
      uid: user.uid,
      email: user.email
    },

    balances,

    referrals,
    referralCommissions: commissions,
    withdrawals,
    transactions,
    ledger,
    taskSubmissions: submissions,

    registrationPayment:
      registrationPayments.sort((a, b) =>
        String(b.createdAt || "").localeCompare(
          String(a.createdAt || "")
        )
      )[0] || null,

    approvedTasksToday: approvedToday,
    dailyApprovedTasks: approvedToday,
    tasksApprovedToday: approvedToday
  });
}

/* =========================================================
   3. CAMPAIGN VISIBILITY
   ========================================================= */

function isCampaignActive(campaign) {
  if (!campaign) return false;

  const status = String(
    campaign.status || ""
  ).toLowerCase();

  return (
    campaign.active !== false &&
    campaign.enabled !== false &&
    status !== "inactive" &&
    status !== "disabled" &&
    status !== "paused" &&
    status !== "completed"
  );
}

function normalizeCampaign(campaign) {
  return {
    id: campaign.id,
    campaignId: campaign.id,

    title: campaign.title ||
      campaign.name ||
      "GAEL TECH Task",

    name: campaign.name ||
      campaign.title ||
      "GAEL TECH Task",

    description: campaign.description || "",
    instructions: campaign.instructions ||
      campaign.description ||
      "",

    type: campaign.type ||
      campaign.category ||
      "daily",

    category: campaign.category ||
      campaign.type ||
      "daily",

    rewardPoints: CONFIG.TASK_REWARD_POINTS,

    status: campaign.status || "active",
    active: isCampaignActive(campaign)
  };
}

/* =========================================================
   4. GET AVAILABLE TASKS
   GET /tasks
   ========================================================= */

async function handleTasks(env, user) {
  await requireActiveMember(env, user);

  const [
    campaigns,
    submissions,
    approvedToday
  ] = await Promise.all([
    listDocuments(
      env,
      CONFIG.COLLECTIONS.CAMPAIGNS,
      200
    ),

    getMemberRecords(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      user.uid
    ),

    getMemberApprovedTasksToday(env, user.uid)
  ]);

  const availableCampaigns = campaigns
    .filter(isCampaignActive)
    .map(normalizeCampaign);

  return success({
    campaigns: availableCampaigns,
    tasks: availableCampaigns,

    limits: {
      approvedToday,
      maximumApprovedPerDay:
        CONFIG.MAX_APPROVED_TASKS_PER_DAY,

      remainingToday: Math.max(
        0,
        CONFIG.MAX_APPROVED_TASKS_PER_DAY - approvedToday
      )
    },

    approvedToday,
    approvedTasksToday: approvedToday,
    taskSubmissions: submissions
  });
}

/* =========================================================
   5. SUBMIT TASK PROOF
   POST /tasks/submit

   Body:
   {
     "campaignId": "...",
     "proof": "..."
   }

   No points are awarded here.
   ========================================================= */

async function handleTaskSubmission(env, user, body) {
  const profile = await requireActiveMember(env, user);

  const campaignId = cleanString(
    body.campaignId,
    150
  );

  const proof = cleanString(
    body.proof,
    3000
  );

  requireValue(
    campaignId,
    "Please select a task."
  );

  requireValue(
    proof,
    "Please provide task proof."
  );

  if (proof.length < 3) {
    throw failure(
      "Your task proof is too short.",
      "INVALID_INPUT"
    );
  }

  const campaign = await getDocument(
    env,
    CONFIG.COLLECTIONS.CAMPAIGNS,
    campaignId
  );

  if (!campaign || !isCampaignActive(campaign)) {
    throw failure(
      "This task is no longer available.",
      "NOT_FOUND"
    );
  }

  const submissionId = randomId("SUB_");
  const dayKey = utcDayKey();

  return await runFirestoreTransaction(
    env,
    async tx => {
      const existing = await tx.query(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        "uid",
        "EQUAL",
        user.uid,
        200
      );

      const duplicate = existing.find(item =>
        item.campaignId === campaignId &&
        item.dayKey === dayKey &&
        ["pending", "approved"].includes(
          String(item.status || "").toLowerCase()
        )
      );

      if (duplicate) {
        throw failure(
          "You have already submitted this task today.",
          "CONFLICT"
        );
      }

      const approvedToday = existing.filter(item =>
        String(item.status || "").toLowerCase() === "approved" &&
        (
          item.dayKey === dayKey ||
          String(item.approvedAt || "").startsWith(dayKey)
        )
      ).length;

      if (
        approvedToday >=
        CONFIG.MAX_APPROVED_TASKS_PER_DAY
      ) {
        throw failure(
          "You have reached today's approved task limit.",
          "LIMIT_REACHED"
        );
      }

      tx.create(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        submissionId,
        {
          uid: user.uid,
          memberName: profile.fullName ||
            profile.name ||
            user.name ||
            "",

          campaignId,
          campaignTitle: campaign.title ||
            campaign.name ||
            "",

          proof,
          rewardPoints: CONFIG.TASK_REWARD_POINTS,

          status: "pending",
          dayKey,

          submittedAt: nowIso(),
          createdAt: nowIso()
        }
      );

      return success({
        message: "Your task proof has been submitted for review.",
        submissionId,
        status: "pending",
        rewardPoints: CONFIG.TASK_REWARD_POINTS,
        pointsAwarded: false
      });
    }
  );
}

/* =========================================================
   6. APPROVE TASK SUBMISSION
   ADMIN INTERNAL HELPER

   Exactly 50 points are credited once.
   ========================================================= */

async function approveTaskSubmission(
  env,
  admin,
  submissionId
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const submission = await tx.get(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        submissionId
      );

      if (!submission) {
        throw failure(
          "Task submission not found.",
          "NOT_FOUND"
        );
      }

      if (
        String(submission.status || "").toLowerCase() ===
        "approved"
      ) {
        throw failure(
          "This task has already been approved.",
          "CONFLICT"
        );
      }

      if (
        String(submission.status || "").toLowerCase() !==
        "pending"
      ) {
        throw failure(
          "Only pending task submissions can be approved.",
          "CONFLICT"
        );
      }

      const profile = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        submission.uid
      );

      if (!profile || isAccountBlocked(profile)) {
        throw failure(
          "Member account is unavailable.",
          "FORBIDDEN"
        );
      }

      if (!isAccountApproved(profile)) {
        throw failure(
          "Member registration is not approved.",
          "FORBIDDEN"
        );
      }

      const today = utcDayKey();

      const memberSubmissions = await tx.query(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        "uid",
        "EQUAL",
        submission.uid,
        200
      );

      const approvedToday = memberSubmissions.filter(item =>
        item.id !== submissionId &&
        String(item.status || "").toLowerCase() === "approved" &&
        (
          item.dayKey === today ||
          String(item.approvedAt || "").startsWith(today)
        )
      ).length;

      if (
        approvedToday >=
        CONFIG.MAX_APPROVED_TASKS_PER_DAY
      ) {
        throw failure(
          "The member has reached the daily approval limit.",
          "LIMIT_REACHED"
        );
      }

      const points =
        CONFIG.TASK_REWARD_POINTS;

      const updatedPoints =
        getProfilePointsBalance(profile) + points;

      const balances = {
        ...(profile.balances || {}),
        pointsBalance: updatedPoints
      };

      tx.update(
        CONFIG.COLLECTIONS.USERS,
        submission.uid,
        {
          pointsBalance: updatedPoints,
          entertainmentPoints: updatedPoints,
          balances
        }
      );

      tx.update(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        submissionId,
        {
          status: "approved",
          rewardPoints: points,
          pointsAwarded: true,
          approvedBy: admin.uid,
          approvedAt: nowIso(),
          dayKey: today
        }
      );

      const ledgerId = `TASK_${submissionId}`;

      tx.create(
        CONFIG.COLLECTIONS.POINTS_LEDGER,
        ledgerId,
        {
          uid: submission.uid,
          points,
          type: "task_reward",
          referenceId: submissionId,
          description: "Approved GAEL TECH task",
          createdAt: nowIso()
        }
      );

      return success({
        message: "Task approved and points credited.",
        submissionId,
        pointsAwarded: points,
        newPointsBalance: updatedPoints
      });
    }
  );
}

/* =========================================================
   7. REJECT TASK SUBMISSION
   ADMIN INTERNAL HELPER
   ========================================================= */

async function rejectTaskSubmission(
  env,
  admin,
  submissionId,
  reason = ""
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const submission = await tx.get(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        submissionId
      );

      if (!submission) {
        throw failure(
          "Task submission not found.",
          "NOT_FOUND"
        );
      }

      if (
        String(submission.status || "").toLowerCase() !==
        "pending"
      ) {
        throw failure(
          "Only pending submissions can be rejected.",
          "CONFLICT"
        );
      }

      tx.update(
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        submissionId,
        {
          status: "rejected",
          rejectionReason: cleanString(reason, 500),
          rejectedBy: admin.uid,
          rejectedAt: nowIso(),
          pointsAwarded: false
        }
      );

      return success({
        message: "Task submission rejected.",
        submissionId,
        status: "rejected"
      });
    }
  );
}

/* =========================================================
   8. WITHDRAWAL REQUEST
   POST /withdrawals

   Body:
   {
     "amountFc": 10000,
     "paymentMethod": "M-Pesa",
     "phone": "+243...",
     "accountName": "..."
   }

   Money is reserved from the member balance.
   No automatic mobile money transfer occurs.
   ========================================================= */

async function handleWithdrawal(env, user, body) {
  const amount = assertPositiveAmount(
    body.amountFc,
    "Withdrawal amount"
  );

  const paymentMethod = cleanString(
    body.paymentMethod,
    50
  );

  const phone = normalizePhone(body.phone);

  const accountName = cleanString(
    body.accountName,
    150
  );

  if (amount < CONFIG.MIN_WITHDRAWAL_FC) {
    throw failure(
      `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL_FC} FC.`,
      "INVALID_INPUT"
    );
  }

  if (
    !CONFIG.PAYMENT_METHODS.includes(paymentMethod)
  ) {
    throw failure(
      "Unsupported mobile money payment method.",
      "INVALID_INPUT"
    );
  }

  requireValue(
    phone,
    "Please enter your mobile money phone number."
  );

  requireValue(
    accountName,
    "Please enter the account holder name."
  );

  const withdrawalId = randomId("WD_");

  return await runFirestoreTransaction(
    env,
    async tx => {
      const profile = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        user.uid
      );

      if (!profile || !isAccountApproved(profile)) {
        throw failure(
          "Your account is not approved for withdrawals.",
          "FORBIDDEN"
        );
      }

      if (isAccountBlocked(profile)) {
        throw failure(
          "Your account is blocked.",
          "FORBIDDEN"
        );
      }

      const currentBalance =
        getProfileCashBalance(profile);

      if (currentBalance < amount) {
        throw failure(
          "Insufficient available balance.",
          "INSUFFICIENT_FUNDS"
        );
      }

      const newBalance = currentBalance - amount;

      const balances = {
        ...(profile.balances || {}),
        cashBalance: newBalance
      };

      tx.update(
        CONFIG.COLLECTIONS.USERS,
        user.uid,
        {
          cashBalance: newBalance,
          balanceFc: newBalance,
          balances
        }
      );

      tx.create(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        withdrawalId,
        {
          uid: user.uid,
          amountFc: amount,
          amount,
          paymentMethod,
          phone,
          accountName,

          status: "pending",
          reserved: true,
          refunded: false,

          createdAt: nowIso()
        }
      );

      tx.create(
        CONFIG.COLLECTIONS.TRANSACTIONS,
        `WITHDRAWAL_${withdrawalId}`,
        {
          uid: user.uid,
          type: "withdrawal_request",
          amount: -amount,
          description: "Withdrawal request — funds reserved",
          status: "pending",
          referenceId: withdrawalId,
          createdAt: nowIso()
        }
      );

      return success({
        message: "Withdrawal request submitted successfully.",
        withdrawalId,
        amountFc: amount,
        status: "pending",
        remainingBalance: newBalance,
        automaticTransfer: false
      });
    }
  );
}

/* =========================================================
   9. ADMIN WITHDRAWAL APPROVAL
   ========================================================= */

async function approveWithdrawal(
  env,
  admin,
  withdrawalId
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const withdrawal = await tx.get(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        withdrawalId
      );

      if (!withdrawal) {
        throw failure(
          "Withdrawal request not found.",
          "NOT_FOUND"
        );
      }

      if (
        String(withdrawal.status || "").toLowerCase() !==
        "pending"
      ) {
        throw failure(
          "This withdrawal has already been processed.",
          "CONFLICT"
        );
      }

      tx.update(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        withdrawalId,
        {
          status: "approved",
          approvedBy: admin.uid,
          approvedAt: nowIso(),
          reserved: true
        }
      );

      return success({
        message: "Withdrawal approved. Manual payment is still required.",
        withdrawalId,
        status: "approved",
        automaticTransfer: false
      });
    }
  );
}

/* =========================================================
   10. ADMIN WITHDRAWAL REJECTION AND REFUND
   ========================================================= */

async function rejectWithdrawal(
  env,
  admin,
  withdrawalId,
  reason = ""
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const withdrawal = await tx.get(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        withdrawalId
      );

      if (!withdrawal) {
        throw failure(
          "Withdrawal request not found.",
          "NOT_FOUND"
        );
      }

      if (
        String(withdrawal.status || "").toLowerCase() !==
        "pending"
      ) {
        throw failure(
          "Only pending withdrawals can be rejected.",
          "CONFLICT"
        );
      }

      if (withdrawal.refunded === true) {
        throw failure(
          "This withdrawal has already been refunded.",
          "CONFLICT"
        );
      }

      const profile = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        withdrawal.uid
      );

      if (!profile) {
        throw failure(
          "Member account was not found.",
          "NOT_FOUND"
        );
      }

      const amount = assertPositiveAmount(
        withdrawal.amountFc ?? withdrawal.amount,
        "Withdrawal amount"
      );

      const newBalance =
        getProfileCashBalance(profile) + amount;

      const balances = {
        ...(profile.balances || {}),
        cashBalance: newBalance
      };

      tx.update(
        CONFIG.COLLECTIONS.USERS,
        withdrawal.uid,
        {
          cashBalance: newBalance,
          balanceFc: newBalance,
          balances
        }
      );

      tx.update(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        withdrawalId,
        {
          status: "rejected",
          refunded: true,
          reserved: false,
          rejectionReason: cleanString(reason, 500),
          rejectedBy: admin.uid,
          rejectedAt: nowIso()
        }
      );

      tx.create(
        CONFIG.COLLECTIONS.TRANSACTIONS,
        `REFUND_${withdrawalId}`,
        {
          uid: withdrawal.uid,
          type: "withdrawal_refund",
          amount,
          description: "Refund for rejected withdrawal",
          status: "completed",
          referenceId: withdrawalId,
          createdAt: nowIso()
        }
      );

      return success({
        message: "Withdrawal rejected and balance refunded.",
        withdrawalId,
        refundedAmount: amount,
        newBalance
      });
    }
  );
}

/* =========================================================
   END OF PART 4/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.0
   PART 5/5
   ADMIN, REGISTRATION PAYMENTS, REFERRALS & ROUTER
   ========================================================= */

/* =========================================================
   1. REGISTRATION PAYMENT SUBMISSION
   POST /registration-payments
   ========================================================= */

async function handleRegistrationPayment(env, user, body) {
  requireVerifiedEmail(user);

  const paymentMethod = cleanString(
    body.paymentMethod,
    50
  );

  const phone = normalizePhone(body.phone);
  const accountName = cleanString(body.accountName, 150);
  const transactionReference = cleanString(
    body.transactionReference || body.reference,
    150
  );

  if (!CONFIG.PAYMENT_METHODS.includes(paymentMethod)) {
    throw failure("Unsupported payment method.", "INVALID_INPUT");
  }

  requireValue(phone, "Payment phone number is required.");
  requireValue(accountName, "Account holder name is required.");
  requireValue(
    transactionReference,
    "Payment transaction reference is required."
  );

  const paymentId = randomId("REG_");

  return await runFirestoreTransaction(
    env,
    async tx => {
      const profile = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        user.uid
      );

      if (!profile) {
        throw failure("Member profile not found.", "NOT_FOUND");
      }

      if (isAccountBlocked(profile)) {
        throw failure("Your account is blocked.", "FORBIDDEN");
      }

      const existing = await tx.query(
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        "uid",
        "EQUAL",
        user.uid,
        100
      );

      const pending = existing.find(item =>
        String(item.status || "").toLowerCase() === "pending"
      );

      if (pending) {
        throw failure(
          "You already have a registration payment awaiting review.",
          "CONFLICT"
        );
      }

      tx.create(
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        paymentId,
        {
          uid: user.uid,
          amountFc: CONFIG.REGISTRATION_FEE_FC,
          paymentMethod,
          phone,
          accountName,
          transactionReference,
          status: "pending",
          createdAt: nowIso()
        }
      );

      return success({
        message: "Registration payment submitted for review.",
        paymentId,
        amountFc: CONFIG.REGISTRATION_FEE_FC,
        status: "pending"
      });
    }
  );
}

/* =========================================================
   2. REFERRAL COMMISSION DISTRIBUTION
   Called during registration payment approval.
   ========================================================= */

async function distributeReferralCommissions(
  env,
  tx,
  activatedUser,
  activatedUid
) {
  const commissions = [];
  let sponsorCode = cleanString(
    activatedUser.sponsorCode ||
    activatedUser.sponsor ||
    activatedUser.referredBy ||
    "",
    100
  );

  const visited = new Set([activatedUid]);

  for (let level = 1; level <= 3; level++) {
    if (!sponsorCode) break;

    const matches = await tx.query(
      CONFIG.COLLECTIONS.USERS,
      "referralCode",
      "EQUAL",
      sponsorCode,
      5
    );

    const referrer = matches.find(item =>
      item.id !== activatedUid &&
      !visited.has(item.id)
    );

    if (!referrer) break;

    visited.add(referrer.id);

    if (isAccountApproved(referrer)) {
      const amount = CONFIG.REFERRAL_COMMISSIONS[level];

      const commissionId =
        `COM_${activatedUid}_L${level}`;

      const existing = await tx.get(
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        commissionId
      );

      if (!existing) {
        const newReferralBalance =
          getProfileReferralBalance(referrer) + amount;

        const balances = {
          ...(referrer.balances || {}),
          referralBalance: newReferralBalance
        };

        tx.update(
          CONFIG.COLLECTIONS.USERS,
          referrer.id,
          {
            referralBalance: newReferralBalance,
            referralEarnings: newReferralBalance,
            balances
          }
        );

        tx.create(
          CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
          commissionId,
          {
            uid: referrer.id,
            referredUid: activatedUid,
            level,
            amountFc: amount,
            status: "credited",
            createdAt: nowIso()
          }
        );

        tx.create(
          CONFIG.COLLECTIONS.TRANSACTIONS,
          `REF_${activatedUid}_L${level}`,
          {
            uid: referrer.id,
            type: "referral_commission",
            amount,
            description: `Level ${level} referral commission`,
            status: "completed",
            referenceId: activatedUid,
            createdAt: nowIso()
          }
        );

        commissions.push({
          uid: referrer.id,
          level,
          amountFc: amount
        });
      }
    }

    sponsorCode = cleanString(
      referrer.sponsorCode ||
      referrer.sponsor ||
      referrer.referredBy ||
      "",
      100
    );
  }

  return commissions;
}

/* =========================================================
   3. ADMIN REGISTRATION PAYMENT REVIEW
   ========================================================= */

async function reviewRegistrationPayment(
  env,
  admin,
  paymentId,
  decision,
  reason = ""
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const payment = await tx.get(
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        paymentId
      );

      if (!payment) {
        throw failure("Registration payment not found.", "NOT_FOUND");
      }

      if (
        String(payment.status || "").toLowerCase() !== "pending"
      ) {
        throw failure(
          "This payment has already been reviewed.",
          "CONFLICT"
        );
      }

      const profile = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        payment.uid
      );

      if (!profile) {
        throw failure("Member profile not found.", "NOT_FOUND");
      }

      if (decision === "approve") {
        if (
          payment.amountFc !== CONFIG.REGISTRATION_FEE_FC &&
          payment.amount !== CONFIG.REGISTRATION_FEE_FC
        ) {
          throw failure(
            "Registration payment amount does not match the required fee.",
            "INVALID_INPUT"
          );
        }

        if (profile.emailVerified !== true) {
          throw failure(
            "The member must verify their email before activation.",
            "FORBIDDEN"
          );
        }

        tx.update(
          CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
          paymentId,
          {
            status: "approved",
            reviewedBy: admin.uid,
            reviewedAt: nowIso()
          }
        );

        tx.update(
          CONFIG.COLLECTIONS.USERS,
          payment.uid,
          {
            status: "active",
            paymentStatus: "approved",
            registrationStatus: "approved",
            emailVerified: true,
            activatedAt: nowIso(),
            activatedBy: admin.uid
          }
        );

        const commissions =
          await distributeReferralCommissions(
            env,
            tx,
            profile,
            payment.uid
          );

        return success({
          message: "Registration payment approved and account activated.",
          paymentId,
          uid: payment.uid,
          commissions
        });
      }

      if (decision === "reject") {
        tx.update(
          CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
          paymentId,
          {
            status: "rejected",
            rejectionReason: cleanString(reason, 500),
            reviewedBy: admin.uid,
            reviewedAt: nowIso()
          }
        );

        tx.update(
          CONFIG.COLLECTIONS.USERS,
          payment.uid,
          {
            status: "pending",
            paymentStatus: "rejected",
            registrationStatus: "pending"
          }
        );

        return success({
          message: "Registration payment rejected.",
          paymentId
        });
      }

      throw failure("Invalid payment review decision.", "INVALID_INPUT");
    }
  );
}

/* =========================================================
   4. ADMIN USER MANAGEMENT
   ========================================================= */

async function handleAdminUsers(env) {
  const users = await listDocuments(
    env,
    CONFIG.COLLECTIONS.USERS,
    200
  );

  return success({
    users,
    total: users.length
  });
}

async function handleAdminUserStatus(
  env,
  admin,
  uid,
  body
) {
  const status = cleanString(body.status, 30).toLowerCase();

  if (!["active", "suspended", "blocked", "pending"].includes(status)) {
    throw failure("Invalid account status.", "INVALID_INPUT");
  }

  const profile = await getUserProfile(env, uid);

  if (!profile) {
    throw failure("Member not found.", "NOT_FOUND");
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      status,
      isBlocked: status === "blocked" || status === "suspended",
      updatedAt: nowIso(),
      updatedBy: admin.uid
    }
  );

  await writeAdminLog(
    env,
    admin,
    "USER_STATUS_UPDATED",
    uid,
    { status }
  );

  return success({
    message: "Member account status updated.",
    uid,
    status
  });
}

/* =========================================================
   5. ADMIN OVERVIEW
   ========================================================= */

async function handleAdminOverview(env) {
  const [
    users,
    withdrawals,
    payments,
    referrals,
    submissions
  ] = await Promise.all([
    listDocuments(env, CONFIG.COLLECTIONS.USERS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.WITHDRAWALS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.REFERRALS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.TASK_SUBMISSIONS, 200)
  ]);

  return success({
    overview: {
      totalUsers: users.length,

      activeUsers: users.filter(user =>
        String(user.status || "").toLowerCase() === "active"
      ).length,

      suspendedUsers: users.filter(user =>
        ["suspended", "blocked"].includes(
          String(user.status || "").toLowerCase()
        )
      ).length,

      totalReferrals: referrals.length,

      totalWithdrawals: withdrawals.length,

      pendingWithdrawals: withdrawals.filter(item =>
        item.status === "pending"
      ).length,

      pendingRegistrationPayments: payments.filter(item =>
        item.status === "pending"
      ).length,

      pendingTaskSubmissions: submissions.filter(item =>
        item.status === "pending"
      ).length
    }
  });
}

/* =========================================================
   6. ADMIN LIST ENDPOINTS
   ========================================================= */

async function handleAdminCollection(
  env,
  collection
) {
  const records = await listDocuments(
    env,
    collection,
    200
  );

  return success({
    records,
    total: records.length
  });
}

/* =========================================================
   7. ADMIN CAMPAIGN MANAGEMENT
   ========================================================= */

async function createCampaign(env, admin, body) {
  const title = cleanString(body.title || body.name, 150);
  const description = cleanString(body.description, 2000);

  requireValue(title, "Campaign title is required.");

  const id = randomId("CAM_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.CAMPAIGNS,
    id,
    {
      title,
      name: title,
      description,
      instructions: cleanString(body.instructions, 2000),
      type: cleanString(body.type || body.category || "daily", 50),
      status: "active",
      active: true,
      rewardPoints: CONFIG.TASK_REWARD_POINTS,
      createdBy: admin.uid,
      createdAt: nowIso()
    }
  );

  await writeAdminLog(
    env,
    admin,
    "CAMPAIGN_CREATED",
    id,
    { title }
  );

  return success({
    message: "Campaign created.",
    campaignId: id
  });
}

async function updateCampaignStatus(
  env,
  admin,
  campaignId,
  body
) {
  const active = body.active === true;

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.CAMPAIGNS,
    campaignId,
    {
      active,
      status: active ? "active" : "paused",
      updatedAt: nowIso(),
      updatedBy: admin.uid
    }
  );

  await writeAdminLog(
    env,
    admin,
    "CAMPAIGN_STATUS_UPDATED",
    campaignId,
    { active }
  );

  return success({
    message: "Campaign status updated.",
    campaignId,
    active
  });
}

/* =========================================================
   8. ADMIN REFERRAL RETRY
   ========================================================= */

async function retryReferralCommission(
  env,
  admin,
  referredUid
) {
  return await runFirestoreTransaction(
    env,
    async tx => {
      const member = await tx.get(
        CONFIG.COLLECTIONS.USERS,
        referredUid
      );

      if (!member || !isAccountApproved(member)) {
        throw failure(
          "The referred member is not activated.",
          "FORBIDDEN"
        );
      }

      const commissions =
        await distributeReferralCommissions(
          env,
          tx,
          member,
          referredUid
        );

      return success({
        message: commissions.length
          ? "Missing referral commissions processed."
          : "No missing referral commissions found.",
        commissions
      });
    }
  );
}

/* =========================================================
   9. MAIN WORKER ROUTER
   ========================================================= */

async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return jsonResponse({ success: true }, 204, request);
  }

  if (method === "GET" && path === "/health") {
    return jsonResponse(success({
      service: "GAEL TECH API",
      version: CONFIG.VERSION,

      features: [
        "firebase-authentication",
        "verified-admin-email",
        "member-profile",
        "campaign-management",
        "task-submissions",
        "manual-task-approval",
        "atomic-task-rewards",
        "daily-task-limit",
        "points-ledger",
        "registration-payment-submission",
        "registration-payment-review",
        "referral-commissions",
        "referral-retry",
        "withdrawal-requests",
        "withdrawal-review",
        "withdrawal-refunds",
        "admin-overview",
        "admin-user-management",
        "admin-activity-logs"
      ]
    }), 200, request);
  }

  const user = await verifyFirebaseToken(request);

  /* ---------------- MEMBER ROUTES ---------------- */

  if (method === "GET" && path === "/member") {
    return jsonResponse(
      await handleMember(env, user),
      200,
      request
    );
  }

  if (method === "GET" && path === "/tasks") {
    return jsonResponse(
      await handleTasks(env, user),
      200,
      request
    );
  }

  if (method === "POST" && path === "/tasks/submit") {
    const body = await readJson(request);

    return jsonResponse(
      await handleTaskSubmission(env, user, body),
      200,
      request
    );
  }

  if (method === "POST" && path === "/withdrawals") {
    const body = await readJson(request);

    return jsonResponse(
      await handleWithdrawal(env, user, body),
      200,
      request
    );
  }

  if (
    method === "POST" &&
    path === "/registration-payments"
  ) {
    const body = await readJson(request);

    return jsonResponse(
      await handleRegistrationPayment(env, user, body),
      200,
      request
    );
  }

  /* ---------------- ADMIN AUTHORIZATION ---------------- */

  if (path.startsWith("/admin")) {
    await requireAdminAccount(env, user);
  }

  const admin = path.startsWith("/admin") ? user : null;

  /* ---------------- ADMIN OVERVIEW ---------------- */

  if (
    method === "GET" &&
    path === "/admin/overview"
  ) {
    return jsonResponse(
      await handleAdminOverview(env),
      200,
      request
    );
  }

  /* ---------------- ADMIN USERS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/users"
  ) {
    return jsonResponse(
      await handleAdminUsers(env),
      200,
      request
    );
  }

  const userStatusMatch = path.match(
    /^\/admin\/users\/([^/]+)\/status$/
  );

  if (
    method === "POST" &&
    userStatusMatch
  ) {
    const body = await readJson(request);

    return jsonResponse(
      await handleAdminUserStatus(
        env,
        admin,
        decodeURIComponent(userStatusMatch[1]),
        body
      ),
      200,
      request
    );
  }

  /* ---------------- ADMIN REGISTRATION PAYMENTS ---------------- */

  if (
    method === "GET" &&
    (
      path === "/admin/payments" ||
      path === "/admin/registration-payments"
    )
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS
      ),
      200,
      request
    );
  }

  const paymentReviewMatch = path.match(
    /^\/admin\/payments\/([^/]+)\/(approve|reject)$/
  );

  if (
    method === "POST" &&
    paymentReviewMatch
  ) {
    const body = await readJson(request);

    return jsonResponse(
      await reviewRegistrationPayment(
        env,
        admin,
        decodeURIComponent(paymentReviewMatch[1]),
        paymentReviewMatch[2],
        body.reason || ""
      ),
      200,
      request
    );
  }

  /* ---------------- ADMIN WITHDRAWALS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/withdrawals"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS
      ),
      200,
      request
    );
  }

  const withdrawalReviewMatch = path.match(
    /^\/admin\/withdrawals\/([^/]+)\/(approve|reject)$/
  );

  if (
    method === "POST" &&
    withdrawalReviewMatch
  ) {
    const withdrawalId = decodeURIComponent(
      withdrawalReviewMatch[1]
    );

    if (withdrawalReviewMatch[2] === "approve") {
      return jsonResponse(
        await approveWithdrawal(
          env,
          admin,
          withdrawalId
        ),
        200,
        request
      );
    }

    const body = await readJson(request);

    return jsonResponse(
      await rejectWithdrawal(
        env,
        admin,
        withdrawalId,
        body.reason || ""
      ),
      200,
      request
    );
  }

  /* ---------------- ADMIN TASK SUBMISSIONS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/tasks"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS
      ),
      200,
      request
    );
  }

  const taskReviewMatch = path.match(
    /^\/admin\/tasks\/([^/]+)\/(approve|reject)$/
  );

  if (
    method === "POST" &&
    taskReviewMatch
  ) {
    const submissionId = decodeURIComponent(
      taskReviewMatch[1]
    );

    if (taskReviewMatch[2] === "approve") {
      return jsonResponse(
        await approveTaskSubmission(
          env,
          admin,
          submissionId
        ),
        200,
        request
      );
    }

    const body = await readJson(request);

    return jsonResponse(
      await rejectTaskSubmission(
        env,
        admin,
        submissionId,
        body.reason || ""
      ),
      200,
      request
    );
  }

    /* ---------------- ADMIN CAMPAIGNS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/campaigns"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "campaigns"
      )
    );
  }

  if (
    method === "POST" &&
    path === "/admin/campaigns"
  ) {
    const body = await readJson(request);

    const campaignId =
      body.id ||
      `CMP_${crypto.randomUUID().replace(/-/g, "")}`;

    const campaign = {
      id: campaignId,
      title: String(body.title || "").trim(),
      description: String(body.description || "").trim(),
      instructions: String(body.instructions || "").trim(),
      type: String(body.type || "daily").trim(),
      rewardPoints: 50,
      status: body.status === "inactive"
        ? "inactive"
        : "active",
      active: body.status !== "inactive",
      dailyLimit: 3,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    if (!campaign.title) {
      throw new HttpError(
        400,
        "Campaign title is required."
      );
    }

    await createDocument(
      env,
      CONFIG,
      "campaigns",
      campaignId,
      campaign
    );

    await writeAdminLog(
      env,
      CONFIG,
      "CAMPAIGN_CREATED",
      {
        campaignId,
        title: campaign.title
      },
      auth.uid
    );

    return jsonResponse({
      success: true,
      message: "Campaign created successfully.",
      campaign
    }, 201);
  }

  const campaignUpdateMatch =
    path.match(/^\/admin\/campaigns\/([^/]+)$/);

  if (
    method === "PATCH" &&
    campaignUpdateMatch
  ) {
    const campaignId = decodeURIComponent(
      campaignUpdateMatch[1]
    );

    const body = await readJson(request);

    const existingCampaign = await getDocument(
      env,
      CONFIG,
      "campaigns",
      campaignId
    );

    if (!existingCampaign) {
      throw new HttpError(
        404,
        "Campaign not found."
      );
    }

    const updates = {
      updatedAt: new Date().toISOString()
    };

    const allowedFields = [
      "title",
      "description",
      "instructions",
      "type"
    ];

    for (const field of allowedFields) {
      if (body[field] !== undefined) {
        updates[field] = String(body[field]).trim();
      }
    }

    if (body.status !== undefined) {
      updates.status =
        body.status === "active"
          ? "active"
          : "inactive";

      updates.active =
        body.status === "active";
    }

    await updateDocument(
      env,
      CONFIG,
      "campaigns",
      campaignId,
      updates
    );

    await writeAdminLog(
      env,
      CONFIG,
      "CAMPAIGN_UPDATED",
      {
        campaignId,
        updates
      },
      auth.uid
    );

    return jsonResponse({
      success: true,
      message: "Campaign updated successfully."
    });
  }

  /* ---------------- ADMIN TASK SUBMISSIONS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/task-submissions"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "taskSubmissions"
      )
    );
  }

  const taskReviewMatch =
    path.match(
      /^\/admin\/tasks\/([^/]+)\/(approve|reject)$/
    );

  if (
    method === "POST" &&
    taskReviewMatch
  ) {
    const submissionId = decodeURIComponent(
      taskReviewMatch[1]
    );

    const action = taskReviewMatch[2];

    const body = await readJson(request);

    if (action === "approve") {
      return jsonResponse(
        await approveTaskSubmission(
          env,
          CONFIG,
          submissionId,
          auth.uid
        )
      );
    }

    return jsonResponse(
      await rejectTaskSubmission(
        env,
        CONFIG,
        submissionId,
        auth.uid,
        body.reason || "Task rejected by administrator."
      )
    );
  }

  /* ---------------- ADMIN REGISTRATION PAYMENTS ---------------- */

  if (
    method === "GET" &&
    (
      path === "/admin/payments" ||
      path === "/admin/registration-payments"
    )
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "registrationPayments"
      )
    );
  }

  const registrationPaymentMatch =
    path.match(
      /^\/admin\/(?:payments|registration-payments)\/([^/]+)\/(approve|reject)$/
    );

  if (
    method === "POST" &&
    registrationPaymentMatch
  ) {
    const paymentId = decodeURIComponent(
      registrationPaymentMatch[1]
    );

    const action = registrationPaymentMatch[2];

    const body = await readJson(request);

    return jsonResponse(
      await reviewRegistrationPayment(
        env,
        CONFIG,
        paymentId,
        action,
        auth.uid,
        body.reason || ""
      )
    );
  }

  /* ---------------- ADMIN WITHDRAWALS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/withdrawals"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "withdrawals"
      )
    );
  }

  const withdrawalReviewMatch =
    path.match(
      /^\/admin\/withdrawals\/([^/]+)\/(approve|reject)$/
    );

  if (
    method === "POST" &&
    withdrawalReviewMatch
  ) {
    const withdrawalId = decodeURIComponent(
      withdrawalReviewMatch[1]
    );

    const action = withdrawalReviewMatch[2];

    const body = await readJson(request);

    if (action === "approve") {
      return jsonResponse(
        await approveWithdrawal(
          env,
          CONFIG,
          withdrawalId,
          auth.uid
        )
      );
    }

    return jsonResponse(
      await rejectWithdrawal(
        env,
        CONFIG,
        withdrawalId,
        auth.uid,
        body.reason || "Withdrawal rejected by administrator."
      )
    );
  }

  /* ---------------- ADMIN USERS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/users"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "users"
      )
    );
  }

  const userStatusMatch =
    path.match(
      /^\/admin\/users\/([^/]+)\/(activate|suspend|block|unblock)$/
    );

  if (
    method === "POST" &&
    userStatusMatch
  ) {
    const targetUid = decodeURIComponent(
      userStatusMatch[1]
    );

    const action = userStatusMatch[2];

    if (targetUid === auth.uid) {
      throw new HttpError(
        400,
        "You cannot change your own administrator account status."
      );
    }

    return jsonResponse(
      await handleAdminUserStatus(
        env,
        CONFIG,
        targetUid,
        action,
        auth.uid
      )
    );
  }

  /* ---------------- ADMIN REFERRALS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/referrals"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "referrals"
      )
    );
  }

  if (
    method === "GET" &&
    path === "/admin/referral-commissions"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "referralCommissions"
      )
    );
  }

  /* ---------------- ADMIN DEPOSITS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/deposits"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "payments"
      )
    );
  }

  /* ---------------- ADMIN NOTIFICATIONS ---------------- */

  if (
    method === "GET" &&
    path === "/admin/notifications"
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "notifications"
      )
    );
  }

  /* ---------------- ADMIN ACTIVITY LOGS ---------------- */

  if (
    method === "GET" &&
    (
      path === "/admin/logs" ||
      path === "/admin/activity-logs"
    )
  ) {
    return jsonResponse(
      await handleAdminCollection(
        env,
        CONFIG,
        "adminLogs"
      )
    );
  }

  /* ---------------- ADMIN OVERVIEW ---------------- */

  if (
    method === "GET" &&
    path === "/admin/overview"
  ) {
    return jsonResponse(
      await handleAdminOverview(
        env,
        CONFIG
      )
    );
  }

  /* ---------------- ADMIN PROFILE ---------------- */

  if (
    method === "GET" &&
    path === "/admin/profile"
  ) {
    const adminProfile = await getDocument(
      env,
      CONFIG,
      "users",
      auth.uid
    );

    return jsonResponse({
      success: true,
      admin: {
        uid: auth.uid,
        email: auth.email,
        name:
          adminProfile?.fullName ||
          adminProfile?.name ||
          "GAEL TECH Administrator",
        role: "admin"
      }
    });
  }

  /* ---------------- UNKNOWN ADMIN ROUTE ---------------- */

  if (path.startsWith("/admin/")) {
    throw new HttpError(
      404,
      "Administrator endpoint not found."
    );
  }

  /* ---------------- UNKNOWN ROUTE ---------------- */

  throw new HttpError(
    404,
    "API endpoint not found."
  );

} catch (error) {
  console.error(
    "GAEL TECH API ERROR:",
    error?.message || error
  );

  const status =
    error instanceof HttpError
      ? error.status
      : 500;

  return jsonResponse({
    success: false,
    error:
      status === 500
        ? "Internal server error."
        : error.message
  }, status);
}
},

async scheduled(event, env, ctx) {
  // Reserved for future scheduled maintenance.
}

};

export default {
  async fetch(request, env, ctx) {
    return worker.fetch(request, env, ctx);
  },

  async scheduled(event, env, ctx) {
    return worker.scheduled(event, env, ctx);
  }
};

  
