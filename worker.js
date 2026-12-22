
/* =========================================================
   GAEL TECH WORKER v9.1
   PART 1/5
   CONFIGURATION, SECURITY AND CORE UTILITIES
   ========================================================= */

const CONFIG = {
  VERSION: "9.1",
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
    ADMIN_LOGS: "adminLogs",
    NOTIFICATIONS: "notifications",
    PAYMENTS: "payments"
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

  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    "Vary": "Origin"
  };

  return new Response(
    status === 204 ? null : JSON.stringify(data),
    { status, headers }
  );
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

    if (first < 128) return first;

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

  if (certBytes[offset] === 0xa0) {
    readTag();
  }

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
   EMAIL VERIFICATION IS NOT REQUIRED.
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

  if (header.alg !== "RS256" || !header.kid) {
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
   Email verification is not checked for either role.
   ========================================================= */

function requireAdmin(user) {
  if (user.email !== CONFIG.ADMIN_EMAIL) {
    throw failure(
      "Administrator access denied.",
      "FORBIDDEN"
    );
  }
}

/* =========================================================
   END OF PART 1/5
   ========================================================= */
/* =========================================================
   GAEL TECH WORKER v9.1
   PART 2/5
   FIREBASE ADMIN AND FIRESTORE UTILITIES
   ========================================================= */

/* =========================================================
   1. BASE64URL ENCODING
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
   2. GOOGLE SERVICE ACCOUNT JWT
   ========================================================= */

async function getServiceAccount(env) {
  const secret = env.FIREBASE_SERVICE_ACCOUNT;

  if (!secret) {
    throw failure(
      "Firebase service account is not configured."
    );
  }

  try {
    return typeof secret === "string"
      ? JSON.parse(secret)
      : secret;
  } catch {
    throw failure(
      "Firebase service account configuration is invalid."
    );
  }
}

/* =========================================================
   3. FIREBASE ADMIN ACCESS TOKEN
   ========================================================= */

async function getFirebaseAdminToken(env) {
  if (
    serviceTokenCache.token &&
    Date.now() < serviceTokenCache.expiry
  ) {
    return serviceTokenCache.token;
  }

  const account = await getServiceAccount(env);

  if (
    !account.client_email ||
    !account.private_key
  ) {
    throw failure(
      "Firebase service account credentials are incomplete."
    );
  }

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const issuedAt = Math.floor(Date.now() / 1000);

  const claims = {
    iss: account.client_email,
    scope:
      "https://www.googleapis.com/auth/datastore",
    aud: GOOGLE_TOKEN_URL,
    iat: issuedAt,
    exp: issuedAt + 3600
  };

  const unsignedToken =
    `${stringToBase64Url(JSON.stringify(header))}.` +
    `${stringToBase64Url(JSON.stringify(claims))}`;

  const privateKeyPem = account.private_key
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const privateKeyBytes = Uint8Array.from(
    atob(privateKeyPem),
    character => character.charCodeAt(0)
  );

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    privateKeyBytes,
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
    encoder.encode(unsignedToken)
  );

  const assertion =
    `${unsignedToken}.${bytesToBase64Url(
      new Uint8Array(signature)
    )}`;

  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type:
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    console.error("Google token error:", result);

    throw failure(
      "Unable to authenticate with Firebase Admin."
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
   4. FIRESTORE REQUEST
   ========================================================= */

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const token = await getFirebaseAdminToken(env);

  const response = await fetch(
    `${FIRESTORE_ROOT}/${path}`,
    {
      ...options,
      headers: {
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const textBody = await response.text();

  let result = {};

  if (textBody) {
    try {
      result = JSON.parse(textBody);
    } catch {
      throw failure(
        "Firebase returned an invalid response."
      );
    }
  }

  if (!response.ok) {
    console.error(
      "Firestore error:",
      response.status,
      result
    );

    if (response.status === 404) {
      return null;
    }

    throw failure(
      result.error?.message ||
      "Firebase database request failed."
    );
  }

  return result;
}

/* =========================================================
   5. FIRESTORE VALUE CONVERSION
   ========================================================= */

function firestoreEncode(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    if (Number.isInteger(value)) {
      return {
        integerValue: String(value)
      };
    }

    return {
      doubleValue: value
    };
  }

  if (typeof value === "string") {
    return {
      stringValue: value
    };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(firestoreEncode)
      }
    };
  }

  if (typeof value === "object") {
    const fields = {};

    for (const [key, item] of Object.entries(value)) {
      fields[key] = firestoreEncode(item);
    }

    return {
      mapValue: { fields }
    };
  }

  return {
    stringValue: String(value)
  };
}

function firestoreDecode(value) {
  if (!value) return null;

  if ("nullValue" in value) return null;
  if ("stringValue" in value) return value.stringValue;
  if ("booleanValue" in value) return value.booleanValue;

  if ("integerValue" in value) {
    return Number(value.integerValue);
  }

  if ("doubleValue" in value) {
    return Number(value.doubleValue);
  }

  if ("timestampValue" in value) {
    return value.timestampValue;
  }

  if ("arrayValue" in value) {
    return (
      value.arrayValue.values || []
    ).map(firestoreDecode);
  }

  if ("mapValue" in value) {
    return firestoreDecodeFields(
      value.mapValue.fields || {}
    );
  }

  return null;
}

function firestoreDecodeFields(fields = {}) {
  const result = {};

  for (const [key, value] of Object.entries(fields)) {
    result[key] = firestoreDecode(value);
  }

  return result;
}

function firestoreEncodeFields(data = {}) {
  const fields = {};

  for (const [key, value] of Object.entries(data)) {
    if (value !== undefined) {
      fields[key] = firestoreEncode(value);
    }
  }

  return fields;
}

/* =========================================================
   6. DOCUMENT PATH HELPERS
   ========================================================= */

function documentPath(collection, documentId) {
  if (
    !/^[a-zA-Z0-9_-]+$/.test(collection) ||
    !/^[a-zA-Z0-9_-]+$/.test(documentId)
  ) {
    throw failure(
      "Invalid Firestore document path.",
      "INVALID_INPUT"
    );
  }

  return `${collection}/${documentId}`;
}

/* =========================================================
   7. GET DOCUMENT
   ========================================================= */

async function getDocument(
  env,
  collection,
  documentId
) {
  const path = documentPath(
    collection,
    documentId
  );

  const document = await firestoreRequest(
    env,
    path
  );

  if (!document) return null;

  return {
    id: document.name.split("/").pop(),
    ...firestoreDecodeFields(document.fields || {})
  };
}

/* =========================================================
   8. CREATE DOCUMENT
   ========================================================= */

async function createDocument(
  env,
  collection,
  documentId,
  data
) {
  const path = documentPath(
    collection,
    documentId
  );

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "PATCH",
      headers: {
        "If-None-Match": "*"
      },
      body: JSON.stringify({
        fields: firestoreEncodeFields(data)
      })
    }
  );

  return {
    id: documentId,
    ...data,
    _name: result?.name || null
  };
}

/* =========================================================
   9. UPDATE DOCUMENT
   ========================================================= */

async function updateDocument(
  env,
  collection,
  documentId,
  data
) {
  const path = documentPath(
    collection,
    documentId
  );

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields: firestoreEncodeFields(data)
      })
    }
  );

  return {
    id: documentId,
    ...data,
    _name: result?.name || null
  };
}

/* =========================================================
   10. DELETE DOCUMENT
   ========================================================= */

async function deleteDocument(
  env,
  collection,
  documentId
) {
  const path = documentPath(
    collection,
    documentId
  );

  await firestoreRequest(
    env,
    path,
    {
      method: "DELETE"
    }
  );

  return {
    success: true,
    id: documentId
  };
}

/* =========================================================
   11. LIST COLLECTION DOCUMENTS
   ========================================================= */

async function listDocuments(
  env,
  collection,
  pageSize = 100
) {
  const safePageSize = Math.min(
    Math.max(Number(pageSize) || 100, 1),
    200
  );

  const result = await firestoreRequest(
    env,
    `${collection}?pageSize=${safePageSize}`
  );

  if (!result || !result.documents) {
    return [];
  }

  return result.documents.map(document => ({
    id: document.name.split("/").pop(),
    ...firestoreDecodeFields(document.fields || {})
  }));
}

/* =========================================================
   12. USER PROFILE HELPERS
   ========================================================= */

async function getUserProfile(env, uid) {
  return getDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );
}

async function saveUserProfile(env, uid, data) {
  return updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      ...data,
      updatedAt: nowIso()
    }
  );
}

/* =========================================================
   13. ADMIN ACTIVITY LOG
   ========================================================= */

async function writeAdminLog(
  env,
  admin,
  action,
  targetId = "",
  details = {}
) {
  const logId = randomId("LOG_");

  return createDocument(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    logId,
    {
      adminUid: admin.uid,
      adminEmail: admin.email,
      action,
      targetId,
      details,
      createdAt: nowIso()
    }
  );
}

/* =========================================================
   14. ADMIN COLLECTION HELPERS
   ========================================================= */

async function handleAdminCollection(
  env,
  collection
) {
  const allowedCollections = Object.values(
    CONFIG.COLLECTIONS
  );

  if (!allowedCollections.includes(collection)) {
    throw failure(
      "Collection not allowed.",
      "FORBIDDEN"
    );
  }

  return listDocuments(env, collection, 200);
}

/* =========================================================
   END OF PART 2/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.1
   PART 3/5
   MEMBER SYSTEM AND TASK MANAGEMENT
   ========================================================= */

/* =========================================================
   1. ACCOUNT STATUS HELPERS
   ========================================================= */

function isAccountBlocked(profile) {
  if (!profile) return true;

  const status = String(
    profile.status || ""
  ).toLowerCase();

  return (
    status === "blocked" ||
    status === "suspended" ||
    status === "disabled" ||
    profile.isBlocked === true ||
    profile.isSuspended === true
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
    registrationStatus === "approved"
  );
}

/* =========================================================
   2. REQUIRE ACTIVE MEMBER
   Email verification is not required.
   ========================================================= */

async function requireActiveMember(env, user) {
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
   3. MEMBER RECORDS
   ========================================================= */

async function getMemberRecords(
  env,
  collection,
  uid
) {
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

/* =========================================================
   4. MEMBER TASK COUNT TODAY
   ========================================================= */

async function getMemberApprovedTasksToday(
  env,
  uid
) {
  const submissions = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    uid
  );

  const today = utcDayKey();

  return submissions.filter(submission => {
    if (
      String(submission.status || "").toLowerCase()
      !== "approved"
    ) {
      return false;
    }

    const approvalDate = String(
      submission.approvedAt ||
      submission.createdAt ||
      ""
    ).slice(0, 10);

    return approvalDate === today;
  }).length;
}

/* =========================================================
   5. MEMBER BALANCE
   ========================================================= */

async function getMemberBalance(env, uid) {
  const profile = await getUserProfile(
    env,
    uid
  );

  return {
    cashBalance: toNumber(
      profile?.cashBalance,
      0
    ),

    pointsBalance: toNumber(
      profile?.pointsBalance,
      0
    ),

    referralBalance: toNumber(
      profile?.referralBalance,
      0
    )
  };
}

/* =========================================================
   6. MEMBER DASHBOARD DATA
   ========================================================= */

async function handleMember(env, user) {
  const profile = await requireActiveMember(
    env,
    user
  );

  const balances = await getMemberBalance(
    env,
    user.uid
  );

  const approvedTasksToday =
    await getMemberApprovedTasksToday(
      env,
      user.uid
    );

  const remainingTasks = Math.max(
    0,
    CONFIG.MAX_APPROVED_TASKS_PER_DAY -
    approvedTasksToday
  );

  const referrals = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    user.uid
  );

  const transactions = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    user.uid
  );

  const withdrawals = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    user.uid
  );

  const submissions = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    user.uid
  );

  return success({
    user: {
      uid: user.uid,
      email: user.email,
      name: profile.name || user.name || "",
      phone: profile.phone || user.phoneNumber || "",
      referralCode: profile.referralCode || "",
      status: profile.status,
      paymentStatus: profile.paymentStatus,
      registrationStatus: profile.registrationStatus
    },

    balances,

    stats: {
      referrals: referrals.length,
      approvedTasksToday,
      remainingTasks,
      maximumDailyTasks:
        CONFIG.MAX_APPROVED_TASKS_PER_DAY
    },

    commissions: {
      level1: CONFIG.REFERRAL_COMMISSIONS[1],
      level2: CONFIG.REFERRAL_COMMISSIONS[2],
      level3: CONFIG.REFERRAL_COMMISSIONS[3]
    },

    tasks: submissions.slice(0, 30),
    transactions: transactions.slice(0, 30),
    withdrawals: withdrawals.slice(0, 30),

    serverTime: nowIso()
  });
}

/* =========================================================
   7. CAMPAIGN HELPERS
   ========================================================= */

async function getAvailableCampaigns(env) {
  const campaigns = await listDocuments(
    env,
    CONFIG.COLLECTIONS.CAMPAIGNS,
    200
  );

  return campaigns.filter(campaign => {
    const status = String(
      campaign.status || ""
    ).toLowerCase();

    return (
      campaign.active === true ||
      status === "active"
    );
  });
}

/* =========================================================
   8. MEMBER CAMPAIGNS
   ========================================================= */

async function handleMemberCampaigns(env) {
  const campaigns = await getAvailableCampaigns(
    env
  );

  return success({
    campaigns
  });
}

/* =========================================================
   9. CREATE TASK SUBMISSION
   ========================================================= */

async function createTaskSubmission(
  env,
  user,
  body
) {
  const profile = await requireActiveMember(
    env,
    user
  );

  const campaignId = cleanString(
    body.campaignId,
    150
  );

  requireValue(
    campaignId,
    "A campaign ID is required."
  );

  const campaigns = await getAvailableCampaigns(
    env
  );

  const campaign = campaigns.find(
    item => item.id === campaignId
  );

  if (!campaign) {
    throw failure(
      "This task is not available.",
      "NOT_FOUND"
    );
  }

  const submissions = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    user.uid
  );

  const alreadySubmitted = submissions.some(
    submission =>
      submission.campaignId === campaignId &&
      ["pending", "approved"].includes(
        String(submission.status || "").toLowerCase()
      )
  );

  if (alreadySubmitted) {
    throw failure(
      "You have already submitted this task.",
      "CONFLICT"
    );
  }

  const approvedToday =
    await getMemberApprovedTasksToday(
      env,
      user.uid
    );

  if (
    approvedToday >=
    CONFIG.MAX_APPROVED_TASKS_PER_DAY
  ) {
    throw failure(
      "You have reached the daily task reward limit.",
      "LIMIT_REACHED"
    );
  }

  const submissionId = randomId("TASK_");

  const submission = {
    uid: user.uid,
    userId: user.uid,
    campaignId,
    campaignTitle: campaign.title || "",
    status: "pending",
    rewardPoints: CONFIG.TASK_REWARD_POINTS,
    submittedAt: nowIso(),
    createdAt: nowIso(),
    memberName: profile.name || user.name || ""
  };

  await createDocument(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    submission
  );

  return success({
    message: "Your task submission has been received.",
    submissionId,
    submission
  });
}

/* =========================================================
   10. ADMIN TASK REVIEW
   ========================================================= */

async function approveTaskSubmission(
  env,
  admin,
  submissionId
) {
  const submission = await getDocument(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId
  );

  if (!submission) {
    throw failure(
      "Task submission not found.",
      "NOT_FOUND"
    );
  }

  if (submission.status !== "pending") {
    throw failure(
      "This task has already been reviewed.",
      "CONFLICT"
    );
  }

  const member = await getUserProfile(
    env,
    submission.uid
  );

  if (!member) {
    throw failure(
      "Member account not found.",
      "NOT_FOUND"
    );
  }

  if (isAccountBlocked(member)) {
    throw failure(
      "Cannot approve tasks for a blocked account.",
      "FORBIDDEN"
    );
  }

  if (!isAccountApproved(member)) {
    throw failure(
      "Member account is not active.",
      "FORBIDDEN"
    );
  }

  const approvedToday =
    await getMemberApprovedTasksToday(
      env,
      submission.uid
    );

  if (
    approvedToday >=
    CONFIG.MAX_APPROVED_TASKS_PER_DAY
  ) {
    throw failure(
      "The member has reached the daily task reward limit.",
      "LIMIT_REACHED"
    );
  }

  const points = CONFIG.TASK_REWARD_POINTS;

  const currentPoints = toNumber(
    member.pointsBalance,
    0
  );

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    submission.uid,
    {
      pointsBalance: currentPoints + points,
      updatedAt: nowIso()
    }
  );

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    {
      status: "approved",
      rewardPoints: points,
      approvedAt: nowIso(),
      approvedBy: admin.uid
    }
  );

  const ledgerId = randomId("POINTS_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.POINTS_LEDGER,
    ledgerId,
    {
      uid: submission.uid,
      userId: submission.uid,
      submissionId,
      type: "task_reward",
      points,
      createdAt: nowIso(),
      description: "Approved task reward"
    }
  );

  await writeAdminLog(
    env,
    admin,
    "TASK_APPROVED",
    submissionId,
    {
      memberUid: submission.uid,
      points
    }
  );

  return success({
    message: "Task approved successfully.",
    pointsAwarded: points
  });
}

/* =========================================================
   11. REJECT TASK SUBMISSION
   ========================================================= */

async function rejectTaskSubmission(
  env,
  admin,
  submissionId,
  reason = ""
) {
  const submission = await getDocument(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId
  );

  if (!submission) {
    throw failure(
      "Task submission not found.",
      "NOT_FOUND"
    );
  }

  if (submission.status !== "pending") {
    throw failure(
      "This task has already been reviewed.",
      "CONFLICT"
    );
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    {
      status: "rejected",
      rejectionReason: cleanString(reason, 500),
      rejectedAt: nowIso(),
      rejectedBy: admin.uid
    }
  );

  await writeAdminLog(
    env,
    admin,
    "TASK_REJECTED",
    submissionId,
    {
      memberUid: submission.uid,
      reason: cleanString(reason, 500)
    }
  );

  return success({
    message: "Task rejected successfully."
  });
}

/* =========================================================
   END OF PART 3/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.1
   PART 4/5
   REGISTRATION PAYMENTS, REFERRALS AND WITHDRAWALS
   ========================================================= */

/* =========================================================
   1. REGISTRATION PAYMENT SUBMISSION
   Email verification is not required.
   ========================================================= */

async function handleRegistrationPayment(env, user, body) {
  const profile = await getUserProfile(env, user.uid);

  if (!profile) {
    throw failure("Member account was not found.", "NOT_FOUND");
  }

  if (isAccountBlocked(profile)) {
    throw failure("Your account is suspended or blocked.", "FORBIDDEN");
  }

  if (isAccountApproved(profile)) {
    throw failure("Your account is already active.", "CONFLICT");
  }

  const method = cleanString(body.method, 50);
  const transactionReference = cleanString(
    body.transactionReference || body.reference,
    150
  );

  requireValue(method, "Please select a payment method.");
  requireValue(
    transactionReference,
    "Please provide your payment transaction reference."
  );

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Unsupported payment method.", "INVALID_INPUT");
  }

  const existingPayments = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    user.uid
  );

  const pendingPayment = existingPayments.find(
    payment =>
      String(payment.status || "").toLowerCase() === "pending"
  );

  if (pendingPayment) {
    throw failure(
      "You already have a registration payment awaiting review.",
      "CONFLICT"
    );
  }

  const paymentId = randomId("REGPAY_");

  const payment = {
    uid: user.uid,
    userId: user.uid,
    amount: CONFIG.REGISTRATION_FEE_FC,
    currency: "FC",
    method,
    transactionReference,
    status: "pending",
    createdAt: nowIso()
  };

  await createDocument(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    payment
  );

  await saveUserProfile(env, user.uid, {
    paymentStatus: "pending",
    registrationStatus: "pending",
    status: "pending"
  });

  return success({
    message: "Your registration payment has been submitted for review.",
    paymentId,
    payment
  });
}

/* =========================================================
   2. REGISTRATION PAYMENT REVIEW
   ========================================================= */

async function reviewRegistrationPayment(
  env,
  admin,
  paymentId,
  decision,
  reason = ""
) {
  const payment = await getDocument(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId
  );

  if (!payment) {
    throw failure("Registration payment not found.", "NOT_FOUND");
  }

  if (String(payment.status || "").toLowerCase() !== "pending") {
    throw failure(
      "This registration payment has already been reviewed.",
      "CONFLICT"
    );
  }

  const uid = payment.uid || payment.userId;

  if (!uid) {
    throw failure("Payment has no associated member.", "INVALID_INPUT");
  }

  const profile = await getUserProfile(env, uid);

  if (!profile) {
    throw failure("Member account not found.", "NOT_FOUND");
  }

  if (isAccountBlocked(profile)) {
    throw failure(
      "This member account is blocked or suspended.",
      "FORBIDDEN"
    );
  }

  const normalizedDecision = String(decision || "").toLowerCase();

  if (normalizedDecision === "approve") {
    await updateDocument(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      paymentId,
      {
        status: "approved",
        reviewedAt: nowIso(),
        reviewedBy: admin.uid
      }
    );

    await saveUserProfile(env, uid, {
      paymentStatus: "approved",
      registrationStatus: "approved",
      status: "active",
      activatedAt: nowIso()
    });

    await distributeReferralCommissions(env, uid);

    await writeAdminLog(
      env,
      admin,
      "REGISTRATION_PAYMENT_APPROVED",
      paymentId,
      {
        memberUid: uid,
        amount: payment.amount
      }
    );

    return success({
      message: "Registration payment approved. Member account activated."
    });
  }

  if (normalizedDecision === "reject") {
    await updateDocument(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      paymentId,
      {
        status: "rejected",
        rejectionReason: cleanString(reason, 500),
        reviewedAt: nowIso(),
        reviewedBy: admin.uid
      }
    );

    await saveUserProfile(env, uid, {
      paymentStatus: "rejected",
      registrationStatus: "pending",
      status: "pending"
    });

    await writeAdminLog(
      env,
      admin,
      "REGISTRATION_PAYMENT_REJECTED",
      paymentId,
      {
        memberUid: uid,
        reason: cleanString(reason, 500)
      }
    );

    return success({
      message: "Registration payment rejected."
    });
  }

  throw failure(
    "Decision must be approve or reject.",
    "INVALID_INPUT"
  );
}

/* =========================================================
   3. REFERRAL CODE GENERATION
   ========================================================= */

function generateReferralCode() {
  const characters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const random = new Uint8Array(12);

  crypto.getRandomValues(random);

  let code = "GT";

  for (const value of random) {
    code += characters[value % characters.length];
  }

  return code;
}

async function ensureReferralCode(env, uid) {
  const profile = await getUserProfile(env, uid);

  if (!profile) {
    throw failure("Member account not found.", "NOT_FOUND");
  }

  if (profile.referralCode) {
    return profile.referralCode;
  }

  for (let attempt = 0; attempt < 5; attempt++) {
    const code = generateReferralCode();

    const existing = await getDocument(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      code
    );

    if (existing) continue;

    await createDocument(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      code,
      {
        uid,
        createdAt: nowIso()
      }
    );

    await saveUserProfile(env, uid, {
      referralCode: code
    });

    return code;
  }

  throw failure("Unable to generate a referral code.");
}

/* =========================================================
   4. REFERRAL REGISTRATION
   ========================================================= */

async function registerReferral(
  env,
  newUserUid,
  referralCode
) {
  const code = cleanString(referralCode, 50).toUpperCase();

  if (!code) return null;

  const referralCodeRecord = await getDocument(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    code
  );

  if (!referralCodeRecord?.uid) {
    throw failure(
      "Invalid referral code.",
      "INVALID_INPUT"
    );
  }

  const referrerUid = referralCodeRecord.uid;

  if (referrerUid === newUserUid) {
    throw failure(
      "You cannot use your own referral code.",
      "INVALID_INPUT"
    );
  }

  const existing = await getDocument(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    newUserUid
  );

  if (existing) {
    throw failure(
      "A referral has already been assigned to this account.",
      "CONFLICT"
    );
  }

  await createDocument(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    newUserUid,
    {
      uid: referrerUid,
      userId: referrerUid,
      referredUid: newUserUid,
      referralCode: code,
      status: "pending",
      createdAt: nowIso()
    }
  );

  return {
    referrerUid,
    referredUid: newUserUid
  };
}

/* =========================================================
   5. REFERRAL COMMISSION DISTRIBUTION
   ========================================================= */

async function distributeReferralCommissions(
  env,
  activatedUid
) {
  const referral = await getDocument(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    activatedUid
  );

  if (!referral) return success({ commissions: [] });

  if (referral.commissionsDistributed === true) {
    return success({
      message: "Referral commissions were already distributed.",
      commissions: []
    });
  }

  const commissions = [];
  let currentUid = referral.uid || referral.userId;

  for (let level = 1; level <= 3; level++) {
    if (!currentUid || currentUid === activatedUid) break;

    const referrer = await getUserProfile(env, currentUid);

    if (!referrer || !isAccountApproved(referrer)) break;

    const amount = CONFIG.REFERRAL_COMMISSIONS[level];

    const commissionId =
      `${activatedUid}_LEVEL_${level}`;

    const existingCommission = await getDocument(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      commissionId
    );

    if (!existingCommission) {
      const currentBalance = toNumber(
        referrer.referralBalance,
        0
      );

      await saveUserProfile(env, currentUid, {
        referralBalance: currentBalance + amount
      });

      await createDocument(
        env,
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        commissionId,
        {
          uid: currentUid,
          userId: currentUid,
          referredUid: activatedUid,
          level,
          amount,
          currency: "FC",
          status: "approved",
          createdAt: nowIso()
        }
      );

      commissions.push({
        uid: currentUid,
        level,
        amount
      });
    }

    const nextReferral = await getDocument(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      currentUid
    );

    currentUid =
      nextReferral?.uid ||
      nextReferral?.userId ||
      null;
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    activatedUid,
    {
      status: "active",
      commissionsDistributed: true,
      commissionsDistributedAt: nowIso()
    }
  );

  return success({ commissions });
}

/* =========================================================
   6. WITHDRAWAL REQUEST
   ========================================================= */

async function createWithdrawal(
  env,
  user,
  body
) {
  const profile = await requireActiveMember(env, user);

  const amount = assertPositiveAmount(
    body.amount,
    "Withdrawal amount"
  );

  if (amount < CONFIG.MIN_WITHDRAWAL_FC) {
    throw failure(
      `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL_FC} FC.`,
      "INVALID_INPUT"
    );
  }

  const method = cleanString(body.method, 50);
  const accountNumber = cleanString(
    body.accountNumber || body.phone,
    100
  );

  requireValue(method, "Please select a withdrawal method.");
  requireValue(accountNumber, "Please enter your payment number.");

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Unsupported withdrawal method.", "INVALID_INPUT");
  }

  const balance = toNumber(profile.cashBalance, 0);

  if (amount > balance) {
    throw failure(
      "Insufficient available cash balance.",
      "INSUFFICIENT_FUNDS"
    );
  }

  const pendingWithdrawals = await getMemberRecords(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    user.uid
  );

  const hasPending = pendingWithdrawals.some(
    item =>
      String(item.status || "").toLowerCase() === "pending"
  );

  if (hasPending) {
    throw failure(
      "You already have a pending withdrawal request.",
      "CONFLICT"
    );
  }

  const withdrawalId = randomId("WITH_");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      uid: user.uid,
      userId: user.uid,
      amount,
      currency: "FC",
      method,
      accountNumber,
      status: "pending",
      createdAt: nowIso()
    }
  );

  await saveUserProfile(env, user.uid, {
    cashBalance: balance - amount
  });

  await createDocument(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    randomId("TX_"),
    {
      uid: user.uid,
      userId: user.uid,
      type: "withdrawal_request",
      amount,
      currency: "FC",
      status: "pending",
      referenceId: withdrawalId,
      createdAt: nowIso()
    }
  );

  return success({
    message: "Withdrawal request submitted successfully.",
    withdrawalId,
    amount
  });
}

/* =========================================================
   7. ADMIN WITHDRAWAL REVIEW
   ========================================================= */

async function reviewWithdrawal(
  env,
  admin,
  withdrawalId,
  decision,
  reason = ""
) {
  const withdrawal = await getDocument(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  if (!withdrawal) {
    throw failure("Withdrawal not found.", "NOT_FOUND");
  }

  if (withdrawal.status !== "pending") {
    throw failure(
      "This withdrawal has already been reviewed.",
      "CONFLICT"
    );
  }

  const uid = withdrawal.uid || withdrawal.userId;
  const profile = await getUserProfile(env, uid);

  if (!profile) {
    throw failure("Member account not found.", "NOT_FOUND");
  }

  const normalizedDecision = String(decision || "").toLowerCase();

  if (normalizedDecision === "approve") {
    await updateDocument(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      withdrawalId,
      {
        status: "approved",
        reviewedAt: nowIso(),
        reviewedBy: admin.uid,
        transferNotice:
          "Approved. Payment transfer must be completed manually."
      }
    );

    await writeAdminLog(
      env,
      admin,
      "WITHDRAWAL_APPROVED",
      withdrawalId,
      { memberUid: uid, amount: withdrawal.amount }
    );

    return success({
      message: "Withdrawal approved. Transfer must be completed manually."
    });
  }

  if (normalizedDecision === "reject") {
    const currentBalance = toNumber(
      profile.cashBalance,
      0
    );

    await saveUserProfile(env, uid, {
      cashBalance:
        currentBalance + toNumber(withdrawal.amount, 0)
    });

    await updateDocument(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      withdrawalId,
      {
        status: "rejected",
        rejectionReason: cleanString(reason, 500),
        reviewedAt: nowIso(),
        reviewedBy: admin.uid
      }
    );

    await writeAdminLog(
      env,
      admin,
      "WITHDRAWAL_REJECTED",
      withdrawalId,
      { memberUid: uid, reason }
    );

    return success({
      message: "Withdrawal rejected. Funds returned to member balance."
    });
  }

  throw failure(
    "Decision must be approve or reject.",
    "INVALID_INPUT"
  );
}

/* =========================================================
   END OF PART 4/5
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v9.1
   PART 5/5
   API ROUTES, ADMIN PANEL AND WORKER ENTRY POINT
   ========================================================= */

/* =========================================================
   1. ADMIN OVERVIEW
   ========================================================= */

async function handleAdminOverview(env) {
  const [
    users,
    withdrawals,
    registrationPayments,
    referrals,
    campaigns,
    submissions
  ] = await Promise.all([
    listDocuments(env, CONFIG.COLLECTIONS.USERS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.WITHDRAWALS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.REFERRALS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.CAMPAIGNS, 200),
    listDocuments(env, CONFIG.COLLECTIONS.TASK_SUBMISSIONS, 200)
  ]);

  const activeUsers = users.filter(
    user => isAccountApproved(user)
  );

  const suspendedUsers = users.filter(
    user => isAccountBlocked(user)
  );

  const pendingPayments = registrationPayments.filter(
    item => item.status === "pending"
  );

  const pendingWithdrawals = withdrawals.filter(
    item => item.status === "pending"
  );

  return success({
    overview: {
      totalUsers: users.length,
      activeUsers: activeUsers.length,
      suspendedUsers: suspendedUsers.length,
      totalReferrals: referrals.length,
      totalWithdrawals: withdrawals.length,
      pendingWithdrawals: pendingWithdrawals.length,
      pendingRegistrationPayments: pendingPayments.length,
      totalCampaigns: campaigns.length,
      pendingTasks: submissions.filter(
        item => item.status === "pending"
      ).length
    },

    recentUsers: users.slice(-10).reverse(),
    recentWithdrawals: withdrawals.slice(-10).reverse(),
    recentPayments: registrationPayments.slice(-10).reverse()
  });
}

/* =========================================================
   2. ADMIN USER STATUS MANAGEMENT
   ========================================================= */

async function handleAdminUserStatus(
  env,
  admin,
  uid,
  body
) {
  const user = await getUserProfile(env, uid);

  if (!user) {
    throw failure("User not found.", "NOT_FOUND");
  }

  const status = String(body.status || "").toLowerCase();

  const allowedStatuses = [
    "active",
    "suspended",
    "blocked",
    "pending"
  ];

  if (!allowedStatuses.includes(status)) {
    throw failure(
      "Invalid account status.",
      "INVALID_INPUT"
    );
  }

  if (
    status === "active" &&
    !(
      String(user.paymentStatus).toLowerCase() === "approved" &&
      String(user.registrationStatus).toLowerCase() === "approved"
    )
  ) {
    throw failure(
      "A member cannot be activated before registration payment approval.",
      "FORBIDDEN"
    );
  }

  await saveUserProfile(env, uid, {
    status,
    isBlocked: status === "blocked",
    isSuspended: status === "suspended"
  });

  await writeAdminLog(
    env,
    admin,
    "USER_STATUS_UPDATED",
    uid,
    { status }
  );

  return success({
    message: "User status updated successfully.",
    uid,
    status
  });
}

/* =========================================================
   3. ADMIN USER DETAILS
   ========================================================= */

async function handleAdminUserDetails(env, uid) {
  const user = await getUserProfile(env, uid);

  if (!user) {
    throw failure("User not found.", "NOT_FOUND");
  }

  const [
    referrals,
    withdrawals,
    transactions,
    submissions,
    payments
  ] = await Promise.all([
    getMemberRecords(env, CONFIG.COLLECTIONS.REFERRALS, uid),
    getMemberRecords(env, CONFIG.COLLECTIONS.WITHDRAWALS, uid),
    getMemberRecords(env, CONFIG.COLLECTIONS.TRANSACTIONS, uid),
    getMemberRecords(env, CONFIG.COLLECTIONS.TASK_SUBMISSIONS, uid),
    getMemberRecords(env, CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS, uid)
  ]);

  return success({
    user,
    referrals,
    withdrawals,
    transactions,
    taskSubmissions: submissions,
    registrationPayments: payments
  });
}

/* =========================================================
   4. ADMIN COLLECTION ACCESS
   ========================================================= */

async function handleAdminCollectionRequest(
  env,
  collection
) {
  const data = await handleAdminCollection(
    env,
    collection
  );

  return success({ data });
}

/* =========================================================
   5. MAIN REQUEST ROUTER
   ========================================================= */

async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  /* ---------------- CORS PREFLIGHT ---------------- */

  if (method === "OPTIONS") {
    return jsonResponse({}, 204, request);
  }

  /* ---------------- HEALTH ---------------- */

  if (method === "GET" && path === "/health") {
    return jsonResponse({
      success: true,
      service: "GAEL TECH API",
      version: CONFIG.VERSION,
      features: [
        "firebase-authentication",
        "email-verification-not-required",
        "member-profile",
        "campaign-management",
        "task-submissions",
        "task-review",
        "daily-task-limit",
        "points-ledger",
        "registration-payment-submission",
        "registration-payment-review",
        "referral-commissions",
        "withdrawal-requests",
        "withdrawal-review",
        "admin-overview",
        "admin-user-management",
        "admin-activity-logs"
      ]
    }, 200, request);
  }

  try {
    /* ---------------- AUTHENTICATION ---------------- */

    const user = await verifyFirebaseToken(request);

    /* =================================================
       MEMBER ROUTES
       ================================================= */

    if (method === "GET" && path === "/member") {
      const result = await handleMember(env, user);
      return jsonResponse(result, 200, request);
    }

    if (
      method === "GET" &&
      path === "/member/campaigns"
    ) {
      await requireActiveMember(env, user);

      const result = await handleMemberCampaigns(env);

      return jsonResponse(result, 200, request);
    }

    if (
      method === "POST" &&
      path === "/member/tasks"
    ) {
      const body = await readJson(request);

      const result = await createTaskSubmission(
        env,
        user,
        body
      );

      return jsonResponse(result, 201, request);
    }

    if (
      method === "POST" &&
      path === "/member/registration-payment"
    ) {
      const body = await readJson(request);

      const result = await handleRegistrationPayment(
        env,
        user,
        body
      );

      return jsonResponse(result, 201, request);
    }

    if (
      method === "POST" &&
      path === "/member/withdrawals"
    ) {
      const body = await readJson(request);

      const result = await createWithdrawal(
        env,
        user,
        body
      );

      return jsonResponse(result, 201, request);
    }

    if (
      method === "GET" &&
      path === "/member/referral-code"
    ) {
      await requireActiveMember(env, user);

      const referralCode = await ensureReferralCode(
        env,
        user.uid
      );

      return jsonResponse(
        success({ referralCode }),
        200,
        request
      );
    }

    /* =================================================
       ADMIN AUTHENTICATION
       ================================================= */

    const adminRoute =
      path.startsWith("/admin");

    let admin = null;

    if (adminRoute) {
      requireAdmin(user);
      admin = user;
    }

    /* =================================================
       ADMIN OVERVIEW
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/overview"
    ) {
      const result = await handleAdminOverview(env);

      return jsonResponse(result, 200, request);
    }

    /* =================================================
       ADMIN USERS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/users"
    ) {
      const users = await listDocuments(
        env,
        CONFIG.COLLECTIONS.USERS,
        200
      );

      return jsonResponse(
        success({ users }),
        200,
        request
      );
    }

    const userDetailsMatch =
      path.match(/^\/admin\/users\/([^/]+)$/);

    if (
      method === "GET" &&
      userDetailsMatch
    ) {
      const result = await handleAdminUserDetails(
        env,
        userDetailsMatch[1]
      );

      return jsonResponse(result, 200, request);
    }

    const userStatusMatch =
      path.match(/^\/admin\/users\/([^/]+)\/status$/);

    if (
      method === "PATCH" &&
      userStatusMatch
    ) {
      const body = await readJson(request);

      const result = await handleAdminUserStatus(
        env,
        admin,
        userStatusMatch[1],
        body
      );

      return jsonResponse(result, 200, request);
    }

    /* =================================================
       ADMIN REGISTRATION PAYMENTS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/registration-payments"
    ) {
      const payments = await listDocuments(
        env,
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        200
      );

      return jsonResponse(
        success({ payments }),
        200,
        request
      );
    }

    const registrationPaymentMatch =
      path.match(
        /^\/admin\/registration-payments\/([^/]+)\/review$/
      );

    if (
      method === "POST" &&
      registrationPaymentMatch
    ) {
      const body = await readJson(request);

      const result = await reviewRegistrationPayment(
        env,
        admin,
        registrationPaymentMatch[1],
        body.decision,
        body.reason
      );

      return jsonResponse(result, 200, request);
    }

    /* =================================================
       ADMIN TASKS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/tasks"
    ) {
      const submissions = await listDocuments(
        env,
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        200
      );

      return jsonResponse(
        success({ submissions }),
        200,
        request
      );
    }

    const taskReviewMatch =
      path.match(
        /^\/admin\/tasks\/([^/]+)\/review$/
      );

    if (
      method === "POST" &&
      taskReviewMatch
    ) {
      const body = await readJson(request);

      let result;

      if (body.decision === "approve") {
        result = await approveTaskSubmission(
          env,
          admin,
          taskReviewMatch[1]
        );
      } else if (body.decision === "reject") {
        result = await rejectTaskSubmission(
          env,
          admin,
          taskReviewMatch[1],
          body.reason
        );
      } else {
        throw failure(
          "Decision must be approve or reject.",
          "INVALID_INPUT"
        );
      }

      return jsonResponse(result, 200, request);
    }

    /* =================================================
       ADMIN WITHDRAWALS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/withdrawals"
    ) {
      const withdrawals = await listDocuments(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS,
        200
      );

      return jsonResponse(
        success({ withdrawals }),
        200,
        request
      );
    }

    const withdrawalReviewMatch =
      path.match(
        /^\/admin\/withdrawals\/([^/]+)\/review$/
      );

    if (
      method === "POST" &&
      withdrawalReviewMatch
    ) {
      const body = await readJson(request);

      const result = await reviewWithdrawal(
        env,
        admin,
        withdrawalReviewMatch[1],
        body.decision,
        body.reason
      );

      return jsonResponse(result, 200, request);
    }

    /* =================================================
       ADMIN REFERRALS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/referrals"
    ) {
      const referrals = await listDocuments(
        env,
        CONFIG.COLLECTIONS.REFERRALS,
        200
      );

      const commissions = await listDocuments(
        env,
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        200
      );

      return jsonResponse(
        success({
          referrals,
          commissions
        }),
        200,
        request
      );
    }

    /* =================================================
       ADMIN DEPOSITS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/deposits"
    ) {
      const payments = await listDocuments(
        env,
        CONFIG.COLLECTIONS.PAYMENTS,
        200
      );

      return jsonResponse(
        success({ payments }),
        200,
        request
      );
    }

    /* =================================================
       ADMIN NOTIFICATIONS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/notifications"
    ) {
      const notifications = await listDocuments(
        env,
        CONFIG.COLLECTIONS.NOTIFICATIONS,
        200
      );

      return jsonResponse(
        success({ notifications }),
        200,
        request
      );
    }

    /* =================================================
       ADMIN ACTIVITY LOGS
       ================================================= */

    if (
      method === "GET" &&
      path === "/admin/activity-logs"
    ) {
      const logs = await listDocuments(
        env,
        CONFIG.COLLECTIONS.ADMIN_LOGS,
        200
      );

      return jsonResponse(
        success({ logs }),
        200,
        request
      );
    }

    /* =================================================
       ADMIN GENERIC COLLECTIONS
       ================================================= */

    const collectionMatch =
      path.match(/^\/admin\/collections\/([a-zA-Z0-9_-]+)$/);

    if (
      method === "GET" &&
      collectionMatch
    ) {
      const result = await handleAdminCollectionRequest(
        env,
        collectionMatch[1]
      );

      return jsonResponse(result, 200, request);
    }

    /* ---------------- ROUTE NOT FOUND ---------------- */

    return jsonResponse({
      success: false,
      code: "NOT_FOUND",
      message: "API route not found."
    }, 404, request);

  } catch (error) {
    return errorResponse(error, request);
  }
}

/* =========================================================
   6. CLOUDFLARE WORKER ENTRY POINT
   ========================================================= */

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env);
  },

  async scheduled(event, env, ctx) {
    console.log(
      "GAEL TECH scheduled event:",
      event?.scheduledTime || nowIso()
    );
  }
};

/* =========================================================
   END OF GAEL TECH WORKER v9.1
   ========================================================= */
