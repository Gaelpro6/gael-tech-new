
// ======================================================
// GAEL TECH WORKER v9.1
// PART 1/5 — CONFIGURATION AND CORE UTILITIES
// ======================================================

const CONFIG = {
  VERSION: "9.1",
  PROJECT_ID: "gael-tech",
  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGIN: "https://gaelpro1.github.io",

  TASK_REWARD_POINTS: 50,
  MAX_DAILY_TASKS: 3,

  REGISTRATION_FEE: 5000,
  MIN_WITHDRAWAL: 10000,

  REFERRAL_COMMISSIONS: {
    LEVEL_1: 1500,
    LEVEL_2: 750,
    LEVEL_3: 300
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
  },

  FIREBASE_CERT_URL:
    "https://www.googleapis.com/service_accounts/v1/metadata/x509/securetoken@system.gserviceaccount.com",

  GOOGLE_TOKEN_URL:
    "https://oauth2.googleapis.com/token"
};

// ======================================================
// CORS
// ======================================================

function corsHeaders(origin) {
  const allowedOrigin = CONFIG.ALLOWED_ORIGIN;

  return {
    "Access-Control-Allow-Origin":
      origin === allowedOrigin ? origin : allowedOrigin,

    "Access-Control-Allow-Methods":
      "GET, POST, PATCH, PUT, DELETE, OPTIONS",

    "Access-Control-Allow-Headers":
      "Content-Type, Authorization",

    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

// ======================================================
// JSON RESPONSE
// ======================================================

function jsonResponse(data, status = 200, origin = "") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(origin)
    }
  });
}

// ======================================================
// ERROR HANDLING
// ======================================================

function failure(message, code = "INTERNAL_ERROR") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function errorResponse(error, origin = "") {
  console.error("GAEL TECH SERVER EXCEPTION:", {
    message: error?.message,
    code: error?.code,
    stack: error?.stack
  });

  const code = error?.code || "INTERNAL_ERROR";

  const knownErrors = {
    UNAUTHENTICATED: 401,
    FORBIDDEN: 403,
    NOT_FOUND: 404,
    INVALID_INPUT: 400,
    CONFLICT: 409,
    INSUFFICIENT_FUNDS: 400,
    LIMIT_REACHED: 400
  };

  const status = knownErrors[code] || 500;

  const message = status === 500
    ? "An internal server error occurred. Please try again later."
    : error.message;

  return jsonResponse({
    success: false,
    error: message,
    code
  }, status, origin);
}

// ======================================================
// GENERAL UTILITIES
// ======================================================

function nowISO() {
  return new Date().toISOString();
}

function generateId(prefix = "GT") {
  return prefix + "_" +
    crypto.randomUUID().replace(/-/g, "");
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function normalizePhone(phone) {
  return String(phone || "")
    .replace(/[^\d+]/g, "")
    .trim();
}

function safeNumber(value, fallback = 0) {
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

// ======================================================
// BASE64URL UTILITIES
// ======================================================

function base64UrlDecode(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized.padEnd(
    Math.ceil(normalized.length / 4) * 4,
    "="
  );

  return Uint8Array.from(
    atob(padded),
    character => character.charCodeAt(0)
  );
}

function base64UrlEncode(value) {
  const bytes = new Uint8Array(value);
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeJwtPayload(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw failure("Invalid authentication token.", "UNAUTHENTICATED");
  }

  try {
    return JSON.parse(
      new TextDecoder().decode(
        base64UrlDecode(parts[1])
      )
    );
  } catch {
    throw failure("Invalid authentication token.", "UNAUTHENTICATED");
  }
}

// ======================================================
// FIREBASE CERTIFICATE CACHE
// ======================================================

let firebaseCertificatesCache = null;
let firebaseCertificatesExpiry = 0;

async function getFirebaseCertificates() {
  if (
    firebaseCertificatesCache &&
    Date.now() < firebaseCertificatesExpiry
  ) {
    return firebaseCertificatesCache;
  }

  const response = await fetch(CONFIG.FIREBASE_CERT_URL);

  if (!response.ok) {
    throw failure(
      "Unable to retrieve Firebase authentication certificates."
    );
  }

  const certificates = await response.json();

  firebaseCertificatesCache = certificates;
  firebaseCertificatesExpiry = Date.now() + 3600000;

  return certificates;
}

// ======================================================
// FIREBASE TOKEN VERIFICATION
// ======================================================

async function verifyFirebaseToken(token) {
  if (!token) {
    throw failure(
      "Authentication token is missing.",
      "UNAUTHENTICATED"
    );
  }

  const parts = token.split(".");

  if (parts.length !== 3) {
    throw failure(
      "Invalid authentication token.",
      "UNAUTHENTICATED"
    );
  }

  const header = JSON.parse(
    new TextDecoder().decode(
      base64UrlDecode(parts[0])
    )
  );

  const payload = decodeJwtPayload(token);

  if (header.alg !== "RS256" || !header.kid) {
    throw failure(
      "Unsupported authentication token.",
      "UNAUTHENTICATED"
    );
  }

  const certificates = await getFirebaseCertificates();
  const certificate = certificates[header.kid];

  if (!certificate) {
    throw failure(
      "Firebase signing certificate not found.",
      "UNAUTHENTICATED"
    );
  }

  const publicKey = await extractPublicKeyFromCertificate(
    certificate
  );

  const key = await crypto.subtle.importKey(
    "spki",
    publicKey,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signedData = new TextEncoder().encode(
    parts[0] + "." + parts[1]
  );

  const signature = base64UrlDecode(parts[2]);

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    signature,
    signedData
  );

  if (!valid) {
    throw failure(
      "Authentication token signature is invalid.",
      "UNAUTHENTICATED"
    );
  }

  const currentTime = Math.floor(Date.now() / 1000);

  if (
    payload.aud !== CONFIG.PROJECT_ID ||
    payload.iss !==
      `https://securetoken.google.com/${CONFIG.PROJECT_ID}` ||
    !payload.sub ||
    payload.sub.length > 128 ||
    !payload.exp ||
    payload.exp <= currentTime ||
    payload.iat > currentTime + 60
  ) {
    throw failure(
      "Authentication token has expired or is invalid.",
      "UNAUTHENTICATED"
    );
  }

  return {
    uid: payload.sub,
    email: normalizeEmail(payload.email),
    emailVerified: payload.email_verified === true,
    name: payload.name || "",
    phoneNumber: payload.phone_number || "",
    token: payload
  };
}

// ======================================================
// X509 CERTIFICATE PUBLIC KEY EXTRACTION
// ======================================================

function extractPublicKeyFromCertificate(pem) {
  const base64 = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s/g, "");

  const certificate = Uint8Array.from(
    atob(base64),
    character => character.charCodeAt(0)
  );

  function readLength(bytes, offset) {
    let length = bytes[offset++];

    if (length < 128) {
      return {
        length,
        offset
      };
    }

    const count = length & 127;
    length = 0;

    for (let i = 0; i < count; i++) {
      length = (length << 8) | bytes[offset++];
    }

    return {
      length,
      offset
    };
  }

  function readTlv(bytes, offset) {
    const tag = bytes[offset++];
    const result = readLength(bytes, offset);

    return {
      tag,
      start: result.offset,
      end: result.offset + result.length,
      length: result.length
    };
  }

  const certificateSequence = readTlv(certificate, 0);

  if (certificateSequence.tag !== 0x30) {
    throw failure("Invalid Firebase certificate.");
  }

  const tbs = readTlv(certificate, certificateSequence.start);

  if (tbs.tag !== 0x30) {
    throw failure("Invalid Firebase certificate structure.");
  }

  let offset = tbs.start;

  let item = readTlv(certificate, offset);

  if (item.tag === 0xa0) {
    offset = item.end;
  }

  // serial number
  item = readTlv(certificate, offset);
  offset = item.end;

  // signature algorithm
  item = readTlv(certificate, offset);
  offset = item.end;

  // issuer
  item = readTlv(certificate, offset);
  offset = item.end;

  // validity
  item = readTlv(certificate, offset);
  offset = item.end;

  // subject
  item = readTlv(certificate, offset);
  offset = item.end;

  // SubjectPublicKeyInfo
  const publicKeyInfo = readTlv(certificate, offset);

  if (publicKeyInfo.tag !== 0x30) {
    throw failure("Firebase public key is invalid.");
  }

  return certificate.slice(
    offset,
    publicKeyInfo.end
  );
}

// ======================================================
// AUTHORIZATION HELPERS
// ======================================================

function requireAdmin(user) {
  if (
    normalizeEmail(user.email) !==
    normalizeEmail(CONFIG.ADMIN_EMAIL)
  ) {
    throw failure(
      "Administrator access denied.",
      "FORBIDDEN"
    );
  }

  return user;
}

// ======================================================
// END OF PART 1/5
// NEXT: FIRESTORE SERVICE ACCOUNT AND DATABASE HELPERS
// ======================================================
// ======================================================
// GAEL TECH WORKER v9.1
// PART 2/5 — FIREBASE ADMIN AND FIRESTORE
// ======================================================

// ======================================================
// SERVICE ACCOUNT
// ======================================================

function getServiceAccount(env) {
  const secret = env.FIREBASE_SERVICE_ACCOUNT;

  if (!secret) {
    throw failure(
      "FIREBASE_SERVICE_ACCOUNT secret is missing."
    );
  }

  let account;

  try {
    account = typeof secret === "string"
      ? JSON.parse(secret)
      : secret;
  } catch {
    throw failure(
      "FIREBASE_SERVICE_ACCOUNT contains invalid JSON."
    );
  }

  if (
    !account.client_email ||
    !account.private_key ||
    !account.project_id
  ) {
    throw failure(
      "Firebase service account configuration is incomplete."
    );
  }

  if (account.project_id !== CONFIG.PROJECT_ID) {
    throw failure(
      "Firebase service account project ID does not match."
    );
  }

  return account;
}

// ======================================================
// GOOGLE SERVICE ACCOUNT TOKEN CACHE
// ======================================================

let googleAccessToken = null;
let googleAccessTokenExpiry = 0;

// ======================================================
// CREATE GOOGLE SERVICE ACCOUNT JWT
// ======================================================

async function createServiceAccountJWT(account) {
  const issuedAt = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: CONFIG.GOOGLE_TOKEN_URL,
    iat: issuedAt,
    exp: issuedAt + 3600
  };

  const encodedHeader = base64UrlEncode(
    new TextEncoder().encode(JSON.stringify(header))
  );

  const encodedPayload = base64UrlEncode(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const unsignedToken =
    encodedHeader + "." + encodedPayload;

  const privateKeyPem = account.private_key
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
    new TextEncoder().encode(unsignedToken)
  );

  return unsignedToken + "." + base64UrlEncode(signature);
}

// ======================================================
// GOOGLE OAUTH ACCESS TOKEN
// ======================================================

async function getFirebaseAdminToken(env) {
  if (
    googleAccessToken &&
    Date.now() < googleAccessTokenExpiry
  ) {
    return googleAccessToken;
  }

  const account = getServiceAccount(env);

  const assertion = await createServiceAccountJWT(account);

  const body = new URLSearchParams({
    grant_type:
      "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion
  });

  const response = await fetch(CONFIG.GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok || !result.access_token) {
    console.error("GAEL TECH GOOGLE OAUTH ERROR:", {
      status: response.status,
      error: result.error || null,
      description: result.error_description || null
    });

    throw failure(
      "Unable to authenticate with Google Firestore."
    );
  }

  googleAccessToken = result.access_token;

  googleAccessTokenExpiry =
    Date.now() +
    Math.max(
      60000,
      (safeNumber(result.expires_in, 3600) - 120) * 1000
    );

  return googleAccessToken;
}

// ======================================================
// FIRESTORE BASE URL
// ======================================================

function firestoreBaseUrl() {
  return (
    "https://firestore.googleapis.com/v1/projects/" +
    CONFIG.PROJECT_ID +
    "/databases/(default)/documents"
  );
}

// ======================================================
// FIRESTORE REQUEST
// ======================================================

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const token = await getFirebaseAdminToken(env);

  const url = firestoreBaseUrl() + "/" + path;

  const headers = {
    "Authorization": "Bearer " + token,
    "Content-Type": "application/json",
    ...(options.headers || {})
  };

  const response = await fetch(url, {
    method: options.method || "GET",
    headers,
    body: options.body
      ? JSON.stringify(options.body)
      : undefined
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error("GAEL TECH FIRESTORE DIAGNOSTIC:", {
      status: response.status,
      path,
      method: options.method || "GET",
      error: result.error?.message || "Unknown Firestore error",
      details: result.error?.details || null
    });

    if (response.status === 404) {
      return null;
    }

    throw failure(
      `Firestore HTTP ${response.status}: ${
        result.error?.message || "Unknown database error"
      }`
    );
  }

  return result;
}

// ======================================================
// FIRESTORE VALUE ENCODING
// ======================================================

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

// ======================================================
// FIRESTORE FIELD ENCODING
// ======================================================

function encodeFirestoreFields(data) {
  const fields = {};

  for (const [key, value] of Object.entries(data || {})) {
    if (value !== undefined) {
      fields[key] = encodeFirestoreValue(value);
    }
  }

  return fields;
}

// ======================================================
// FIRESTORE VALUE DECODING
// ======================================================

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

// ======================================================
// FIRESTORE FIELD DECODING
// ======================================================

function decodeFirestoreFields(fields) {
  const result = {};

  for (const [key, value] of Object.entries(fields || {})) {
    result[key] = decodeFirestoreValue(value);
  }

  return result;
}

// ======================================================
// FIRESTORE DOCUMENT PATH VALIDATION
// ======================================================

function documentPath(collection, id) {
  const safeCollection = String(collection || "");
  const safeId = String(id || "");

  if (
    !/^[a-zA-Z0-9_-]+$/.test(safeCollection) ||
    !/^[a-zA-Z0-9_-]+$/.test(safeId)
  ) {
    throw failure(
      "Invalid Firestore document path.",
      "INVALID_INPUT"
    );
  }

  return safeCollection + "/" + safeId;
}

// ======================================================
// GET DOCUMENT
// ======================================================

async function getDocument(env, collection, id) {
  const path = documentPath(collection, id);

  const result = await firestoreRequest(env, path);

  if (!result || !result.fields) {
    return null;
  }

  return {
    id,
    ...decodeFirestoreFields(result.fields)
  };
}

// ======================================================
// CREATE DOCUMENT
// ======================================================

async function createDocument(env, collection, id, data) {
  const path = documentPath(collection, id);

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "PATCH",
      headers: {
        "If-None-Match": "*"
      },
      body: {
        fields: encodeFirestoreFields(data)
      }
    }
  );

  if (!result) {
    throw failure(
      "Unable to create Firestore document."
    );
  }

  return {
    id,
    ...decodeFirestoreFields(result.fields)
  };
}

// ======================================================
// UPDATE DOCUMENT
// ======================================================

async function updateDocument(env, collection, id, data) {
  const path = documentPath(collection, id);

  const fields = encodeFirestoreFields(data);

  const updateMask = Object.keys(fields)
    .map(key => "updateMask.fieldPaths=" + encodeURIComponent(key))
    .join("&");

  const endpoint =
    firestoreBaseUrl() +
    "/" + path +
    (updateMask ? "?" + updateMask : "");

  const token = await getFirebaseAdminToken(env);

  const response = await fetch(endpoint, {
    method: "PATCH",
    headers: {
      "Authorization": "Bearer " + token,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      fields
    })
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error("GAEL TECH FIRESTORE UPDATE ERROR:", {
      status: response.status,
      path,
      error: result.error?.message || "Unknown error"
    });

    throw failure(
      "Unable to update Firestore document."
    );
  }

  return {
    id,
    ...decodeFirestoreFields(result.fields)
  };
}

// ======================================================
// DELETE DOCUMENT
// ======================================================

async function deleteDocument(env, collection, id) {
  const path = documentPath(collection, id);

  await firestoreRequest(
    env,
    path,
    {
      method: "DELETE"
    }
  );

  return true;
}

// ======================================================
// LIST DOCUMENTS
// ======================================================

async function listDocuments(env, collection, limit = 200) {
  if (!/^[a-zA-Z0-9_-]+$/.test(collection)) {
    throw failure(
      "Invalid Firestore collection.",
      "INVALID_INPUT"
    );
  }

  const safeLimit = Math.min(
    Math.max(1, safeNumber(limit, 200)),
    200
  );

  const result = await firestoreRequest(
    env,
    collection + "?pageSize=" + safeLimit
  );

  if (!result || !result.documents) {
    return [];
  }

  return result.documents.map(document => {
    const parts = document.name.split("/");
    const id = parts[parts.length - 1];

    return {
      id,
      ...decodeFirestoreFields(document.fields)
    };
  });
}

// ======================================================
// ADMIN LOGGING
// ======================================================

async function writeAdminLog(
  env,
  admin,
  action,
  details = {}
) {
  const id = generateId("LOG");

  try {
    await createDocument(
      env,
      CONFIG.COLLECTIONS.ADMIN_LOGS,
      id,
      {
        adminEmail: normalizeEmail(admin?.email),
        action,
        details,
        createdAt: nowISO()
      }
    );
  } catch (error) {
    console.error("GAEL TECH ADMIN LOG ERROR:", {
      message: error?.message,
      code: error?.code
    });
  }
}

// ======================================================
// ADMIN COLLECTION HELPER
// ======================================================

async function getAdminCollection(
  env,
  collection,
  limit = 200
) {
  return listDocuments(env, collection, limit);
}

// ======================================================
// END OF PART 2/5
// NEXT: MEMBER SYSTEM, TASKS AND BALANCES
// ======================================================// ======================================================
// GAEL TECH WORKER v9.1
// PART 3/5 — MEMBER SYSTEM AND TASK MANAGEMENT
// ======================================================

// ======================================================
// GET USER PROFILE
// ======================================================

async function getUserProfile(env, uid) {
  requireValue(uid, "User ID is required.");

  const profile = await getDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );

  if (!profile) {
    throw failure(
      "Member account was not found.",
      "NOT_FOUND"
    );
  }

  return profile;
}

// ======================================================
// CHECK MEMBER ACCOUNT STATUS
// ======================================================

async function requireActiveMember(env, user) {
  if (!user || !user.uid) {
    throw failure(
      "Authentication is required.",
      "UNAUTHENTICATED"
    );
  }

  const profile = await getUserProfile(env, user.uid);

  const status = String(profile.status || "").toLowerCase();
  const paymentStatus = String(
    profile.paymentStatus || ""
  ).toLowerCase();

  const registrationStatus = String(
    profile.registrationStatus || ""
  ).toLowerCase();

  if (
    status === "blocked" ||
    status === "suspended" ||
    status === "disabled"
  ) {
    throw failure(
      "Your account has been suspended. Contact support.",
      "FORBIDDEN"
    );
  }

  if (
    paymentStatus === "rejected" ||
    registrationStatus === "rejected"
  ) {
    throw failure(
      "Your registration payment was rejected.",
      "FORBIDDEN"
    );
  }

  if (
    status !== "active" ||
    paymentStatus !== "approved" ||
    registrationStatus !== "approved"
  ) {
    throw failure(
      "Your account is awaiting activation.",
      "FORBIDDEN"
    );
  }

  return profile;
}

// ======================================================
// MEMBER BALANCE
// ======================================================

async function getMemberBalance(env, uid) {
  const profile = await getUserProfile(env, uid);

  const cashBalance = safeNumber(
    profile.cashBalance ??
    profile.balanceFc ??
    profile.walletBalance,
    0
  );

  const pointsBalance = safeNumber(
    profile.pointsBalance ??
    profile.entertainmentPoints ??
    profile.points,
    0
  );

  const referralBalance = safeNumber(
    profile.referralBalance ??
    profile.referralEarnings,
    0
  );

  return {
    cashBalance,
    pointsBalance,
    referralBalance
  };
}

// ======================================================
// GET TODAY'S DATE
// ======================================================

function getTodayDate() {
  return new Date().toISOString().slice(0, 10);
}

// ======================================================
// CHECK WHETHER A TASK WAS APPROVED TODAY
// ======================================================

function isApprovedTaskToday(task) {
  if (
    String(task.status || "").toLowerCase() !== "approved"
  ) {
    return false;
  }

  const dateValue =
    task.approvedAt ||
    task.completedAt ||
    task.createdAt;

  if (!dateValue) {
    return false;
  }

  const date = new Date(dateValue);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  return (
    date.toISOString().slice(0, 10) === getTodayDate()
  );
}

// ======================================================
// COUNT MEMBER'S APPROVED TASKS TODAY
// ======================================================

async function getMemberApprovedTasksToday(env, uid) {
  const submissions = await listDocuments(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    200
  );

  return submissions.filter(submission => {
    return (
      submission.userId === uid &&
      isApprovedTaskToday(submission)
    );
  }).length;
}

// ======================================================
// GET MEMBER RECORDS
// ======================================================

async function getMemberRecords(
  env,
  uid,
  collection,
  limit = 100
) {
  const records = await listDocuments(
    env,
    collection,
    200
  );

  return records
    .filter(record => {
      return (
        record.userId === uid ||
        record.memberId === uid ||
        record.uid === uid
      );
    })
    .sort((a, b) => {
      const dateA = new Date(
        a.createdAt || a.timestamp || 0
      ).getTime();

      const dateB = new Date(
        b.createdAt || b.timestamp || 0
      ).getTime();

      return dateB - dateA;
    })
    .slice(0, limit);
}

// ======================================================
// MEMBER DASHBOARD DATA
// ======================================================

async function handleMember(env, user) {
  console.log("GAEL TECH MEMBER REQUEST:", {
    uid: user?.uid,
    email: user?.email
  });

  // Verify that the member account is active.
  const profile = await requireActiveMember(env, user);

  // Retrieve wallet balances.
  const balance = await getMemberBalance(
    env,
    user.uid
  );

  // Retrieve approved tasks for today.
  const tasksToday = await getMemberApprovedTasksToday(
    env,
    user.uid
  );

  // Retrieve member records.
  const [
    referrals,
    transactions,
    withdrawals,
    taskSubmissions
  ] = await Promise.all([
    getMemberRecords(
      env,
      user.uid,
      CONFIG.COLLECTIONS.REFERRALS
    ),

    getMemberRecords(
      env,
      user.uid,
      CONFIG.COLLECTIONS.TRANSACTIONS
    ),

    getMemberRecords(
      env,
      user.uid,
      CONFIG.COLLECTIONS.WITHDRAWALS
    ),

    getMemberRecords(
      env,
      user.uid,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS
    )
  ]);

  return {
    success: true,

    member: {
      uid: user.uid,
      name: profile.fullName || profile.name || user.name || "",
      email: profile.email || user.email || "",
      phone: profile.phone || user.phoneNumber || "",
      referralCode: profile.referralCode || "",
      status: profile.status || "",
      paymentStatus: profile.paymentStatus || "",
      registrationStatus: profile.registrationStatus || "",
      createdAt: profile.createdAt || null
    },

    balance: {
      cashBalance: balance.cashBalance,
      pointsBalance: balance.pointsBalance,
      referralBalance: balance.referralBalance
    },

    statistics: {
      tasksToday,
      dailyTaskLimit: CONFIG.MAX_DAILY_TASKS,
      remainingTasks: Math.max(
        0,
        CONFIG.MAX_DAILY_TASKS - tasksToday
      ),
      taskRewardPoints: CONFIG.TASK_REWARD_POINTS
    },

    referrals,
    transactions,
    withdrawals,
    taskSubmissions
  };
}

// ======================================================
// GET AVAILABLE CAMPAIGNS
// ======================================================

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
      status === "active" &&
      campaign.enabled !== false
    );
  });
}

// ======================================================
// GET MEMBER TASKS
// ======================================================

async function handleMemberTasks(env, user) {
  await requireActiveMember(env, user);

  const [
    campaigns,
    submissions
  ] = await Promise.all([
    getAvailableCampaigns(env),

    getMemberRecords(
      env,
      user.uid,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      200
    )
  ]);

  const approvedToday =
    await getMemberApprovedTasksToday(env, user.uid);

  return {
    success: true,

    campaigns,

    submissions,

    statistics: {
      approvedToday,
      dailyLimit: CONFIG.MAX_DAILY_TASKS,
      remainingToday: Math.max(
        0,
        CONFIG.MAX_DAILY_TASKS - approvedToday
      ),
      rewardPerTask: CONFIG.TASK_REWARD_POINTS
    }
  };
}

// ======================================================
// GET MEMBER REFERRALS
// ======================================================

async function handleMemberReferrals(env, user) {
  await requireActiveMember(env, user);

  const referrals = await getMemberRecords(
    env,
    user.uid,
    CONFIG.COLLECTIONS.REFERRALS,
    200
  );

  const commissions = await getMemberRecords(
    env,
    user.uid,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    200
  );

  return {
    success: true,
    referrals,
    commissions,
    referralCode: (
      await getUserProfile(env, user.uid)
    ).referralCode || ""
  };
}

// ======================================================
// GET MEMBER TRANSACTIONS
// ======================================================

async function handleMemberTransactions(env, user) {
  await requireActiveMember(env, user);

  const transactions = await getMemberRecords(
    env,
    user.uid,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    200
  );

  return {
    success: true,
    transactions
  };
}

// ======================================================
// GET MEMBER WITHDRAWALS
// ======================================================

async function handleMemberWithdrawals(env, user) {
  await requireActiveMember(env, user);

  const withdrawals = await getMemberRecords(
    env,
    user.uid,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    200
  );

  return {
    success: true,
    withdrawals,
    minimumWithdrawal: CONFIG.MIN_WITHDRAWAL
  };
}

// ======================================================
// END OF PART 3/5
// NEXT: PAYMENTS, REFERRALS AND WITHDRAWALS
// ======================================================// ======================================================
// GAEL TECH WORKER v9.1
// PART 4/5 — PAYMENTS, REFERRALS AND WITHDRAWALS
// ======================================================

// ======================================================
// REGISTRATION PAYMENT SUBMISSION
// ======================================================

async function submitRegistrationPayment(env, user, data) {
  await requireValue(data?.method, "Payment method is required.");
  await requireValue(data?.transactionReference, "Transaction reference is required.");

  const method = String(data.method).trim();
  const reference = String(data.transactionReference).trim();

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Unsupported payment method.", "INVALID_INPUT");
  }

  if (reference.length < 4 || reference.length > 100) {
    throw failure("Invalid transaction reference.", "INVALID_INPUT");
  }

  const profile = await getUserProfile(env, user.uid);

  if (
    String(profile.paymentStatus || "").toLowerCase() === "approved"
  ) {
    throw failure("Your registration payment is already approved.", "CONFLICT");
  }

  const existingPayments = await listDocuments(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    200
  );

  const duplicate = existingPayments.find(payment =>
    String(payment.transactionReference || "").toLowerCase() ===
      reference.toLowerCase() &&
    String(payment.status || "").toLowerCase() !== "rejected"
  );

  if (duplicate) {
    throw failure("This transaction reference has already been submitted.", "CONFLICT");
  }

  const paymentId = generateId("REGPAY");

  const payment = {
    userId: user.uid,
    email: profile.email || user.email || "",
    fullName: profile.fullName || profile.name || "",
    amount: CONFIG.REGISTRATION_FEE,
    currency: "FC",
    method,
    transactionReference: reference,
    status: "pending",
    createdAt: nowISO(),
    reviewedAt: null,
    reviewedBy: null
  };

  await createDocument(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    payment
  );

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    user.uid,
    {
      paymentStatus: "pending",
      registrationPaymentId: paymentId,
      updatedAt: nowISO()
    }
  );

  return {
    success: true,
    message: "Registration payment submitted for review.",
    paymentId,
    payment
  };
}

// ======================================================
// ADMIN: REVIEW REGISTRATION PAYMENT
// ======================================================

async function reviewRegistrationPayment(
  env,
  admin,
  paymentId,
  decision,
  reason = ""
) {
  requireValue(paymentId, "Payment ID is required.");

  const normalizedDecision = String(decision || "").toLowerCase();

  if (!["approved", "rejected"].includes(normalizedDecision)) {
    throw failure("Invalid payment decision.", "INVALID_INPUT");
  }

  const payment = await getDocument(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId
  );

  if (!payment) {
    throw failure("Registration payment not found.", "NOT_FOUND");
  }

  if (payment.status !== "pending") {
    throw failure("This payment has already been reviewed.", "CONFLICT");
  }

  const profile = await getUserProfile(env, payment.userId);

  const reviewedAt = nowISO();

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    {
      status: normalizedDecision,
      reviewedAt,
      reviewedBy: admin.email,
      reviewReason: String(reason || "")
    }
  );

  if (normalizedDecision === "approved") {
    await updateDocument(
      env,
      CONFIG.COLLECTIONS.USERS,
      payment.userId,
      {
        paymentStatus: "approved",
        registrationStatus: "approved",
        status: "active",
        activatedAt: reviewedAt,
        updatedAt: reviewedAt
      }
    );

    await distributeReferralCommissions(
      env,
      payment.userId,
      paymentId
    );
  } else {
    await updateDocument(
      env,
      CONFIG.COLLECTIONS.USERS,
      payment.userId,
      {
        paymentStatus: "rejected",
        registrationStatus: "rejected",
        status: "pending",
        updatedAt: reviewedAt
      }
    );
  }

  await writeAdminLog(
    env,
    admin,
    "REGISTRATION_PAYMENT_" + normalizedDecision.toUpperCase(),
    {
      paymentId,
      userId: payment.userId,
      amount: payment.amount,
      reason
    }
  );

  return {
    success: true,
    message: "Registration payment " + normalizedDecision + ".",
    paymentId,
    userId: payment.userId
  };
}

// ======================================================
// GENERATE UNIQUE REFERRAL CODE
// ======================================================

function generateReferralCode() {
  const characters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const random = new Uint8Array(10);

  crypto.getRandomValues(random);

  let code = "GT";

  for (const value of random) {
    code += characters[value % characters.length];
  }

  return code;
}

// ======================================================
// ENSURE MEMBER HAS A REFERRAL CODE
// ======================================================

async function ensureReferralCode(env, uid) {
  const profile = await getUserProfile(env, uid);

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

    if (existing) {
      continue;
    }

    await createDocument(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      code,
      {
        userId: uid,
        code,
        createdAt: nowISO()
      }
    );

    await updateDocument(
      env,
      CONFIG.COLLECTIONS.USERS,
      uid,
      {
        referralCode: code,
        updatedAt: nowISO()
      }
    );

    return code;
  }

  throw failure("Unable to generate a unique referral code.");
}

// ======================================================
// REGISTER REFERRAL
// ======================================================

async function registerReferral(env, referredUid, referralCode) {
  requireValue(referredUid, "Referred user ID is required.");
  requireValue(referralCode, "Referral code is required.");

  const code = String(referralCode).trim().toUpperCase();

  const codeRecord = await getDocument(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    code
  );

  if (!codeRecord || !codeRecord.userId) {
    throw failure("Invalid referral code.", "INVALID_INPUT");
  }

  const referrerUid = codeRecord.userId;

  if (referrerUid === referredUid) {
    throw failure("You cannot refer yourself.", "INVALID_INPUT");
  }

  const referredProfile = await getUserProfile(env, referredUid);

  if (referredProfile.referredBy) {
    throw failure("A referral is already assigned to this account.", "CONFLICT");
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    referredUid,
    {
      referredBy: referrerUid,
      referralCodeUsed: code,
      updatedAt: nowISO()
    }
  );

  const referralId = "REF_" + referredUid;

  await createDocument(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    referralId,
    {
      userId: referrerUid,
      referredUserId: referredUid,
      referralCode: code,
      status: "pending",
      createdAt: nowISO()
    }
  );

  return {
    success: true,
    referralId,
    referrerUid
  };
}

// ======================================================
// DISTRIBUTE REFERRAL COMMISSIONS
// ======================================================

async function distributeReferralCommissions(
  env,
  activatedUid,
  paymentId
) {
  const activatedProfile = await getUserProfile(
    env,
    activatedUid
  );

  const levels = [
    CONFIG.REFERRAL_COMMISSIONS.LEVEL_1,
    CONFIG.REFERRAL_COMMISSIONS.LEVEL_2,
    CONFIG.REFERRAL_COMMISSIONS.LEVEL_3
  ];

  let currentUid = activatedProfile.referredBy || null;

  const distributed = [];

  for (let index = 0; index < levels.length; index++) {
    if (!currentUid) break;

    const referrer = await getUserProfile(env, currentUid);

    const commissionId =
      "COM_" + activatedUid + "_L" + (index + 1);

    const existingCommission = await getDocument(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      commissionId
    );

    if (!existingCommission) {
      const amount = levels[index];

      const currentBalance = safeNumber(
        referrer.referralBalance ??
        referrer.referralEarnings,
        0
      );

      await createDocument(
        env,
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        commissionId,
        {
          userId: currentUid,
          referredUserId: activatedUid,
          paymentId,
          level: index + 1,
          amount,
          currency: "FC",
          status: "approved",
          createdAt: nowISO()
        }
      );

      await updateDocument(
        env,
        CONFIG.COLLECTIONS.USERS,
        currentUid,
        {
          referralBalance: currentBalance + amount,
          referralEarnings: currentBalance + amount,
          updatedAt: nowISO()
        }
      );

      distributed.push({
        userId: currentUid,
        level: index + 1,
        amount
      });
    }

    currentUid = referrer.referredBy || null;
  }

  return distributed;
}

// ======================================================
// MEMBER: REQUEST WITHDRAWAL
// ======================================================

async function requestWithdrawal(env, user, data) {
  await requireActiveMember(env, user);

  const amount = safeNumber(data?.amount, 0);

  if (
    !Number.isFinite(amount) ||
    amount < CONFIG.MIN_WITHDRAWAL
  ) {
    throw failure(
      "Minimum withdrawal amount is 10,000 FC.",
      "INVALID_INPUT"
    );
  }

  const method = String(data?.method || "").trim();

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Unsupported withdrawal method.", "INVALID_INPUT");
  }

  const accountNumber = String(
    data?.accountNumber || ""
  ).trim();

  if (accountNumber.length < 5 || accountNumber.length > 40) {
    throw failure("Invalid payment account number.", "INVALID_INPUT");
  }

  const profile = await getUserProfile(env, user.uid);

  const balance = safeNumber(
    profile.cashBalance ?? profile.balanceFc,
    0
  );

  if (amount > balance) {
    throw failure(
      "Insufficient wallet balance.",
      "INSUFFICIENT_FUNDS"
    );
  }

  const withdrawalId = generateId("WITHDRAW");

  await createDocument(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      userId: user.uid,
      amount,
      currency: "FC",
      method,
      accountNumber,
      status: "pending",
      createdAt: nowISO(),
      reviewedAt: null,
      reviewedBy: null
    }
  );

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    user.uid,
    {
      cashBalance: balance - amount,
      balanceFc: balance - amount,
      updatedAt: nowISO()
    }
  );

  await createDocument(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    generateId("TX"),
    {
      userId: user.uid,
      type: "withdrawal",
      amount,
      currency: "FC",
      status: "pending",
      referenceId: withdrawalId,
      createdAt: nowISO()
    }
  );

  return {
    success: true,
    message: "Withdrawal request submitted for review.",
    withdrawalId,
    amount,
    status: "pending"
  };
}

// ======================================================
// ADMIN: REVIEW WITHDRAWAL
// ======================================================

async function reviewWithdrawal(
  env,
  admin,
  withdrawalId,
  decision,
  reason = ""
) {
  requireValue(withdrawalId, "Withdrawal ID is required.");

  const normalizedDecision = String(
    decision || ""
  ).toLowerCase();

  if (!["approved", "rejected"].includes(normalizedDecision)) {
    throw failure("Invalid withdrawal decision.", "INVALID_INPUT");
  }

  const withdrawal = await getDocument(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  if (!withdrawal) {
    throw failure("Withdrawal request not found.", "NOT_FOUND");
  }

  if (withdrawal.status !== "pending") {
    throw failure("This withdrawal has already been reviewed.", "CONFLICT");
  }

  const reviewedAt = nowISO();

  if (normalizedDecision === "rejected") {
    const profile = await getUserProfile(
      env,
      withdrawal.userId
    );

    const currentBalance = safeNumber(
      profile.cashBalance ?? profile.balanceFc,
      0
    );

    const newBalance =
      currentBalance + safeNumber(withdrawal.amount, 0);

    await updateDocument(
      env,
      CONFIG.COLLECTIONS.USERS,
      withdrawal.userId,
      {
        cashBalance: newBalance,
        balanceFc: newBalance,
        updatedAt: reviewedAt
      }
    );
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      status: normalizedDecision,
      reviewedAt,
      reviewedBy: admin.email,
      reviewReason: String(reason || "")
    }
  );

  await writeAdminLog(
    env,
    admin,
    "WITHDRAWAL_" + normalizedDecision.toUpperCase(),
    {
      withdrawalId,
      userId: withdrawal.userId,
      amount: withdrawal.amount,
      reason
    }
  );

  return {
    success: true,
    message: "Withdrawal " + normalizedDecision + ".",
    withdrawalId,
    status: normalizedDecision,
    transferNote: normalizedDecision === "approved"
      ? "Approval recorded. The transfer must be completed manually."
      : "The withdrawal amount has been returned to the member's wallet."
  };
}

// ======================================================
// END OF PART 4/5
// NEXT: ADMIN PANEL, ROUTES AND WORKER ENTRY POINT
// ======================================================// ======================================================
// GAEL TECH WORKER v9.1
// PART 5/5 — ADMIN, API ROUTES AND WORKER ENTRY POINT
// ======================================================

// ======================================================
// ADMIN OVERVIEW
// ======================================================

async function handleAdminOverview(env) {
  const [
    users,
    withdrawals,
    referrals,
    payments,
    campaigns
  ] = await Promise.all([
    listDocuments(env, CONFIG.COLLECTIONS.USERS),
    listDocuments(env, CONFIG.COLLECTIONS.WITHDRAWALS),
    listDocuments(env, CONFIG.COLLECTIONS.REFERRALS),
    listDocuments(env, CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS),
    listDocuments(env, CONFIG.COLLECTIONS.CAMPAIGNS)
  ]);

  const countStatus = (items, status) =>
    items.filter(item =>
      String(item.status || "").toLowerCase() === status
    ).length;

  return {
    success: true,
    overview: {
      totalUsers: users.length,
      activeUsers: countStatus(users, "active"),
      suspendedUsers: users.filter(user =>
        ["suspended", "blocked", "disabled"].includes(
          String(user.status || "").toLowerCase()
        )
      ).length,

      totalReferrals: referrals.length,

      totalWithdrawals: withdrawals.length,
      pendingWithdrawals: countStatus(withdrawals, "pending"),
      approvedWithdrawals: countStatus(withdrawals, "approved"),
      rejectedWithdrawals: countStatus(withdrawals, "rejected"),

      totalRegistrationPayments: payments.length,
      pendingRegistrationPayments: countStatus(payments, "pending"),
      approvedRegistrationPayments: countStatus(payments, "approved"),
      rejectedRegistrationPayments: countStatus(payments, "rejected"),

      totalCampaigns: campaigns.length,
      activeCampaigns: countStatus(campaigns, "active")
    }
  };
}

// ======================================================
// ADMIN: GET USERS
// ======================================================

async function handleAdminUsers(env) {
  const users = await listDocuments(
    env,
    CONFIG.COLLECTIONS.USERS,
    200
  );

  return {
    success: true,
    users
  };
}

// ======================================================
// ADMIN: GET USER DETAILS
// ======================================================

async function handleAdminUserDetails(env, uid) {
  const user = await getUserProfile(env, uid);

  const [
    referrals,
    transactions,
    withdrawals,
    commissions,
    taskSubmissions
  ] = await Promise.all([
    getMemberRecords(
      env,
      uid,
      CONFIG.COLLECTIONS.REFERRALS,
      200
    ),

    getMemberRecords(
      env,
      uid,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      200
    ),

    getMemberRecords(
      env,
      uid,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      200
    ),

    getMemberRecords(
      env,
      uid,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      200
    ),

    getMemberRecords(
      env,
      uid,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      200
    )
  ]);

  return {
    success: true,
    user,
    referrals,
    transactions,
    withdrawals,
    commissions,
    taskSubmissions
  };
}

// ======================================================
// ADMIN: CHANGE USER STATUS
// ======================================================

async function handleAdminUserStatus(
  env,
  admin,
  uid,
  data
) {
  const status = String(data?.status || "").toLowerCase();

  const allowedStatuses = [
    "active",
    "suspended",
    "blocked",
    "disabled",
    "pending"
  ];

  if (!allowedStatuses.includes(status)) {
    throw failure(
      "Invalid user status.",
      "INVALID_INPUT"
    );
  }

  const profile = await getUserProfile(env, uid);

  if (
    status === "active" &&
    (
      profile.paymentStatus !== "approved" ||
      profile.registrationStatus !== "approved"
    )
  ) {
    throw failure(
      "A user can only be activated after registration payment approval.",
      "FORBIDDEN"
    );
  }

  await updateDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      status,
      updatedAt: nowISO(),
      statusUpdatedBy: admin.email
    }
  );

  await writeAdminLog(
    env,
    admin,
    "USER_STATUS_UPDATED",
    {
      uid,
      previousStatus: profile.status || null,
      newStatus: status
    }
  );

  return {
    success: true,
    message: "User status updated.",
    uid,
    status
  };
}

// ======================================================
// ADMIN: GET REGISTRATION PAYMENTS
// ======================================================

async function handleAdminRegistrationPayments(env) {
  const payments = await listDocuments(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    200
  );

  payments.sort((a, b) =>
    new Date(b.createdAt || 0).getTime() -
    new Date(a.createdAt || 0).getTime()
  );

  return {
    success: true,
    payments
  };
}

// ======================================================
// ADMIN: GET WITHDRAWALS
// ======================================================

async function handleAdminWithdrawals(env) {
  const withdrawals = await listDocuments(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    200
  );

  withdrawals.sort((a, b) =>
    new Date(b.createdAt || 0).getTime() -
    new Date(a.createdAt || 0).getTime()
  );

  return {
    success: true,
    withdrawals
  };
}

// ======================================================
// ADMIN: GET REFERRALS
// ======================================================

async function handleAdminReferrals(env) {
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

  return {
    success: true,
    referrals,
    commissions
  };
}

// ======================================================
// ADMIN: GET ACTIVITY LOGS
// ======================================================

async function handleAdminLogs(env) {
  const logs = await listDocuments(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    200
  );

  logs.sort((a, b) =>
    new Date(b.createdAt || 0).getTime() -
    new Date(a.createdAt || 0).getTime()
  );

  return {
    success: true,
    logs
  };
}

// ======================================================
// ADMIN: GET DEPOSITS
// ======================================================

async function handleAdminDeposits(env) {
  const deposits = await listDocuments(
    env,
    CONFIG.COLLECTIONS.PAYMENTS,
    200
  );

  deposits.sort((a, b) =>
    new Date(b.createdAt || 0).getTime() -
    new Date(a.createdAt || 0).getTime()
  );

  return {
    success: true,
    deposits
  };
}

// ======================================================
// ADMIN: GET NOTIFICATIONS
// ======================================================

async function handleAdminNotifications(env) {
  const notifications = await listDocuments(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    200
  );

  notifications.sort((a, b) =>
    new Date(b.createdAt || 0).getTime() -
    new Date(a.createdAt || 0).getTime()
  );

  return {
    success: true,
    notifications
  };
}

// ======================================================
// REQUEST BODY PARSER
// ======================================================

async function readRequestBody(request) {
  try {
    return await request.json();
  } catch {
    throw failure(
      "Invalid or missing JSON request body.",
      "INVALID_INPUT"
    );
  }
}

// ======================================================
// AUTHENTICATION HEADER
// ======================================================

function getBearerToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    throw failure(
      "Authentication token is missing.",
      "UNAUTHENTICATED"
    );
  }

  return match[1].trim();
}

// ======================================================
// MAIN REQUEST HANDLER
// ======================================================

async function handleRequest(request, env) {
  const origin = request.headers.get("Origin") || "";
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  // ----------------------------------------------------
  // CORS PREFLIGHT
  // ----------------------------------------------------

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders(origin)
    });
  }

  // ----------------------------------------------------
  // HEALTH CHECK
  // ----------------------------------------------------

  if (method === "GET" && path === "/health") {
    return jsonResponse({
      success: true,
      service: "GAEL TECH API",
      version: CONFIG.VERSION,
      status: "online",
      timestamp: nowISO()
    }, 200, origin);
  }

  try {
    // --------------------------------------------------
    // FIREBASE AUTHENTICATION
    // --------------------------------------------------

    const token = getBearerToken(request);
    const user = await verifyFirebaseToken(token);

    // --------------------------------------------------
    // MEMBER ROUTES
    // --------------------------------------------------

    if (method === "GET" && path === "/member") {
      return jsonResponse(
        await handleMember(env, user),
        200,
        origin
      );
    }

    if (method === "GET" && path === "/member/tasks") {
      return jsonResponse(
        await handleMemberTasks(env, user),
        200,
        origin
      );
    }

    if (method === "GET" && path === "/member/referrals") {
      return jsonResponse(
        await handleMemberReferrals(env, user),
        200,
        origin
      );
    }

    if (method === "GET" && path === "/member/transactions") {
      return jsonResponse(
        await handleMemberTransactions(env, user),
        200,
        origin
      );
    }

    if (method === "GET" && path === "/member/withdrawals") {
      return jsonResponse(
        await handleMemberWithdrawals(env, user),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // MEMBER REGISTRATION PAYMENT
    // --------------------------------------------------

    if (
      method === "POST" &&
      path === "/member/registration-payment"
    ) {
      const data = await readRequestBody(request);

      return jsonResponse(
        await submitRegistrationPayment(env, user, data),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // MEMBER WITHDRAWAL REQUEST
    // --------------------------------------------------

    if (
      method === "POST" &&
      path === "/member/withdrawals"
    ) {
      const data = await readRequestBody(request);

      return jsonResponse(
        await requestWithdrawal(env, user, data),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // MEMBER REFERRAL CODE
    // --------------------------------------------------

    if (
      method === "GET" &&
      path === "/member/referral-code"
    ) {
      await requireActiveMember(env, user);

      const code = await ensureReferralCode(
        env,
        user.uid
      );

      return jsonResponse({
        success: true,
        referralCode: code
      }, 200, origin);
    }

    // --------------------------------------------------
    // ADMIN AUTHORIZATION
    // --------------------------------------------------

    const adminPaths = [
      "/admin",
      "/admin/overview",
      "/admin/users",
      "/admin/withdrawals",
      "/admin/referrals",
      "/admin/logs",
      "/admin/activity-logs",
      "/admin/deposits",
      "/admin/notifications",
      "/admin/registration-payments",
      "/admin/payments"
    ];

    const isAdminRoute =
      path.startsWith("/admin/") ||
      adminPaths.includes(path);

    if (isAdminRoute) {
      requireAdmin(user);
    }

    // --------------------------------------------------
    // ADMIN OVERVIEW
    // --------------------------------------------------

    if (
      method === "GET" &&
      (
        path === "/admin" ||
        path === "/admin/overview"
      )
    ) {
      return jsonResponse(
        await handleAdminOverview(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN USERS
    // --------------------------------------------------

    if (method === "GET" && path === "/admin/users") {
      return jsonResponse(
        await handleAdminUsers(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN USER DETAILS
    // --------------------------------------------------

    const userDetailsMatch = path.match(
      /^\/admin\/users\/([^/]+)$/
    );

    if (method === "GET" && userDetailsMatch) {
      return jsonResponse(
        await handleAdminUserDetails(
          env,
          decodeURIComponent(userDetailsMatch[1])
        ),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN USER STATUS
    // --------------------------------------------------

    const userStatusMatch = path.match(
      /^\/admin\/users\/([^/]+)\/status$/
    );

    if (method === "PATCH" && userStatusMatch) {
      const data = await readRequestBody(request);

      return jsonResponse(
        await handleAdminUserStatus(
          env,
          user,
          decodeURIComponent(userStatusMatch[1]),
          data
        ),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN REGISTRATION PAYMENTS
    // --------------------------------------------------

    if (
      method === "GET" &&
      (
        path === "/admin/registration-payments" ||
        path === "/admin/payments"
      )
    ) {
      return jsonResponse(
        await handleAdminRegistrationPayments(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN REGISTRATION PAYMENT REVIEW
    // ----------------------------------------------------

    const paymentReviewMatch = path.match(
      /^\/admin\/registration-payments\/([^/]+)\/review$/
    );

    if (method === "POST" && paymentReviewMatch) {
      const data = await readRequestBody(request);

      return jsonResponse(
        await reviewRegistrationPayment(
          env,
          user,
          decodeURIComponent(paymentReviewMatch[1]),
          data.decision,
          data.reason || ""
        ),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN WITHDRAWALS
    // --------------------------------------------------

    if (method === "GET" && path === "/admin/withdrawals") {
      return jsonResponse(
        await handleAdminWithdrawals(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN WITHDRAWAL REVIEW
    // --------------------------------------------------

    const withdrawalReviewMatch = path.match(
      /^\/admin\/withdrawals\/([^/]+)\/review$/
    );

    if (method === "POST" && withdrawalReviewMatch) {
      const data = await readRequestBody(request);

      return jsonResponse(
        await reviewWithdrawal(
          env,
          user,
          decodeURIComponent(withdrawalReviewMatch[1]),
          data.decision,
          data.reason || ""
        ),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN REFERRALS
    // --------------------------------------------------

    if (method === "GET" && path === "/admin/referrals") {
      return jsonResponse(
        await handleAdminReferrals(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN ACTIVITY LOGS
    // --------------------------------------------------

    if (
      method === "GET" &&
      (
        path === "/admin/logs" ||
        path === "/admin/activity-logs"
      )
    ) {
      return jsonResponse(
        await handleAdminLogs(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN DEPOSITS
    // --------------------------------------------------

    if (method === "GET" && path === "/admin/deposits") {
      return jsonResponse(
        await handleAdminDeposits(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN NOTIFICATIONS
    // --------------------------------------------------

    if (
      method === "GET" &&
      path === "/admin/notifications"
    ) {
      return jsonResponse(
        await handleAdminNotifications(env),
        200,
        origin
      );
    }

    // --------------------------------------------------
    // ADMIN CAMPAIGNS
    // --------------------------------------------------

    if (method === "GET" && path === "/admin/campaigns") {
      return jsonResponse({
        success: true,
        campaigns: await listDocuments(
          env,
          CONFIG.COLLECTIONS.CAMPAIGNS,
          200
        )
      }, 200, origin);
    }

    // --------------------------------------------------
    // ADMIN GENERIC COLLECTION ACCESS
    // --------------------------------------------------

    const collectionRoutes = {
      "/admin/tasks": CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      "/admin/transactions": CONFIG.COLLECTIONS.TRANSACTIONS,
      "/admin/commissions": CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      "/admin/points-ledger": CONFIG.COLLECTIONS.POINTS_LEDGER
    };

    if (
      method === "GET" &&
      collectionRoutes[path]
    ) {
      return jsonResponse({
        success: true,
        records: await listDocuments(
          env,
          collectionRoutes[path],
          200
        )
      }, 200, origin);
    }

    // --------------------------------------------------
    // ROUTE NOT FOUND
    // --------------------------------------------------

    throw failure(
      "API endpoint not found: " + path,
      "NOT_FOUND"
    );

  } catch (error) {
    return errorResponse(error, origin);
  }
}

// ======================================================
// CLOUDFLARE WORKER ENTRY POINT
// ======================================================

const worker_default = {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      const origin =
        request.headers.get("Origin") || "";

      return errorResponse(error, origin);
    }
  },

  async scheduled(event, env, ctx) {
    console.log(
      "GAEL TECH scheduled event:",
      event?.scheduledTime || nowISO()
    );
  }
};

export default worker_default;

// ======================================================
// END OF GAEL TECH WORKER v9.1
// ======================================================
