// ======================================================
// GAEL TECH WORKER v7.0
// PART 1/5 — CONFIGURATION AND CORE UTILITIES
// ======================================================

const CONFIG = {
  PROJECT_ID: "gael-tech",
  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGIN: "https://gaelpro1.github.io",

  VERSION: "7.0",

  REGISTRATION_FEE: 5000,

  TASK_REWARD: 50,
  DAILY_TASK_LIMIT: 3,

  MIN_TASK_DURATION: 60,

  MIN_WITHDRAWAL: 10000,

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
  ]
};

const FIRESTORE_BASE =
  "https://firestore.googleapis.com/v1/projects/" +
  CONFIG.PROJECT_ID +
  "/databases/(default)/documents";

const FIREBASE_CERTS =
  "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";

const GOOGLE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

const encoder = new TextEncoder();


// ======================================================
// CORS
// ======================================================

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": CONFIG.ALLOWED_ORIGIN,

  "Access-Control-Allow-Methods":
    "GET, POST, PATCH, DELETE, OPTIONS",

  "Access-Control-Allow-Headers":
    "Authorization, Content-Type",

  "Access-Control-Max-Age": "86400",

  "Vary": "Origin"
};


// ======================================================
// RESPONSE HELPERS
// ======================================================

function jsonResponse(data, status = 200) {
  const headers = new Headers(CORS_HEADERS);

  headers.set(
    "Content-Type",
    "application/json; charset=utf-8"
  );

  headers.set("Cache-Control", "no-store");

  return new Response(
    JSON.stringify(data),
    {
      status,
      headers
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
  code = "REQUEST_ERROR"
) {
  return jsonResponse({
    success: false,
    error: message,
    code
  }, status);
}


function optionsResponse() {
  return new Response(null, {
    status: 204,
    headers: CORS_HEADERS
  });
}


// ======================================================
// BASIC UTILITIES
// ======================================================

function nowISO() {
  return new Date().toISOString();
}


function getNumber(value, fallback = 0) {
  const number = Number(value);

  return Number.isFinite(number)
    ? number
    : fallback;
}


function getString(value, maxLength = 200) {
  if (typeof value !== "string") return "";

  return value.trim().slice(0, maxLength);
}


function generateId(prefix = "GT") {
  return (
    prefix +
    "_" +
    crypto.randomUUID().replace(/-/g, "")
  );
}


function dateKey() {
  return new Date().toISOString().slice(0, 10);
}


function safeJSON(value) {
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}


async function readJSON(request) {
  try {
    const value = await request.json();

    if (
      !value ||
      typeof value !== "object" ||
      Array.isArray(value)
    ) {
      return {};
    }

    return value;
  } catch {
    return {};
  }
}


// ======================================================
// BASE64URL UTILITIES
// ======================================================

function base64UrlEncode(value) {
  const bytes =
    typeof value === "string"
      ? encoder.encode(value)
      : value;

  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}


function base64UrlDecode(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded =
    normalized +
    "=".repeat((4 - normalized.length % 4) % 4);

  const binary = atob(padded);

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}


function decodeBase64UrlJSON(value) {
  const bytes = base64UrlDecode(value);

  return JSON.parse(
    new TextDecoder().decode(bytes)
  );
}


// ======================================================
// FIRESTORE VALUE ENCODING
// ======================================================

function encodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "string") {
    return { stringValue: value };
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

  return { nullValue: null };
}


function encodeFirestoreFields(data) {
  const fields = {};

  for (const [key, value] of Object.entries(data)) {
    if (
      key.startsWith("__") ||
      value === undefined
    ) {
      continue;
    }

    fields[key] = encodeFirestoreValue(value);
  }

  return fields;
}


// ======================================================
// FIRESTORE VALUE DECODING
// ======================================================

function decodeFirestoreValue(value) {
  if (!value || typeof value !== "object") {
    return null;
  }

  if ("stringValue" in value) {
    return value.stringValue;
  }

  if ("integerValue" in value) {
    return Number(value.integerValue);
  }

  if ("doubleValue" in value) {
    return value.doubleValue;
  }

  if ("booleanValue" in value) {
    return value.booleanValue;
  }

  if ("nullValue" in value) {
    return null;
  }

  if ("timestampValue" in value) {
    return value.timestampValue;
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


function decodeFirestoreDocument(document) {
  if (!document) return null;

  const parts = document.name.split("/");

  return {
    id: parts[parts.length - 1],

    ...decodeFirestoreFields(
      document.fields || {}
    ),

    _updateTime: document.updateTime || null
  };
}


// ======================================================
// FIRESTORE REQUEST HELPER
// ======================================================

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const serviceAccount = safeJSON(
    env.FIREBASE_SERVICE_ACCOUNT
  );

  if (
    !serviceAccount ||
    !serviceAccount.client_email ||
    !serviceAccount.private_key
  ) {
    throw new Error(
      "FIREBASE_SERVICE_ACCOUNT secret is missing or invalid."
    );
  }

  const token = await getGoogleAccessToken(
    env,
    serviceAccount
  );

  const endpoint = path.startsWith(":")
    ? FIRESTORE_BASE + path
    : FIRESTORE_BASE + (
        path.startsWith("/")
          ? path
          : "/" + path
      );

  const response = await fetch(endpoint, {
    method: options.method || "GET",

    headers: {
      "Authorization": "Bearer " + token,
      "Content-Type": "application/json"
    },

    body: options.body
      ? JSON.stringify(options.body)
      : undefined
  });

  const text = await response.text();

  const result = safeJSON(text);

  if (!response.ok) {
    const error = new Error(
      result?.error?.message ||
      "Firestore request failed."
    );

    error.status = response.status;
    error.details = result;

    throw error;
  }

  return result;
}


// ======================================================
// END PART 1/5
// ======================================================// ======================================================
// GAEL TECH WORKER v7.0
// PART 2/5 — AUTHENTICATION AND SECURITY
// ======================================================

// ------------------------------------------------------
// GOOGLE SERVICE ACCOUNT TOKEN
// ------------------------------------------------------

let googleTokenCache = {
  token: null,
  expiresAt: 0
};

function pemToBytes(pem) {
  const base64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function importServiceAccountKey(privateKey) {
  return crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(privateKey),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );
}

async function signJWT(payload, privateKey) {
  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const unsignedToken =
    base64UrlEncode(JSON.stringify(header)) +
    "." +
    base64UrlEncode(JSON.stringify(payload));

  const key = await importServiceAccountKey(privateKey);

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    encoder.encode(unsignedToken)
  );

  return unsignedToken + "." + base64UrlEncode(
    new Uint8Array(signature)
  );
}

async function getGoogleAccessToken(env, serviceAccount) {
  const now = Math.floor(Date.now() / 1000);

  if (
    googleTokenCache.token &&
    googleTokenCache.expiresAt > now + 60
  ) {
    return googleTokenCache.token;
  }

  const assertion = await signJWT({
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  }, serviceAccount.private_key);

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
    console.error("Google token error:", result);

    throw new Error(
      "Unable to authenticate with Google."
    );
  }

  googleTokenCache = {
    token: result.access_token,
    expiresAt: now + Number(result.expires_in || 3600)
  };

  return googleTokenCache.token;
}


// ------------------------------------------------------
// FIREBASE PUBLIC CERTIFICATES
// ------------------------------------------------------

let firebaseCertificateCache = {
  certificates: null,
  expiresAt: 0
};

async function getFirebaseCertificates() {
  const now = Date.now();

  if (
    firebaseCertificateCache.certificates &&
    firebaseCertificateCache.expiresAt > now
  ) {
    return firebaseCertificateCache.certificates;
  }

  const response = await fetch(FIREBASE_CERTS, {
    headers: {
      "Cache-Control": "no-cache"
    }
  });

  if (!response.ok) {
    throw new Error(
      "Unable to retrieve Firebase signing certificates."
    );
  }

  const certificates = await response.json();

  const cacheControl =
    response.headers.get("Cache-Control") || "";

  const match = cacheControl.match(/max-age=(\d+)/);

  const maxAge = match
    ? Number(match[1])
    : 3600;

  firebaseCertificateCache = {
    certificates,
    expiresAt: now + maxAge * 1000
  };

  return certificates;
}


// ------------------------------------------------------
// X.509 CERTIFICATE TO SPKI
// ------------------------------------------------------

function readDERElement(bytes, offset) {
  const start = offset;

  if (offset >= bytes.length) {
    throw new Error("Invalid certificate structure.");
  }

  const tag = bytes[offset++];

  if (offset >= bytes.length) {
    throw new Error("Invalid certificate length.");
  }

  let length = bytes[offset++];

  if (length & 0x80) {
    const count = length & 0x7f;

    if (
      count === 0 ||
      count > 4 ||
      offset + count > bytes.length
    ) {
      throw new Error("Invalid DER length.");
    }

    length = 0;

    for (let i = 0; i < count; i++) {
      length = (length * 256) + bytes[offset++];
    }
  }

  const contentStart = offset;
  const end = contentStart + length;

  if (end > bytes.length) {
    throw new Error("Certificate element exceeds its bounds.");
  }

  return {
    tag,
    start,
    contentStart,
    end
  };
}

function readDERChildren(bytes, parent) {
  const children = [];
  let offset = parent.contentStart;

  while (offset < parent.end) {
    const element = readDERElement(bytes, offset);

    children.push(element);
    offset = element.end;
  }

  if (offset !== parent.end) {
    throw new Error("Invalid DER child structure.");
  }

  return children;
}

function extractSPKIFromCertificate(certificatePEM) {
  const base64 = certificatePEM
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  const certificate = readDERElement(bytes, 0);

  if (certificate.tag !== 0x30) {
    throw new Error("Invalid X.509 certificate.");
  }

  const certificateChildren =
    readDERChildren(bytes, certificate);

  const tbs = certificateChildren[0];

  if (!tbs || tbs.tag !== 0x30) {
    throw new Error("Invalid certificate body.");
  }

  const tbsChildren = readDERChildren(bytes, tbs);

  // TBSCertificate:
  // Optional version [0], serial, signature, issuer,
  // validity, subject, subjectPublicKeyInfo.
  const firstIndex =
    tbsChildren[0]?.tag === 0xa0 ? 1 : 0;

  const spkiIndex = firstIndex + 5;
  const spki = tbsChildren[spkiIndex];

  if (!spki || spki.tag !== 0x30) {
    throw new Error("Certificate public key not found.");
  }

  return bytes.slice(spki.start, spki.end);
}


// ------------------------------------------------------
// FIREBASE TOKEN VERIFICATION
// ------------------------------------------------------

async function verifyFirebaseToken(token) {
  if (!token || typeof token !== "string") {
    throw new Error("Missing Firebase ID token.");
  }

  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Malformed Firebase ID token.");
  }

  const header = decodeBase64UrlJSON(parts[0]);
  const payload = decodeBase64UrlJSON(parts[1]);

  if (
    header.alg !== "RS256" ||
    typeof header.kid !== "string"
  ) {
    throw new Error("Unsupported token signature.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (payload.aud !== CONFIG.PROJECT_ID) {
    throw new Error("Invalid token audience.");
  }

  if (
    payload.iss !==
    `https://securetoken.google.com/${CONFIG.PROJECT_ID}`
  ) {
    throw new Error("Invalid token issuer.");
  }

  if (
    typeof payload.sub !== "string" ||
    !payload.sub ||
    payload.sub.length > 128
  ) {
    throw new Error("Invalid Firebase user ID.");
  }

  if (
    !Number.isFinite(payload.exp) ||
    payload.exp <= now
  ) {
    throw new Error("Firebase token has expired.");
  }

  if (
    !Number.isFinite(payload.iat) ||
    payload.iat > now + 60
  ) {
    throw new Error("Invalid token issue time.");
  }

  if (
    !Number.isFinite(payload.auth_time) ||
    payload.auth_time > now + 60
  ) {
    throw new Error("Invalid authentication time.");
  }

  const certificates = await getFirebaseCertificates();
  const certificatePEM = certificates[header.kid];

  if (!certificatePEM) {
    throw new Error("Unknown Firebase signing key.");
  }

  const spki = extractSPKIFromCertificate(certificatePEM);

  const publicKey = await crypto.subtle.importKey(
    "spki",
    spki,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signature = base64UrlDecode(parts[2]);

  const signedContent = encoder.encode(
    parts[0] + "." + parts[1]
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    signedContent
  );

  if (!valid) {
    throw new Error("Invalid Firebase token signature.");
  }

  return {
    uid: payload.sub,
    email: payload.email || "",
    emailVerified: payload.email_verified === true,
    claims: payload
  };
}


// ------------------------------------------------------
// AUTHORIZATION HEADER
// ------------------------------------------------------

function getBearerToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  return match ? match[1].trim() : null;
}


// ------------------------------------------------------
// REQUIRE AUTHENTICATION
// ------------------------------------------------------

async function requireAuthentication(request) {
  const token = getBearerToken(request);

  if (!token) {
    return {
      success: false,
      response: errorResponse(
        "Authentication required.",
        401,
        "UNAUTHORIZED"
      )
    };
  }

  try {
    const auth = await verifyFirebaseToken(token);

    return {
      success: true,
      auth
    };

  } catch (error) {
    console.error("Firebase authentication failed:", error.message);

    return {
      success: false,
      response: errorResponse(
        "Your session is invalid or expired. Please sign in again.",
        401,
        "INVALID_TOKEN"
      )
    };
  }
}


// ------------------------------------------------------
// FIRESTORE DOCUMENT HELPERS
// ------------------------------------------------------

async function getDocument(env, collection, id) {
  try {
    const result = await firestoreRequest(
      env,
      `/${collection}/${encodeURIComponent(id)}`
    );

    return decodeFirestoreDocument(result);

  } catch (error) {
    if (error.status === 404) {
      return null;
    }

    throw error;
  }
}

async function getUser(env, uid) {
  return getDocument(env, "users", uid);
}


// ------------------------------------------------------
// REQUIRE ACTIVE MEMBER
// ------------------------------------------------------

async function requireActiveMember(env, auth) {
  const user = await getUser(env, auth.uid);

  if (!user) {
    return {
      success: false,
      response: errorResponse(
        "Member account not found.",
        404,
        "MEMBER_NOT_FOUND"
      )
    };
  }

  if (
    user.status === "suspended" ||
    user.status === "blocked"
  ) {
    return {
      success: false,
      response: errorResponse(
        "Your account is suspended.",
        403,
        "ACCOUNT_SUSPENDED"
      )
    };
  }

  if (
    user.paymentStatus !== "approved" ||
    user.registrationStatus !== "approved"
  ) {
    return {
      success: false,
      response: errorResponse(
        "Your registration payment is awaiting approval.",
        403,
        "REGISTRATION_PENDING"
      )
    };
  }

  return {
    success: true,
    user
  };
}


// ------------------------------------------------------
// REQUIRE ADMIN
// ------------------------------------------------------

async function requireAdmin(env, auth) {
  const user = await getUser(env, auth.uid);

  const isAdmin =
    auth.email.toLowerCase() ===
      CONFIG.ADMIN_EMAIL.toLowerCase() ||
    user?.role === "admin";

  if (!isAdmin) {
    return {
      success: false,
      response: errorResponse(
        "Administrator access denied.",
        403,
        "ADMIN_REQUIRED"
      )
    };
  }

  if (
    auth.email.toLowerCase() ===
      CONFIG.ADMIN_EMAIL.toLowerCase() &&
    !auth.emailVerified
  ) {
    return {
      success: false,
      response: errorResponse(
        "Administrator email must be verified.",
        403,
        "ADMIN_EMAIL_UNVERIFIED"
      )
    };
  }

  return {
    success: true,
    user
  };
}


// ======================================================
// END PART 2/5
// ======================================================// ======================================================
// GAEL TECH WORKER v7.0
// PART 3/5 — DATABASE, CAMPAIGNS AND TASK SYSTEM
// ======================================================


// ------------------------------------------------------
// FIRESTORE COLLECTION QUERY
// ------------------------------------------------------

async function queryCollection(env, collection, pageSize = 500) {
  const safePageSize = Math.min(
    Math.max(Number(pageSize) || 100, 1),
    1000
  );

  const result = await firestoreRequest(
    env,
    `/${collection}?pageSize=${safePageSize}`
  );

  return (result.documents || []).map(
    decodeFirestoreDocument
  );
}


// ------------------------------------------------------
// FIRESTORE CREATE-ONLY WRITE
// ------------------------------------------------------

async function createOnlyWrite(
  env,
  collection,
  id,
  data
) {
  const name =
    `${FIRESTORE_BASE}/${collection}/${encodeURIComponent(id)}`;

  return firestoreRequest(env, ":commit", {
    method: "POST",
    body: {
      writes: [
        {
          update: {
            name,
            fields: encodeFirestoreFields(data)
          },
          currentDocument: {
            exists: false
          }
        }
      ]
    }
  });
}


// ------------------------------------------------------
// FIRESTORE ATOMIC COMMIT
// ------------------------------------------------------

async function commitFirestoreWrites(env, writes) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throw new Error("No database operations supplied.");
  }

  if (writes.length > 450) {
    throw new Error("Too many operations in one commit.");
  }

  return firestoreRequest(env, ":commit", {
    method: "POST",
    body: { writes }
  });
}


// ------------------------------------------------------
// FIRESTORE VERSIONED UPDATE
// ------------------------------------------------------

async function updateWithVersion(
  env,
  collection,
  id,
  document,
  updates
) {
  if (!document?._updateTime) {
    throw new Error("Missing Firestore update version.");
  }

  const name =
    `${FIRESTORE_BASE}/${collection}/${encodeURIComponent(id)}`;

  const fields = encodeFirestoreFields(updates);

  const write = {
    update: {
      name,
      fields
    },
    updateMask: {
      fieldPaths: Object.keys(updates)
    },
    currentDocument: {
      updateTime: document._updateTime
    }
  };

  return commitFirestoreWrites(env, [write]);
}


// ------------------------------------------------------
// CAMPAIGN HELPERS
// ------------------------------------------------------

function isCampaignActive(campaign) {
  if (!campaign) return false;

  if (
    campaign.status !== "active" ||
    campaign.enabled === false
  ) {
    return false;
  }

  const now = Date.now();

  if (campaign.startAt) {
    const start = Date.parse(campaign.startAt);

    if (Number.isFinite(start) && now < start) {
      return false;
    }
  }

  if (campaign.endAt) {
    const end = Date.parse(campaign.endAt);

    if (Number.isFinite(end) && now > end) {
      return false;
    }
  }

  return true;
}


async function getCampaign(env, campaignId) {
  return getDocument(env, "campaigns", campaignId);
}


async function getActiveCampaigns(env) {
  const campaigns = await queryCollection(
    env,
    "campaigns",
    500
  );

  return campaigns.filter(isCampaignActive);
}


// ------------------------------------------------------
// TASK SESSION HELPERS
// ------------------------------------------------------

async function getTaskSession(env, sessionId) {
  return getDocument(env, "taskSessions", sessionId);
}


function taskSessionIsValid(session, uid) {
  if (!session) return false;

  if (session.uid !== uid) return false;

  if (session.status !== "started") return false;

  if (!session.startedAt) return false;

  const started = Date.parse(session.startedAt);

  if (!Number.isFinite(started)) return false;

  return true;
}


// ------------------------------------------------------
// TASK DATE HELPERS
// ------------------------------------------------------

function getUTCDateKey(value = new Date()) {
  return new Date(value).toISOString().slice(0, 10);
}


function getDayStartISO(day = getUTCDateKey()) {
  return `${day}T00:00:00.000Z`;
}


function getDayEndISO(day = getUTCDateKey()) {
  return `${day}T23:59:59.999Z`;
}


// ------------------------------------------------------
// APPROVED TASK COUNT
// ------------------------------------------------------

async function getApprovedTasksToday(env, uid) {
  const today = getUTCDateKey();

  const submissions = await queryCollection(
    env,
    "taskSubmissions",
    1000
  );

  return submissions.filter(item => {
    if (item.uid !== uid) return false;

    if (item.status !== "approved") return false;

    const approvedAt = Date.parse(
      item.approvedAt || item.createdAt || ""
    );

    if (!Number.isFinite(approvedAt)) return false;

    return getUTCDateKey(new Date(approvedAt)) === today;
  }).length;
}


// ------------------------------------------------------
// DAILY TASK COUNTER
// ------------------------------------------------------

function dailyCounterId(uid, day = getUTCDateKey()) {
  return `${uid}_${day}`.replace(/[^a-zA-Z0-9_-]/g, "_");
}


async function getDailyCounter(env, uid, day = getUTCDateKey()) {
  return getDocument(
    env,
    "taskDailyCounters",
    dailyCounterId(uid, day)
  );
}


// ------------------------------------------------------
// TASK REWARD LEDGER
// ------------------------------------------------------

function createTaskRewardLedger({
  uid,
  campaignId,
  sessionId,
  amount = CONFIG.TASK_REWARD
}) {
  return {
    uid,
    campaignId,
    sessionId,
    type: "task_reward",
    amount,
    currency: "POINTS",
    status: "credited",
    createdAt: nowISO()
  };
}


// ------------------------------------------------------
// TASK COMPLETION VALIDATION
// ------------------------------------------------------

function validateTaskCompletion(session) {
  if (!session) {
    return {
      valid: false,
      message: "Task session not found."
    };
  }

  if (session.status === "approved") {
    return {
      valid: false,
      message: "This task has already been completed."
    };
  }

  if (session.status !== "started") {
    return {
      valid: false,
      message: "This task session is no longer active."
    };
  }

  const startedAt = Date.parse(session.startedAt);

  if (!Number.isFinite(startedAt)) {
    return {
      valid: false,
      message: "Invalid task start time."
    };
  }

  const elapsedSeconds =
    (Date.now() - startedAt) / 1000;

  if (
    elapsedSeconds <
    CONFIG.MIN_TASK_DURATION
  ) {
    return {
      valid: false,
      message:
        `Please complete at least ${CONFIG.MIN_TASK_DURATION} seconds before submitting.`
    };
  }

  return {
    valid: true,
    elapsedSeconds: Math.floor(elapsedSeconds)
  };
}


// ------------------------------------------------------
// TASK SESSION CREATION DATA
// ------------------------------------------------------

function buildTaskSession({
  uid,
  campaign,
  sessionId
}) {
  const now = nowISO();

  return {
    uid,
    campaignId: campaign.id,
    campaignTitle: getString(campaign.title, 150),
    status: "started",
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS",
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    startedAt: now,
    dateKey: getUTCDateKey(),
    createdAt: now,
    updatedAt: now
  };
}


// ------------------------------------------------------
// REGISTRATION PAYMENT VALIDATION
// ------------------------------------------------------

function validateRegistrationPayment({
  amount,
  method
}) {
  if (Number(amount) !== CONFIG.REGISTRATION_FEE) {
    return {
      valid: false,
      message:
        `Registration payment must be ${CONFIG.REGISTRATION_FEE} FC.`
    };
  }

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    return {
      valid: false,
      message: "Unsupported payment method."
    };
  }

  return { valid: true };
}


// ------------------------------------------------------
// WITHDRAWAL VALIDATION
// ------------------------------------------------------

function validateWithdrawalAmount(amount) {
  if (!Number.isFinite(amount)) {
    return {
      valid: false,
      message: "Invalid withdrawal amount."
    };
  }

  if (
    amount < CONFIG.MIN_WITHDRAWAL ||
    !Number.isInteger(amount)
  ) {
    return {
      valid: false,
      message:
        `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL} FC.`
    };
  }

  return { valid: true };
}


// ------------------------------------------------------
// REFERRAL CODE GENERATOR
// ------------------------------------------------------

function generateReferralCode() {
  const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

  const random = new Uint8Array(10);

  crypto.getRandomValues(random);

  let code = "GT";

  for (const value of random) {
    code += characters[value % characters.length];
  }

  return code;
}


// ------------------------------------------------------
// END PART 3/5
// ------------------------------------------------------// ======================================================
// GAEL TECH WORKER v7.0
// PART 4/5 — MEMBER AND TASK HANDLERS
// ======================================================


// ------------------------------------------------------
// MEMBER PROFILE
// ------------------------------------------------------

async function handleMember(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;
  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  if (
    user.status === "blocked" ||
    user.status === "suspended"
  ) {
    return errorResponse("Your account is suspended.", 403);
  }

  return successResponse({
    member: {
      uid: auth.uid,
      name: user.name || user.fullName || "",
      email: auth.email,
      phone: user.phone || "",
      referralCode: user.referralCode || "",
      sponsorCode: user.sponsorCode || "",
      status: user.status || "pending",
      paymentStatus: user.paymentStatus || "pending",
      registrationStatus: user.registrationStatus || "pending",
      cashBalance: getNumber(user.cashBalance),
      referralBalance: getNumber(user.referralBalance),
      entertainmentPoints: getNumber(user.entertainmentPoints),
      createdAt: user.createdAt || null
    }
  });
}


// ------------------------------------------------------
// MEMBER TASK LIST
// ------------------------------------------------------

async function handleGetTasks(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const member = await requireActiveMember(
    env,
    authentication.auth
  );

  if (!member.success) {
    return member.response;
  }

  const campaigns = await getActiveCampaigns(env);

  const dailyCount = await getApprovedTasksToday(
    env,
    authentication.auth.uid
  );

  const remaining = Math.max(
    0,
    CONFIG.DAILY_TASK_LIMIT - dailyCount
  );

  const tasks = campaigns.map(campaign => ({
    id: campaign.id,
    title: campaign.title || "Available task",
    description: campaign.description || "",
    category: campaign.category || "daily",
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS",
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    url: campaign.url || "",
    status: "available"
  }));

  return successResponse({
    tasks,
    daily: {
      completed: dailyCount,
      limit: CONFIG.DAILY_TASK_LIMIT,
      remaining
    }
  });
}


// ------------------------------------------------------
// START TASK
// ------------------------------------------------------

async function handleStartTask(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;

  const member = await requireActiveMember(env, auth);

  if (!member.success) {
    return member.response;
  }

  const body = await readJSON(request);

  const campaignId = getString(body.campaignId, 150);

  if (!campaignId) {
    return errorResponse("Campaign ID is required.");
  }

  const dailyCount = await getApprovedTasksToday(
    env,
    auth.uid
  );

  if (dailyCount >= CONFIG.DAILY_TASK_LIMIT) {
    return errorResponse(
      "You have reached today's task limit.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const campaign = await getCampaign(env, campaignId);

  if (!isCampaignActive(campaign)) {
    return errorResponse(
      "This campaign is no longer available.",
      404
    );
  }

  const sessionId = generateId("SESSION");

  const session = buildTaskSession({
    uid: auth.uid,
    campaign,
    sessionId
  });

  try {
    await createOnlyWrite(
      env,
      "taskSessions",
      sessionId,
      session
    );
  } catch (error) {
    console.error("Task start failed:", error);

    return errorResponse(
      "Unable to start this task.",
      500
    );
  }

  return successResponse({
    sessionId,
    campaignId,
    title: campaign.title || "Available task",
    url: campaign.url || "",
    startedAt: session.startedAt,
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS"
  }, 201);
}


// ------------------------------------------------------
// ATOMIC TASK COMPLETION
// ------------------------------------------------------

async function commitTaskCompletion(
  env,
  auth,
  user,
  session
) {
  if (!user._updateTime || !session._updateTime) {
    throw new Error("Missing Firestore update version.");
  }

  const now = nowISO();

  const newPoints =
    getNumber(user.entertainmentPoints) +
    CONFIG.TASK_REWARD;

  const sessionId = session.id;

  const userPath =
    `${FIRESTORE_BASE}/users/${encodeURIComponent(auth.uid)}`;

  const sessionPath =
    `${FIRESTORE_BASE}/taskSessions/${encodeURIComponent(sessionId)}`;

  const ledgerId = `task_${sessionId}`;

  const ledgerPath =
    `${FIRESTORE_BASE}/pointsLedger/${encodeURIComponent(ledgerId)}`;

  const submissionId = `submission_${sessionId}`;

  const submissionPath =
    `${FIRESTORE_BASE}/taskSubmissions/${encodeURIComponent(submissionId)}`;

  const day = getUTCDateKey();

  const counterId = dailyCounterId(auth.uid, day);

  const counterPath =
    `${FIRESTORE_BASE}/taskDailyCounters/${encodeURIComponent(counterId)}`;

  const existingCounter = await getDailyCounter(
    env,
    auth.uid,
    day
  );

  const counterCount = getNumber(
    existingCounter?.approvedCount
  );

  if (counterCount >= CONFIG.DAILY_TASK_LIMIT) {
    throw new Error("DAILY_LIMIT_REACHED");
  }

  const counterWrite = existingCounter
    ? {
        update: {
          name: counterPath,
          fields: encodeFirestoreFields({
            uid: auth.uid,
            day,
            approvedCount: counterCount + 1,
            updatedAt: now
          })
        },
        updateMask: {
          fieldPaths: [
            "uid",
            "day",
            "approvedCount",
            "updatedAt"
          ]
        },
        currentDocument: {
          updateTime: existingCounter._updateTime
        }
      }
    : {
        update: {
          name: counterPath,
          fields: encodeFirestoreFields({
            uid: auth.uid,
            day,
            approvedCount: 1,
            createdAt: now,
            updatedAt: now
          })
        },
        currentDocument: {
          exists: false
        }
      };

  const writes = [
    {
      update: {
        name: userPath,
        fields: encodeFirestoreFields({
          entertainmentPoints: newPoints,
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: [
          "entertainmentPoints",
          "updatedAt"
        ]
      },
      currentDocument: {
        updateTime: user._updateTime
      }
    },

    {
      update: {
        name: sessionPath,
        fields: encodeFirestoreFields({
          status: "approved",
          completedAt: now,
          approvedAt: now,
          reward: CONFIG.TASK_REWARD,
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: [
          "status",
          "completedAt",
          "approvedAt",
          "reward",
          "updatedAt"
        ]
      },
      currentDocument: {
        updateTime: session._updateTime
      }
    },

    {
      update: {
        name: ledgerPath,
        fields: encodeFirestoreFields(
          createTaskRewardLedger({
            uid: auth.uid,
            campaignId: session.campaignId,
            sessionId,
            amount: CONFIG.TASK_REWARD
          })
        )
      },
      currentDocument: {
        exists: false
      }
    },

    {
      update: {
        name: submissionPath,
        fields: encodeFirestoreFields({
          uid: auth.uid,
          campaignId: session.campaignId,
          sessionId,
          status: "approved",
          reward: CONFIG.TASK_REWARD,
          currency: "POINTS",
          approvedAt: now,
          createdAt: now
        })
      },
      currentDocument: {
        exists: false
      }
    },

    counterWrite
  ];

  await commitFirestoreWrites(env, writes);

  return {
    points: newPoints,
    reward: CONFIG.TASK_REWARD
  };
}


// ------------------------------------------------------
// COMPLETE TASK
// ------------------------------------------------------

async function handleCompleteTask(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;

  const member = await requireActiveMember(env, auth);

  if (!member.success) {
    return member.response;
  }

  const body = await readJSON(request);

  const sessionId = getString(body.sessionId, 150);

  if (!sessionId) {
    return errorResponse("Task session ID is required.");
  }

  const session = await getTaskSession(env, sessionId);

  if (!taskSessionIsValid(session, auth.uid)) {
    return errorResponse(
      "Invalid or expired task session.",
      403
    );
  }

  const validation = validateTaskCompletion(session);

  if (!validation.valid) {
    return errorResponse(
      validation.message,
      400,
      "TASK_VALIDATION_FAILED"
    );
  }

  const campaign = await getCampaign(
    env,
    session.campaignId
  );

  if (!isCampaignActive(campaign)) {
    return errorResponse(
      "This campaign is no longer active.",
      400
    );
  }

  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  try {
    const result = await commitTaskCompletion(
      env,
      auth,
      user,
      session
    );

    return successResponse({
      status: "approved",
      reward: result.reward,
      currency: "POINTS",
      entertainmentPoints: result.points,
      message: "Task completed successfully."
    });

  } catch (error) {
    console.error("Task completion failed:", error);

    if (error.message === "DAILY_LIMIT_REACHED") {
      return errorResponse(
        "You have reached today's task limit.",
        429,
        "DAILY_LIMIT_REACHED"
      );
    }

    return errorResponse(
      "Task completion failed. Refresh your account and try again.",
      409,
      "TASK_COMPLETION_CONFLICT"
    );
  }
}


// ------------------------------------------------------
// DAILY TASK STATUS
// ------------------------------------------------------

async function handleTaskDaily(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const member = await requireActiveMember(
    env,
    authentication.auth
  );

  if (!member.success) {
    return member.response;
  }

  const count = await getApprovedTasksToday(
    env,
    authentication.auth.uid
  );

  return successResponse({
    completed: count,
    limit: CONFIG.DAILY_TASK_LIMIT,
    remaining: Math.max(
      0,
      CONFIG.DAILY_TASK_LIMIT - count
    ),
    rewardPerTask: CONFIG.TASK_REWARD
  });
}


// ------------------------------------------------------
// LEGACY TASK SUBMISSION
// ------------------------------------------------------

async function handleLegacyTaskSubmission() {
  return errorResponse(
    "This task endpoint is no longer supported. Use /tasks/start and /tasks/complete.",
    410,
    "LEGACY_ENDPOINT"
  );
}


// ======================================================
// END PART 4/5
// ======================================================// ======================================================
// GAEL TECH WORKER v7.0
// PART 5/5 — PAYMENTS, REFERRALS, ADMIN AND ROUTER
// ======================================================


// ------------------------------------------------------
// REGISTRATION PAYMENT
// ------------------------------------------------------

async function handleRegistrationPayment(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;
  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member not found.", 404);
  }

  const body = await readJSON(request);

  const method = getString(body.method, 50);
  const reference = getString(
    body.transactionReference || body.reference,
    120
  );

  const validation = validateRegistrationPayment({
    amount: Number(body.amount),
    method
  });

  if (!validation.valid) {
    return errorResponse(validation.message);
  }

  if (!reference) {
    return errorResponse("Transaction reference is required.");
  }

  const payments = await queryCollection(
    env,
    "registrationPayments",
    1000
  );

  const duplicate = payments.some(payment =>
    payment.transactionReference === reference &&
    payment.status !== "rejected"
  );

  if (duplicate) {
    return errorResponse(
      "This transaction reference has already been submitted.",
      409
    );
  }

  const paymentId = generateId("REGPAY");
  const now = nowISO();

  try {
    await createOnlyWrite(
      env,
      "registrationPayments",
      paymentId,
      {
        uid: auth.uid,
        amount: CONFIG.REGISTRATION_FEE,
        currency: "FC",
        method,
        transactionReference: reference,
        status: "pending",
        createdAt: now,
        updatedAt: now
      }
    );

  } catch (error) {
    console.error("Registration payment:", error);

    return errorResponse(
      "Unable to submit registration payment.",
      500
    );
  }

  return successResponse({
    paymentId,
    status: "pending",
    message: "Your payment is awaiting administrator approval."
  }, 201);
}


// ------------------------------------------------------
// WITHDRAWAL REQUEST
// ------------------------------------------------------

async function handleCreateWithdrawal(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;

  const member = await requireActiveMember(env, auth);

  if (!member.success) {
    return member.response;
  }

  const body = await readJSON(request);

  const amount = Number(body.amount);
  const method = getString(body.method, 50);
  const accountNumber = getString(body.accountNumber, 100);
  const accountName = getString(body.accountName, 100);

  const validation = validateWithdrawalAmount(amount);

  if (!validation.valid) {
    return errorResponse(validation.message);
  }

  if (!method || !accountNumber || !accountName) {
    return errorResponse(
      "Complete all withdrawal details."
    );
  }

  const user = member.user;
  const balance = getNumber(user.referralBalance);

  if (amount > balance) {
    return errorResponse("Insufficient referral balance.");
  }

  if (!user._updateTime) {
    return errorResponse(
      "Unable to verify your wallet.",
      500
    );
  }

  const id = generateId("WITHDRAWAL");
  const now = nowISO();

  const userPath =
    `${FIRESTORE_BASE}/users/${encodeURIComponent(auth.uid)}`;

  const withdrawalPath =
    `${FIRESTORE_BASE}/withdrawals/${encodeURIComponent(id)}`;

  try {
    await commitFirestoreWrites(env, [
      {
        update: {
          name: userPath,
          fields: encodeFirestoreFields({
            referralBalance: balance - amount,
            updatedAt: now
          })
        },
        updateMask: {
          fieldPaths: ["referralBalance", "updatedAt"]
        },
        currentDocument: {
          updateTime: user._updateTime
        }
      },
      {
        update: {
          name: withdrawalPath,
          fields: encodeFirestoreFields({
            uid: auth.uid,
            amount,
            currency: "FC",
            method,
            accountNumber,
            accountName,
            status: "pending",
            createdAt: now,
            updatedAt: now
          })
        },
        currentDocument: {
          exists: false
        }
      }
    ]);

  } catch (error) {
    console.error("Withdrawal request:", error);

    return errorResponse(
      "Withdrawal request failed. Refresh your wallet.",
      409
    );
  }

  return successResponse({
    withdrawalId: id,
    status: "pending",
    message: "Withdrawal submitted for administrator review."
  }, 201);
}


// ------------------------------------------------------
// REFERRAL COMMISSIONS
// ------------------------------------------------------

async function creditReferralCommissions(env, activatedUid) {
  const activatedUser = await getUser(env, activatedUid);

  if (!activatedUser) return;

  const sponsorCode = getString(
    activatedUser.sponsorCode ||
    activatedUser.referralCodeUsed,
    50
  );

  if (!sponsorCode) return;

  const firstCode = await getDocument(
    env,
    "referralCodes",
    sponsorCode
  );

  if (!firstCode?.uid) return;

  const sponsors = [];

  let currentSponsorUid = firstCode.uid;

  for (let level = 1; level <= 3; level++) {
    if (!currentSponsorUid || currentSponsorUid === activatedUid) {
      break;
    }

    const sponsor = await getUser(env, currentSponsorUid);

    if (!sponsor) break;

    sponsors.push({
      uid: currentSponsorUid,
      level,
      amount: CONFIG.REFERRAL_COMMISSIONS[level]
    });

    if (!sponsor.sponsorCode) break;

    const nextCode = await getDocument(
      env,
      "referralCodes",
      sponsor.sponsorCode
    );

    currentSponsorUid = nextCode?.uid || null;
  }

  for (const item of sponsors) {
    const sponsor = await getUser(env, item.uid);

    if (!sponsor?._updateTime) continue;

    const ledgerId =
      `activation_${activatedUid}_level_${item.level}`;

    const ledgerPath =
      `${FIRESTORE_BASE}/referralCommissions/${encodeURIComponent(ledgerId)}`;

    const userPath =
      `${FIRESTORE_BASE}/users/${encodeURIComponent(item.uid)}`;

    const now = nowISO();

    const balance = getNumber(sponsor.referralBalance);

    try {
      await commitFirestoreWrites(env, [
        {
          update: {
            name: userPath,
            fields: encodeFirestoreFields({
              referralBalance: balance + item.amount,
              updatedAt: now
            })
          },
          updateMask: {
            fieldPaths: ["referralBalance", "updatedAt"]
          },
          currentDocument: {
            updateTime: sponsor._updateTime
          }
        },
        {
          update: {
            name: ledgerPath,
            fields: encodeFirestoreFields({
              uid: item.uid,
              referredUid: activatedUid,
              level: item.level,
              amount: item.amount,
              currency: "FC",
              status: "credited",
              createdAt: now
            })
          },
          currentDocument: {
            exists: false
          }
        }
      ]);

    } catch (error) {
      console.error(
        "Referral commission error:",
        item.level,
        error
      );
    }
  }
}


// ------------------------------------------------------
// ADMIN AUTHORIZATION
// ------------------------------------------------------

async function authorizeAdmin(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication;
  }

  const result = await requireAdmin(
    env,
    authentication.auth
  );

  if (!result.success) {
    return result;
  }

  return {
    success: true,
    auth: authentication.auth,
    user: result.user
  };
}


// ------------------------------------------------------
// ADMIN OVERVIEW
// ------------------------------------------------------

async function handleAdminOverview(request, env) {
  const admin = await authorizeAdmin(request, env);

  if (!admin.success) return admin.response;

  const [
    users,
    payments,
    withdrawals,
    referrals
  ] = await Promise.all([
    queryCollection(env, "users"),
    queryCollection(env, "registrationPayments"),
    queryCollection(env, "withdrawals"),
    queryCollection(env, "referrals")
  ]);

  return successResponse({
    overview: {
      totalUsers: users.length,

      activeUsers: users.filter(user =>
        user.paymentStatus === "approved" &&
        user.registrationStatus === "approved"
      ).length,

      suspendedUsers: users.filter(user =>
        user.status === "suspended" ||
        user.status === "blocked"
      ).length,

      totalReferrals: referrals.length,

      totalWithdrawals: withdrawals.length,

      pendingWithdrawals: withdrawals.filter(
        item => item.status === "pending"
      ).length,

      pendingPayments: payments.filter(
        item => item.status === "pending"
      ).length
    }
  });
}


// ------------------------------------------------------
// ADMIN COLLECTION LIST
// ------------------------------------------------------

async function handleAdminList(
  request,
  env,
  collection
) {
  const admin = await authorizeAdmin(request, env);

  if (!admin.success) return admin.response;

  const items = await queryCollection(env, collection);

  return successResponse({ items });
}


// ------------------------------------------------------
// ADMIN PAYMENT REVIEW
// ------------------------------------------------------

async function handleAdminPaymentDecision(
  request,
  env,
  paymentId
) {
  const admin = await authorizeAdmin(request, env);

  if (!admin.success) return admin.response;

  const payment = await getDocument(
    env,
    "registrationPayments",
    paymentId
  );

  if (!payment) {
    return errorResponse("Payment not found.", 404);
  }

  if (payment.status !== "pending") {
    return errorResponse(
      "Payment has already been reviewed.",
      409
    );
  }

  const body = await readJSON(request);

  const decision = getString(
    body.decision,
    20
  ).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Invalid payment decision.");
  }

  const user = await getUser(env, payment.uid);

  if (!user?._updateTime || !payment._updateTime) {
    return errorResponse(
      "Payment or member record is invalid.",
      409
    );
  }

  const now = nowISO();

  const paymentPath =
    `${FIRESTORE_BASE}/registrationPayments/${encodeURIComponent(paymentId)}`;

  const writes = [
    {
      update: {
        name: paymentPath,
        fields: encodeFirestoreFields({
          status: decision,
          reviewedAt: now,
          reviewedBy: admin.auth.uid,
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: [
          "status",
          "reviewedAt",
          "reviewedBy",
          "updatedAt"
        ]
      },
      currentDocument: {
        updateTime: payment._updateTime
      }
    }
  ];

  if (decision === "approved") {
    const userPath =
      `${FIRESTORE_BASE}/users/${encodeURIComponent(payment.uid)}`;

    writes.push({
      update: {
        name: userPath,
        fields: encodeFirestoreFields({
          paymentStatus: "approved",
          registrationStatus: "approved",
          status: "active",
          activatedAt: now,
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: [
          "paymentStatus",
          "registrationStatus",
          "status",
          "activatedAt",
          "updatedAt"
        ]
      },
      currentDocument: {
        updateTime: user._updateTime
      }
    });
  }

  try {
    await commitFirestoreWrites(env, writes);
  } catch (error) {
    console.error("Payment review:", error);

    return errorResponse(
      "Payment review conflict. Refresh and retry.",
      409
    );
  }

  if (decision === "approved") {
    await creditReferralCommissions(env, payment.uid);
  }

  return successResponse({
    status: decision,
    message: `Payment ${decision}.`
  });
}


// ------------------------------------------------------
// ADMIN WITHDRAWAL REVIEW
// ------------------------------------------------------

async function handleAdminWithdrawalDecision(
  request,
  env,
  withdrawalId
) {
  const admin = await authorizeAdmin(request, env);

  if (!admin.success) return admin.response;

  const withdrawal = await getDocument(
    env,
    "withdrawals",
    withdrawalId
  );

  if (!withdrawal) {
    return errorResponse("Withdrawal not found.", 404);
  }

  if (withdrawal.status !== "pending") {
    return errorResponse(
      "Withdrawal has already been reviewed.",
      409
    );
  }

  const body = await readJSON(request);

  const decision = getString(
    body.decision,
    20
  ).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Invalid withdrawal decision.");
  }

  const now = nowISO();

  const withdrawalPath =
    `${FIRESTORE_BASE}/withdrawals/${encodeURIComponent(withdrawalId)}`;

  const writes = [
    {
      update: {
        name: withdrawalPath,
        fields: encodeFirestoreFields({
          status: decision,
          reviewedAt: now,
          reviewedBy: admin.auth.uid,
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: [
          "status",
          "reviewedAt",
          "reviewedBy",
          "updatedAt"
        ]
      },
      currentDocument: {
        updateTime: withdrawal._updateTime
      }
    }
  ];

  if (decision === "rejected") {
    const user = await getUser(env, withdrawal.uid);

    if (!user?._updateTime) {
      return errorResponse("Member wallet not found.", 404);
    }

    const userPath =
      `${FIRESTORE_BASE}/users/${encodeURIComponent(withdrawal.uid)}`;

    writes.push({
      update: {
        name: userPath,
        fields: encodeFirestoreFields({
          referralBalance:
            getNumber(user.referralBalance) +
            Number(withdrawal.amount),
          updatedAt: now
        })
      },
      updateMask: {
        fieldPaths: ["referralBalance", "updatedAt"]
      },
      currentDocument: {
        updateTime: user._updateTime
      }
    });
  }

  try {
    await commitFirestoreWrites(env, writes);
  } catch (error) {
    console.error("Withdrawal review:", error);

    return errorResponse(
      "Withdrawal review conflict. Refresh and retry.",
      409
    );
  }

  return successResponse({
    status: decision,
    message: `Withdrawal ${decision}.`
  });
}


// ------------------------------------------------------
// HEALTH CHECK
// ------------------------------------------------------

async function handleHealth() {
  return successResponse({
    service: "GAEL TECH API",
    version: CONFIG.VERSION,

    features: [
      "firebase-authentication",
      "member-profile",
      "campaign-management",
      "task-sessions",
      "automatic-task-rewards",
      "daily-task-limit",
      "points-ledger",
      "registration-payments",
      "withdrawal-requests",
      "three-level-referrals",
      "admin-overview",
      "admin-user-management",
      "admin-payment-review",
      "admin-withdrawal-review",
      "cors"
    ]
  });
}


// ------------------------------------------------------
// MAIN ROUTER
// ------------------------------------------------------

async function handleRequest(request, env) {
  const url = new URL(request.url);

  const path =
    url.pathname.replace(/\/+$/, "") || "/";

  const method = request.method.toUpperCase();

  // Handle browser preflight before authentication.
  if (method === "OPTIONS") {
    return optionsResponse();
  }

  const origin = request.headers.get("Origin");

  if (
    origin &&
    origin !== CONFIG.ALLOWED_ORIGIN
  ) {
    return errorResponse(
      "Origin not allowed.",
      403,
      "CORS_DENIED"
    );
  }

  try {
    if (method === "GET" && path === "/health") {
      return await handleHealth();
    }

    if (method === "GET" && path === "/member") {
      return await handleMember(request, env);
    }

    if (method === "GET" && path === "/tasks") {
      return await handleGetTasks(request, env);
    }

    if (method === "POST" && path === "/tasks/start") {
      return await handleStartTask(request, env);
    }

    if (method === "POST" && path === "/tasks/complete") {
      return await handleCompleteTask(request, env);
    }

    if (method === "GET" && path === "/tasks/daily") {
      return await handleTaskDaily(request, env);
    }

    if (method === "POST" && path === "/tasks/submit") {
      return await handleLegacyTaskSubmission();
    }

    if (
      method === "POST" &&
      path === "/registration-payment"
    ) {
      return await handleRegistrationPayment(request, env);
    }

    if (method === "POST" && path === "/withdrawals") {
      return await handleCreateWithdrawal(request, env);
    }

    if (
      method === "GET" &&
      path === "/admin/overview"
    ) {
      return await handleAdminOverview(request, env);
    }

    if (
      method === "GET" &&
      path === "/admin/users"
    ) {
      return await handleAdminList(request, env, "users");
    }

    if (
      method === "GET" &&
      path === "/admin/payments"
    ) {
      return await handleAdminList(
        request,
        env,
        "registrationPayments"
      );
    }

    if (
      method === "GET" &&
      path === "/admin/withdrawals"
    ) {
      return await handleAdminList(
        request,
        env,
        "withdrawals"
      );
    }

    if (
      method === "GET" &&
      path === "/admin/referrals"
    ) {
      return await handleAdminList(
        request,
        env,
        "referrals"
      );
    }

    if (
      method === "GET" &&
      path === "/admin/logs"
    ) {
      return await handleAdminList(
        request,
        env,
        "adminLogs"
      );
    }

    const paymentMatch = path.match(
      /^\/admin\/payments\/([^/]+)\/decision$/
    );

    if (method === "POST" && paymentMatch) {
      return await handleAdminPaymentDecision(
        request,
        env,
        decodeURIComponent(paymentMatch[1])
      );
    }

    const withdrawalMatch = path.match(
      /^\/admin\/withdrawals\/([^/]+)\/decision$/
    );

    if (method === "POST" && withdrawalMatch) {
      return await handleAdminWithdrawalDecision(
        request,
        env,
        decodeURIComponent(withdrawalMatch[1])
      );
    }

    return errorResponse(
      "Endpoint not found.",
      404,
      "NOT_FOUND"
    );

  } catch (error) {
    console.error("GAEL TECH API error:", {
      message: error.message,
      status: error.status
    });

    return errorResponse(
      "An internal server error occurred.",
      500,
      "INTERNAL_ERROR"
    );
  }
}


// ------------------------------------------------------
// CLOUDFLARE WORKER ENTRY POINT
// ------------------------------------------------------

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env);
  }
};


// ======================================================
// END GAEL TECH WORKER v7.0
// ======================================================
