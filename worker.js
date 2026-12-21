
// ======================================================
// GAEL TECH WORKER — FINAL VERSION
// PART 1/5 — CONFIGURATION AND CORE UTILITIES
// ======================================================

const CONFIG = {
  PROJECT_ID: "gael-tech",
  ADMIN_EMAIL: "gaelmpango080@gmail.com",
  ALLOWED_ORIGIN: "https://gaelpro1.github.io",
  VERSION: "8.0",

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
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
  "Vary": "Origin"
};

function optionsResponse() {
  return new Response(null, {
    status: 204,
    headers: CORS_HEADERS
  });
}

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

  return new Response(JSON.stringify(data), {
    status,
    headers
  });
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

function getUTCDateKey(value = new Date()) {
  return new Date(value).toISOString().slice(0, 10);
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
  return JSON.parse(
    new TextDecoder().decode(
      base64UrlDecode(value)
    )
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
    if (!Number.isFinite(value)) {
      throw new Error("Invalid Firestore number.");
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
    ...decodeFirestoreFields(document.fields || {}),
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

    body: options.body !== undefined
      ? JSON.stringify(options.body)
      : undefined
  });

  const responseText = await response.text();
  const result = safeJSON(responseText);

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
// PART 2/5 — AUTHENTICATION AND SECURITY
// ======================================================

let googleTokenCache = {
  token: null,
  expiresAt: 0
};

let firebaseCertCache = {
  certs: null,
  expiresAt: 0
};

// ------------------------------------------------------
// GOOGLE SERVICE ACCOUNT ACCESS TOKEN
// ------------------------------------------------------

function pemToArrayBuffer(pem) {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

async function importPrivateKey(privateKey) {
  return crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKey),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );
}

async function createGoogleJWT(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const claims = {
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsigned =
    base64UrlEncode(JSON.stringify(header)) +
    "." +
    base64UrlEncode(JSON.stringify(claims));

  const key = await importPrivateKey(serviceAccount.private_key);

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    encoder.encode(unsigned)
  );

  return unsigned + "." + base64UrlEncode(new Uint8Array(signature));
}

async function getGoogleAccessToken(env, serviceAccount) {
  if (
    googleTokenCache.token &&
    googleTokenCache.expiresAt > Date.now() + 60000
  ) {
    return googleTokenCache.token;
  }

  const assertion = await createGoogleJWT(serviceAccount);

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

  const result = safeJSON(await response.text());

  if (!response.ok || !result?.access_token) {
    throw new Error(
      result?.error_description ||
      result?.error ||
      "Unable to obtain Google access token."
    );
  }

  googleTokenCache = {
    token: result.access_token,
    expiresAt: Date.now() + (Number(result.expires_in || 3600) * 1000)
  };

  return googleTokenCache.token;
}

// ------------------------------------------------------
// FIREBASE PUBLIC CERTIFICATES
// ------------------------------------------------------

async function getFirebaseCertificates() {
  if (
    firebaseCertCache.certs &&
    firebaseCertCache.expiresAt > Date.now()
  ) {
    return firebaseCertCache.certs;
  }

  const response = await fetch(FIREBASE_CERTS, {
    headers: {
      "Cache-Control": "no-cache"
    }
  });

  if (!response.ok) {
    throw new Error("Unable to retrieve Firebase public certificates.");
  }

  const certs = safeJSON(await response.text());

  if (!certs || typeof certs !== "object") {
    throw new Error("Invalid Firebase certificate response.");
  }

  const cacheControl = response.headers.get("Cache-Control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 3600;

  firebaseCertCache = {
    certs,
    expiresAt: Date.now() + Math.max(60, maxAge) * 1000
  };

  return certs;
}

// ------------------------------------------------------
// X509 CERTIFICATE CONVERSION
// ------------------------------------------------------

function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function readDERLength(bytes, state) {
  if (state.position >= bytes.length) {
    throw new Error("Invalid certificate encoding.");
  }

  let length = bytes[state.position++];

  if (length < 128) return length;

  const count = length & 127;

  if (count === 0 || count > 4) {
    throw new Error("Invalid DER length.");
  }

  length = 0;

  for (let i = 0; i < count; i++) {
    if (state.position >= bytes.length) {
      throw new Error("Invalid DER certificate.");
    }

    length = (length * 256) + bytes[state.position++];
  }

  return length;
}

function readDERElement(bytes, state, expectedTag) {
  if (bytes[state.position++] !== expectedTag) {
    throw new Error("Unexpected DER certificate element.");
  }

  const length = readDERLength(bytes, state);
  const start = state.position;
  const end = start + length;

  if (end > bytes.length) {
    throw new Error("Invalid DER certificate boundary.");
  }

  state.position = end;

  return {
    start,
    end,
    bytes: bytes.slice(start, end)
  };
}

function extractCertificatePublicKey(certificate) {
  const bytes = base64ToBytes(
    certificate
      .replace(/-----BEGIN CERTIFICATE-----/g, "")
      .replace(/-----END CERTIFICATE-----/g, "")
      .replace(/\s/g, "")
  );

  const state = { position: 0 };

  const outer = readDERElement(bytes, state, 0x30);
  const outerState = { position: outer.start };

  const tbs = readDERElement(bytes, outerState, 0x30);
  const tbsState = { position: 0 };

  const tbsBytes = tbs.bytes;

  if (tbsBytes[tbsState.position] === 0xa0) {
    readDERElement(tbsBytes, tbsState, 0xa0);
  }

  readDERElement(tbsBytes, tbsState, 0x02);
  readDERElement(tbsBytes, tbsState, 0x30);
  readDERElement(tbsBytes, tbsState, 0x30);
  readDERElement(tbsBytes, tbsState, 0x30);

  const subjectPublicKeyInfo = readDERElement(
    tbsBytes,
    tbsState,
    0x30
  );

  return subjectPublicKeyInfo.bytes;
}

async function importFirebaseCertificate(certificate) {
  const spki = extractCertificatePublicKey(certificate);

  return crypto.subtle.importKey(
    "spki",
    spki,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );
}

// ------------------------------------------------------
// FIREBASE ID TOKEN VERIFICATION
// ------------------------------------------------------

async function verifyFirebaseToken(token) {
  if (typeof token !== "string" || token.length > 12000) {
    throw new Error("Invalid authentication token.");
  }

  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Malformed Firebase token.");
  }

  const header = decodeBase64UrlJSON(parts[0]);
  const payload = decodeBase64UrlJSON(parts[1]);

  if (
    header.alg !== "RS256" ||
    typeof header.kid !== "string" ||
    !header.kid
  ) {
    throw new Error("Unsupported Firebase token.");
  }

  const certificates = await getFirebaseCertificates();
  const certificate = certificates[header.kid];

  if (!certificate) {
    throw new Error("Unknown Firebase signing key.");
  }

  const publicKey = await importFirebaseCertificate(certificate);

  const signedContent = encoder.encode(parts[0] + "." + parts[1]);
  const signature = base64UrlDecode(parts[2]);

  const validSignature = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    signedContent
  );

  if (!validSignature) {
    throw new Error("Invalid Firebase token signature.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    payload.aud !== CONFIG.PROJECT_ID ||
    payload.iss !==
      "https://securetoken.google.com/" + CONFIG.PROJECT_ID ||
    !payload.sub ||
    typeof payload.sub !== "string" ||
    payload.sub.length > 128 ||
    !payload.exp ||
    !payload.iat ||
    payload.exp <= now ||
    payload.iat > now + 60 ||
    payload.auth_time > now + 60
  ) {
    throw new Error("Expired or invalid Firebase token.");
  }

  return payload;
}

// ------------------------------------------------------
// BEARER TOKEN AUTHENTICATION
// ------------------------------------------------------

function getBearerToken(request) {
  const authorization = request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  return match ? match[1].trim() : null;
}

async function authenticateRequest(request) {
  const token = getBearerToken(request);

  if (!token) {
    throw new Error("Authentication required.");
  }

  const payload = await verifyFirebaseToken(token);

  return {
    uid: payload.sub,
    email: getString(payload.email, 254).toLowerCase(),
    emailVerified: payload.email_verified === true,
    name: getString(payload.name, 120),
    firebaseClaims: payload
  };
}

// ------------------------------------------------------
// FIRESTORE DOCUMENT HELPERS
// ------------------------------------------------------

function firestoreDocumentPath(collection, id) {
  return collection + "/" + encodeURIComponent(id);
}

async function getDocument(env, collection, id) {
  try {
    const result = await firestoreRequest(
      env,
      firestoreDocumentPath(collection, id)
    );

    return decodeFirestoreDocument(result);
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

async function getUser(env, uid) {
  return getDocument(env, "users", uid);
}

function getMemberStatus(user) {
  const status = getString(user?.status, 40).toLowerCase();

  if (
    status === "suspended" ||
    status === "blocked" ||
    user?.suspended === true ||
    user?.blocked === true
  ) {
    return "blocked";
  }

  const paymentStatus = getString(
    user?.paymentStatus,
    40
  ).toLowerCase();

  const registrationStatus = getString(
    user?.registrationStatus,
    40
  ).toLowerCase();

  if (
    paymentStatus !== "approved" ||
    registrationStatus !== "approved"
  ) {
    return "pending";
  }

  return "active";
}

// ------------------------------------------------------
// ACTIVE MEMBER AUTHORIZATION
// ------------------------------------------------------

async function requireActiveMember(request, env) {
  const auth = await authenticateRequest(request);

  const user = await getUser(env, auth.uid);

  if (!user) {
    throw new Error("Member profile not found.");
  }

  const memberStatus = getMemberStatus(user);

  if (memberStatus === "blocked") {
    throw new Error("Your account is suspended or blocked.");
  }

  if (memberStatus !== "active") {
    throw new Error("Your registration or payment is still pending approval.");
  }

  return {
    ...auth,
    user
  };
}

// ------------------------------------------------------
// ADMIN AUTHORIZATION
// ------------------------------------------------------

// IMPORTANT:
// Admin access is restricted to the configured verified
// Firebase email. A Firestore role field alone cannot
// grant administrator access.

async function requireAdmin(request) {
  const auth = await authenticateRequest(request);

  if (
    !auth.emailVerified ||
    auth.email !== CONFIG.ADMIN_EMAIL.toLowerCase()
  ) {
    throw new Error("Administrator access denied.");
  }

  return auth;
}// ======================================================
// PART 3/5 — FIRESTORE, CAMPAIGNS AND TASK SECURITY
// ======================================================

// ------------------------------------------------------
// FIRESTORE COLLECTION QUERIES
// ------------------------------------------------------

async function queryCollection(
  env,
  collection,
  filters = [],
  pageSize = 100
) {
  const limit = Math.min(
    Math.max(Number(pageSize) || 100, 1),
    1000
  );

  const structuredQuery = {
    from: [{ collectionId: collection }],
    limit
  };

  if (filters.length) {
    const conditions = filters.map(filter => ({
      fieldFilter: {
        field: { fieldPath: filter.field },
        op: filter.op || "EQUAL",
        value: encodeFirestoreValue(filter.value)
      }
    }));

    structuredQuery.where = conditions.length === 1
      ? conditions[0]
      : {
          compositeFilter: {
            op: "AND",
            filters: conditions
          }
        };
  }

  const result = await firestoreRequest(
    env,
    ":runQuery",
    {
      method: "POST",
      body: { structuredQuery }
    }
  );

  return (Array.isArray(result) ? result : [])
    .filter(item => item.document)
    .map(item => decodeFirestoreDocument(item.document));
}

// ------------------------------------------------------
// CREATE-ONLY FIRESTORE WRITE
// ------------------------------------------------------

function createOnlyWrite(collection, id, data) {
  return {
    update: {
      name: FIRESTORE_BASE + "/" +
        firestoreDocumentPath(collection, id),
      fields: encodeFirestoreFields(data)
    },
    currentDocument: {
      exists: false
    }
  };
}

// ------------------------------------------------------
// UPDATE FIRESTORE DOCUMENT WITH VERSION CHECK
// ------------------------------------------------------

function updateWithVersion(collection, id, data, updateTime) {
  if (!updateTime) {
    throw new Error("Missing Firestore document version.");
  }

  return {
    update: {
      name: FIRESTORE_BASE + "/" +
        firestoreDocumentPath(collection, id),
      fields: encodeFirestoreFields(data)
    },
    updateMask: {
      fieldPaths: Object.keys(data).filter(
        key => !key.startsWith("__")
      )
    },
    currentDocument: {
      updateTime
    }
  };
}

// ------------------------------------------------------
// FIRESTORE ATOMIC COMMIT
// ------------------------------------------------------

async function commitFirestoreWrites(env, writes) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throw new Error("No Firestore operations were provided.");
  }

  if (writes.length > 450) {
    throw new Error("Firestore transaction contains too many writes.");
  }

  return firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: { writes }
    }
  );
}

// ------------------------------------------------------
// CAMPAIGN HELPERS
// ------------------------------------------------------

function isCampaignActive(campaign) {
  if (!campaign) return false;

  if (campaign.active === false) return false;
  if (campaign.enabled === false) return false;

  const status = getString(
    campaign.status,
    40
  ).toLowerCase();

  if (
    status === "inactive" ||
    status === "disabled" ||
    status === "paused" ||
    status === "completed"
  ) {
    return false;
  }

  const now = Date.now();

  if (campaign.startAt) {
    const start = Date.parse(campaign.startAt);
    if (Number.isFinite(start) && now < start) return false;
  }

  if (campaign.endAt) {
    const end = Date.parse(campaign.endAt);
    if (Number.isFinite(end) && now > end) return false;
  }

  return true;
}

function normalizeCampaign(campaign) {
  return {
    id: campaign.id,
    title: getString(campaign.title, 150),
    description: getString(campaign.description, 1000),
    category: getString(campaign.category, 60),
    url: getString(campaign.url, 2000),
    image: getString(campaign.image, 2000),
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS",
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    active: isCampaignActive(campaign)
  };
}

async function getCampaign(env, campaignId) {
  if (!campaignId || typeof campaignId !== "string") {
    return null;
  }

  return getDocument(env, "campaigns", campaignId);
}

async function getActiveCampaigns(env) {
  const campaigns = await queryCollection(
    env,
    "campaigns",
    [],
    1000
  );

  return campaigns.filter(isCampaignActive);
}

// ------------------------------------------------------
// TASK SESSION HELPERS
// ------------------------------------------------------

function taskSessionIsValid(session, uid) {
  if (!session) return false;

  if (session.uid !== uid) return false;

  if (session.status !== "started") return false;

  if (!session.startedAt) return false;

  const started = Date.parse(session.startedAt);

  if (!Number.isFinite(started)) return false;

  const elapsed = Date.now() - started;

  // A session expires after 24 hours.
  if (elapsed > 24 * 60 * 60 * 1000) return false;

  if (elapsed < CONFIG.MIN_TASK_DURATION * 1000) return false;

  return true;
}

function buildTaskSession(uid, campaign) {
  const sessionId = generateId("TASK");

  return {
    id: sessionId,
    uid,
    campaignId: campaign.id,
    title: getString(campaign.title, 150),
    url: getString(campaign.url, 2000),
    status: "started",
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS",
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    startedAt: nowISO(),
    createdAt: nowISO()
  };
}

// ------------------------------------------------------
// UTC DAILY TASK COUNTER
// ------------------------------------------------------

function getDailyCounterId(uid, dateKey) {
  return uid + "_" + dateKey;
}

async function getDailyCounter(env, uid, dateKey) {
  const id = getDailyCounterId(uid, dateKey);

  return getDocument(
    env,
    "taskDailyCounters",
    id
  );
}

async function getApprovedTasksToday(env, uid) {
  const dateKey = getUTCDateKey();

  const counter = await getDailyCounter(
    env,
    uid,
    dateKey
  );

  if (counter) {
    return Math.max(
      0,
      Math.floor(getNumber(counter.completed, 0))
    );
  }

  // Legacy migration fallback:
  // Count previously approved submissions for this UTC day.
  const submissions = await queryCollection(
    env,
    "taskSubmissions",
    [
      { field: "uid", value: uid },
      { field: "dateKey", value: dateKey },
      { field: "status", value: "approved" }
    ],
    1000
  );

  return submissions.length;
}

async function getDailyTaskStatus(env, uid) {
  const completed = await getApprovedTasksToday(env, uid);

  return {
    completed,
    limit: CONFIG.DAILY_TASK_LIMIT,
    remaining: Math.max(
      0,
      CONFIG.DAILY_TASK_LIMIT - completed
    ),
    rewardPerTask: CONFIG.TASK_REWARD
  };
}

// ------------------------------------------------------
// TASK DAILY COUNTER WRITE
// ------------------------------------------------------

function buildDailyCounterWrite(
  uid,
  dateKey,
  counter,
  completed
) {
  const id = getDailyCounterId(uid, dateKey);

  const data = {
    uid,
    dateKey,
    completed,
    updatedAt: nowISO()
  };

  if (counter) {
    return updateWithVersion(
      "taskDailyCounters",
      id,
      data,
      counter._updateTime
    );
  }

  return createOnlyWrite(
    "taskDailyCounters",
    id,
    data
  );
}

// ------------------------------------------------------
// TASK REWARD LEDGER
// ------------------------------------------------------

function buildTaskLedger(
  uid,
  sessionId,
  campaignId,
  reward,
  dateKey
) {
  return {
    id: "TASK_REWARD_" + sessionId,
    uid,
    sessionId,
    campaignId,
    type: "task_reward",
    amount: reward,
    currency: "POINTS",
    dateKey,
    status: "approved",
    createdAt: nowISO()
  };
}

// ------------------------------------------------------
// TASK SUBMISSION RECORD
// ------------------------------------------------------

function buildTaskSubmission(
  uid,
  sessionId,
  campaignId,
  reward,
  dateKey
) {
  return {
    id: "SUB_" + sessionId,
    uid,
    sessionId,
    campaignId,
    type: "task",
    amount: reward,
    currency: "POINTS",
    dateKey,
    status: "approved",
    approvedAt: nowISO(),
    createdAt: nowISO()
  };
}

// ------------------------------------------------------
// TASK COMPLETION VALIDATION
// ------------------------------------------------------

async function validateTaskCompletion(
  env,
  uid,
  sessionId
) {
  if (!sessionId || typeof sessionId !== "string") {
    throw new Error("Task session ID is required.");
  }

  const session = await getDocument(
    env,
    "taskSessions",
    sessionId
  );

  if (!session) {
    throw new Error("Task session not found.");
  }

  // A previously approved session is handled by the
  // completion recovery logic in Part 4.
  if (session.status === "approved") {
    return {
      session,
      alreadyApproved: true
    };
  }

  if (!taskSessionIsValid(session, uid)) {
    throw new Error(
      "Task session is invalid, expired, or not yet complete."
    );
  }

  const campaign = await getCampaign(
    env,
    session.campaignId
  );

  // Once a session has started, its reward is not cancelled
  // simply because an administrator later pauses the campaign.
  if (!campaign) {
    throw new Error("The task campaign could not be found.");
  }

  return {
    session,
    campaign,
    alreadyApproved: false
  };
}

// ------------------------------------------------------
// TASK REWARD BALANCE
// ------------------------------------------------------

function getEntertainmentPoints(user) {
  return Math.max(
    0,
    getNumber(user?.entertainmentPoints, 0)
  );
}

// ------------------------------------------------------
// PAYMENT VALIDATION HELPERS
// ------------------------------------------------------

function normalizePaymentMethod(method) {
  const value = getString(method, 50).toLowerCase();

  return CONFIG.PAYMENT_METHODS.find(
    item => item.toLowerCase() === value
  ) || null;
}

function validateRegistrationPayment(data) {
  const amount = getNumber(data.amount, 0);
  const method = normalizePaymentMethod(data.method);

  const reference = getString(
    data.reference,
    120
  );

  if (amount !== CONFIG.REGISTRATION_FEE) {
    throw new Error(
      "Registration payment must be exactly 5000 FC."
    );
  }

  if (!method) {
    throw new Error("Unsupported payment method.");
  }

  if (reference.length < 4) {
    throw new Error("A valid payment reference is required.");
  }

  return {
    amount,
    method,
    reference
  };
}

// ------------------------------------------------------
// WITHDRAWAL VALIDATION
// ------------------------------------------------------

function validateWithdrawal(data) {
  const amount = getNumber(data.amount, 0);

  const method = normalizePaymentMethod(data.method);

  const accountNumber = getString(
    data.accountNumber,
    80
  );

  const accountName = getString(
    data.accountName,
    120
  );

  if (!Number.isFinite(amount) || amount < CONFIG.MIN_WITHDRAWAL) {
    throw new Error(
      "Minimum withdrawal amount is 10000 FC."
    );
  }

  if (!Number.isInteger(amount)) {
    throw new Error("Withdrawal amount must be a whole number.");
  }

  if (!method) {
    throw new Error("Unsupported withdrawal method.");
  }

  if (accountNumber.length < 5) {
    throw new Error("A valid payment account number is required.");
  }

  if (accountName.length < 2) {
    throw new Error("Account holder name is required.");
  }

  return {
    amount,
    method,
    accountNumber,
    accountName
  };
}

// ------------------------------------------------------
// REFERRAL CODE GENERATOR
// ------------------------------------------------------

function generateReferralCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  const random = crypto.getRandomValues(
    new Uint8Array(12)
  );

  let code = "GT";

  for (const byte of random) {
    code += alphabet[byte % alphabet.length];
  }

  return code;
}

// ------------------------------------------------------
// SAFE URL VALIDATION FOR TASK CAMPAIGNS
// ------------------------------------------------------

function isSafeTaskURL(value) {
  try {
    const url = new URL(value);

    return (
      url.protocol === "https:" &&
      Boolean(url.hostname) &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}// ======================================================
// PART 4/5 — MEMBER SYSTEM AND AUTOMATIC TASKS
// ======================================================

// ------------------------------------------------------
// MEMBER PROFILE
// ------------------------------------------------------

async function handleMember(request, env) {
  const auth = await requireActiveMember(request, env);
  const user = auth.user;

  return successResponse({
    member: {
      uid: auth.uid,
      name: getString(user.name || user.fullName || auth.name, 120),
      email: auth.email,
      phone: getString(user.phone, 40),
      referralCode: getString(user.referralCode, 40),
      sponsorCode: getString(user.sponsorCode, 40),
      status: getMemberStatus(user),
      paymentStatus: user.paymentStatus,
      registrationStatus: user.registrationStatus,
      cashBalance: getNumber(user.cashBalance, 0),
      referralBalance: getNumber(user.referralBalance, 0),
      entertainmentPoints: getEntertainmentPoints(user),
      createdAt: user.createdAt || null
    }
  });
}

// ------------------------------------------------------
// TASK LIST
// ------------------------------------------------------

async function handleGetTasks(request, env) {
  const auth = await requireActiveMember(request, env);

  const campaigns = await getActiveCampaigns(env);

  const daily = await getDailyTaskStatus(env, auth.uid);

  return successResponse({
    tasks: campaigns.map(normalizeCampaign),
    daily
  });
}

// ------------------------------------------------------
// START TASK
// ------------------------------------------------------

async function handleStartTask(request, env) {
  const auth = await requireActiveMember(request, env);
  const data = await readJSON(request);

  const campaignId = getString(data.campaignId, 150);

  if (!campaignId) {
    return errorResponse("Campaign ID is required.", 400);
  }

  const daily = await getDailyTaskStatus(env, auth.uid);

  if (daily.remaining <= 0) {
    return errorResponse(
      "You have reached your daily task limit.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const campaign = await getCampaign(env, campaignId);

  if (!isCampaignActive(campaign)) {
    return errorResponse("This task is no longer available.", 404);
  }

  if (!isSafeTaskURL(campaign.url)) {
    return errorResponse("This task has an invalid destination URL.", 400);
  }

  const session = buildTaskSession(auth.uid, campaign);

  await commitFirestoreWrites(env, [
    createOnlyWrite("taskSessions", session.id, session)
  ]);

  return successResponse({
    sessionId: session.id,
    campaignId: session.campaignId,
    title: session.title,
    url: session.url,
    startedAt: session.startedAt,
    minimumDurationSeconds: CONFIG.MIN_TASK_DURATION,
    reward: CONFIG.TASK_REWARD,
    currency: "POINTS"
  }, 201);
}

// ------------------------------------------------------
// COMPLETION RECOVERY
// ------------------------------------------------------

async function getPreviouslyApprovedTask(env, uid, session) {
  const ledgerId = "TASK_REWARD_" + session.id;

  const ledger = await getDocument(
    env,
    "pointsLedger",
    ledgerId
  );

  if (!ledger || ledger.uid !== uid) {
    return null;
  }

  const user = await getUser(env, uid);

  if (!user) {
    return null;
  }

  return {
    status: "approved",
    reward: getNumber(ledger.amount, CONFIG.TASK_REWARD),
    currency: "POINTS",
    entertainmentPoints: getEntertainmentPoints(user),
    message: "This task was already approved. Your reward was credited.",
    alreadyApproved: true
  };
}

// ------------------------------------------------------
// COMPLETE TASK
// ------------------------------------------------------

async function handleCompleteTask(request, env) {
  const auth = await requireActiveMember(request, env);
  const data = await readJSON(request);

  const sessionId = getString(data.sessionId, 150);

  if (!sessionId) {
    return errorResponse("Task session ID is required.", 400);
  }

  const validation = await validateTaskCompletion(
    env,
    auth.uid,
    sessionId
  );

  const session = validation.session;

  // Idempotent response recovery:
  // Never credit a previously approved session twice.
  if (validation.alreadyApproved) {
    const recovered = await getPreviouslyApprovedTask(
      env,
      auth.uid,
      session
    );

    if (recovered) {
      return successResponse(recovered);
    }

    return errorResponse(
      "Task approval exists but reward recovery is unavailable. Contact support.",
      409,
      "TASK_RECOVERY_REQUIRED"
    );
  }

  const dateKey = getUTCDateKey();

  // Read current documents before building the atomic commit.
  const [user, counter, ledger] = await Promise.all([
    getUser(env, auth.uid),
    getDailyCounter(env, auth.uid, dateKey),
    getDocument(env, "pointsLedger", "TASK_REWARD_" + sessionId)
  ]);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  if (ledger) {
    const recovered = await getPreviouslyApprovedTask(
      env,
      auth.uid,
      session
    );

    if (recovered) return successResponse(recovered);
  }

  const completed = counter
    ? Math.max(0, Math.floor(getNumber(counter.completed, 0)))
    : await getApprovedTasksToday(env, auth.uid);

  if (completed >= CONFIG.DAILY_TASK_LIMIT) {
    return errorResponse(
      "You have reached your daily task limit.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const newCompleted = completed + 1;
  const reward = CONFIG.TASK_REWARD;

  const currentPoints = getEntertainmentPoints(user);
  const newPoints = currentPoints + reward;

  const approvedSession = {
    ...session,
    status: "approved",
    completedAt: nowISO(),
    reward,
    currency: "POINTS",
    dateKey
  };

  const updatedUser = {
    entertainmentPoints: newPoints,
    updatedAt: nowISO()
  };

  const rewardLedger = buildTaskLedger(
    auth.uid,
    sessionId,
    session.campaignId,
    reward,
    dateKey
  );

  const submission = buildTaskSubmission(
    auth.uid,
    sessionId,
    session.campaignId,
    reward,
    dateKey
  );

  const writes = [
    updateWithVersion(
      "users",
      auth.uid,
      updatedUser,
      user._updateTime
    ),

    updateWithVersion(
      "taskSessions",
      sessionId,
      approvedSession,
      session._updateTime
    ),

    createOnlyWrite(
      "pointsLedger",
      rewardLedger.id,
      rewardLedger
    ),

    createOnlyWrite(
      "taskSubmissions",
      submission.id,
      submission
    ),

    buildDailyCounterWrite(
      auth.uid,
      dateKey,
      counter,
      newCompleted
    )
  ];

  try {
    await commitFirestoreWrites(env, writes);
  } catch (error) {
    // A conflict can mean another request completed this session.
    // Read the records again before returning an error.
    const [latestSession, latestLedger] = await Promise.all([
      getDocument(env, "taskSessions", sessionId),
      getDocument(env, "pointsLedger", rewardLedger.id)
    ]);

    if (
      latestSession?.status === "approved" &&
      latestLedger?.uid === auth.uid
    ) {
      const recovered = await getPreviouslyApprovedTask(
        env,
        auth.uid,
        latestSession
      );

      if (recovered) return successResponse(recovered);
    }

    if (error.status === 409 || error.status === 412) {
      return errorResponse(
        "Task data changed during completion. Please retry.",
        409,
        "TASK_CONFLICT"
      );
    }

    throw error;
  }

  return successResponse({
    status: "approved",
    reward,
    currency: "POINTS",
    entertainmentPoints: newPoints,
    daily: {
      completed: newCompleted,
      limit: CONFIG.DAILY_TASK_LIMIT,
      remaining: Math.max(
        0,
        CONFIG.DAILY_TASK_LIMIT - newCompleted
      )
    },
    message: "Task approved. Your 50 entertainment points have been credited."
  });
}

// ------------------------------------------------------
// DAILY TASK STATUS
// ------------------------------------------------------

async function handleDailyTasks(request, env) {
  const auth = await requireActiveMember(request, env);

  const daily = await getDailyTaskStatus(
    env,
    auth.uid
  );

  return successResponse(daily);
}

// ------------------------------------------------------
// LEGACY TASK SUBMISSION BLOCK
// ------------------------------------------------------

async function handleLegacyTaskSubmit() {
  return errorResponse(
    "This endpoint is no longer supported. Use /tasks/start and /tasks/complete.",
    410,
    "LEGACY_ENDPOINT_DISABLED"
  );
}

// ------------------------------------------------------
// MEMBER ROUTE DISPATCH
// ------------------------------------------------------

async function handleMemberRoutes(request, env, pathname) {
  if (pathname === "/member" && request.method === "GET") {
    return handleMember(request, env);
  }

  if (pathname === "/tasks" && request.method === "GET") {
    return handleGetTasks(request, env);
  }

  if (pathname === "/tasks/start" && request.method === "POST") {
    return handleStartTask(request, env);
  }

  if (pathname === "/tasks/complete" && request.method === "POST") {
    return handleCompleteTask(request, env);
  }

  if (pathname === "/tasks/daily" && request.method === "GET") {
    return handleDailyTasks(request, env);
  }

  if (pathname === "/tasks/submit" && request.method === "POST") {
    return handleLegacyTaskSubmit();
  }

  return null;
}// ======================================================
// GAEL TECH WORKER — FINAL VERSION 8.0
// PART 5/5 — PAYMENTS, REFERRALS, WITHDRAWALS AND ADMIN
// ======================================================

// ------------------------------------------------------
// REGISTRATION PAYMENT SUBMISSION
// ------------------------------------------------------

async function handleRegistrationPayment(request, env) {
  const auth = await authenticateRequest(request);
  const data = await readJSON(request);

  const payment = validateRegistrationPayment(data);
  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  if (
    user.paymentStatus === "approved" &&
    user.registrationStatus === "approved"
  ) {
    return errorResponse("Your registration is already approved.", 409);
  }

  const existing = await queryCollection(
    env,
    "registrationPayments",
    [
      { field: "uid", value: auth.uid },
      { field: "status", value: "pending" }
    ],
    100
  );

  if (existing.length) {
    return errorResponse(
      "You already have a registration payment awaiting review.",
      409
    );
  }

  const referenceHash = base64UrlEncode(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        encoder.encode(payment.reference.toLowerCase())
      )
    )
  );

  const paymentId = generateId("REG");

  const record = {
    id: paymentId,
    uid: auth.uid,
    email: auth.email,
    amount: CONFIG.REGISTRATION_FEE,
    currency: "FC",
    method: payment.method,
    reference: payment.reference,
    referenceHash,
    status: "pending",
    createdAt: nowISO()
  };

  const referenceLock = {
    id: referenceHash,
    uid: auth.uid,
    paymentId,
    referenceHash,
    createdAt: nowISO()
  };

  try {
    await commitFirestoreWrites(env, [
      createOnlyWrite(
        "registrationPaymentReferences",
        referenceHash,
        referenceLock
      ),
      createOnlyWrite(
        "registrationPayments",
        paymentId,
        record
      )
    ]);
  } catch (error) {
    if (error.status === 409 || error.status === 412) {
      return errorResponse(
        "This payment reference has already been submitted.",
        409,
        "DUPLICATE_PAYMENT_REFERENCE"
      );
    }

    throw error;
  }

  return successResponse({
    paymentId,
    status: "pending",
    amount: CONFIG.REGISTRATION_FEE,
    currency: "FC",
    message: "Registration payment submitted for administrator review."
  }, 201);
}

// ------------------------------------------------------
// WITHDRAWAL REQUEST
// ------------------------------------------------------

async function handleWithdrawalRequest(request, env) {
  const auth = await requireActiveMember(request, env);
  const data = await readJSON(request);

  const withdrawal = validateWithdrawal(data);
  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  const balance = Math.max(
    0,
    getNumber(user.referralBalance, 0)
  );

  if (withdrawal.amount > balance) {
    return errorResponse(
      "Insufficient referral balance.",
      400,
      "INSUFFICIENT_BALANCE"
    );
  }

  const withdrawalId = generateId("WD");

  const record = {
    id: withdrawalId,
    uid: auth.uid,
    amount: withdrawal.amount,
    currency: "FC",
    method: withdrawal.method,
    accountNumber: withdrawal.accountNumber,
    accountName: withdrawal.accountName,
    status: "pending",
    createdAt: nowISO()
  };

  const updatedUser = {
    referralBalance: balance - withdrawal.amount,
    updatedAt: nowISO()
  };

  await commitFirestoreWrites(env, [
    updateWithVersion(
      "users",
      auth.uid,
      updatedUser,
      user._updateTime
    ),
    createOnlyWrite(
      "withdrawals",
      withdrawalId,
      record
    )
  ]);

  return successResponse({
    withdrawalId,
    amount: withdrawal.amount,
    currency: "FC",
    status: "pending",
    remainingReferralBalance: balance - withdrawal.amount,
    message: "Withdrawal request submitted for manual review."
  }, 201);
}

// ------------------------------------------------------
// REFERRAL CHAIN
// ------------------------------------------------------

async function findReferralSponsors(env, user) {
  const sponsors = [];
  let sponsorCode = getString(user.sponsorCode, 60);

  for (let level = 1; level <= 3; level++) {
    if (!sponsorCode) break;

    const matches = await queryCollection(
      env,
      "users",
      [
        { field: "referralCode", value: sponsorCode }
      ],
      2
    );

    if (matches.length !== 1) break;

    const sponsor = matches[0];

    if (sponsor.id === user.id) break;

    sponsors.push({
      level,
      user: sponsor
    });

    sponsorCode = getString(
      sponsor.sponsorCode,
      60
    );
  }

  return sponsors;
}

// ------------------------------------------------------
// REFERRAL COMMISSION CREDIT
// ------------------------------------------------------

async function creditReferralCommissions(env, activatedUser) {
  const sponsors = await findReferralSponsors(
    env,
    activatedUser
  );

  const results = [];

  for (const item of sponsors) {
    const amount = CONFIG.REFERRAL_COMMISSIONS[item.level];

    if (!amount) continue;

    const sponsor = await getUser(
      env,
      item.user.id
    );

    if (!sponsor) continue;

    if (getMemberStatus(sponsor) !== "active") {
      continue;
    }

    const commissionId =
      "REF_" + activatedUser.id + "_L" + item.level;

    const existing = await getDocument(
      env,
      "referralCommissions",
      commissionId
    );

    if (existing) {
      results.push({
        level: item.level,
        status: "already_processed"
      });
      continue;
    }

    const balance = Math.max(
      0,
      getNumber(sponsor.referralBalance, 0)
    );

    const commission = {
      id: commissionId,
      uid: sponsor.id,
      referredUid: activatedUser.id,
      level: item.level,
      amount,
      currency: "FC",
      status: "credited",
      createdAt: nowISO()
    };

    try {
      await commitFirestoreWrites(env, [
        updateWithVersion(
          "users",
          sponsor.id,
          {
            referralBalance: balance + amount,
            updatedAt: nowISO()
          },
          sponsor._updateTime
        ),
        createOnlyWrite(
          "referralCommissions",
          commissionId,
          commission
        )
      ]);

      results.push({
        level: item.level,
        status: "credited",
        amount
      });
    } catch (error) {
      if (error.status === 409 || error.status === 412) {
        results.push({
          level: item.level,
          status: "conflict_or_already_processed"
        });
        continue;
      }

      throw error;
    }
  }

  return results;
}

// ------------------------------------------------------
// ADMIN OVERVIEW
// ------------------------------------------------------

async function handleAdminOverview(request, env) {
  await requireAdmin(request);

  const [
    users,
    payments,
    withdrawals,
    referrals
  ] = await Promise.all([
    queryCollection(env, "users", [], 1000),
    queryCollection(env, "registrationPayments", [], 1000),
    queryCollection(env, "withdrawals", [], 1000),
    queryCollection(env, "referralCommissions", [], 1000)
  ]);

  const activeUsers = users.filter(
    user => getMemberStatus(user) === "active"
  ).length;

  const suspendedUsers = users.filter(
    user => getMemberStatus(user) === "blocked"
  ).length;

  const totalWithdrawals = withdrawals.reduce(
    (sum, item) => sum + getNumber(item.amount, 0),
    0
  );

  const pendingPayments = payments.filter(
    item => item.status === "pending"
  ).length;

  const pendingWithdrawals = withdrawals.filter(
    item => item.status === "pending"
  ).length;

  return successResponse({
    overview: {
      totalUsers: users.length,
      activeUsers,
      suspendedUsers,
      totalReferrals: referrals.length,
      totalWithdrawals,
      pendingPayments,
      pendingWithdrawals
    }
  });
}

// ------------------------------------------------------
// ADMIN COLLECTION LISTING
// ------------------------------------------------------

async function handleAdminCollection(
  request,
  env,
  collection
) {
  await requireAdmin(request);

  const records = await queryCollection(
    env,
    collection,
    [],
    1000
  );

  return successResponse({
    records,
    count: records.length
  });
}

// ------------------------------------------------------
// ADMIN USER STATUS UPDATE
// ------------------------------------------------------

async function handleAdminUserDecision(
  request,
  env,
  uid
) {
  await requireAdmin(request);

  const data = await readJSON(request);

  const status = getString(data.status, 40).toLowerCase();

  if (!["active", "suspended", "blocked"].includes(status)) {
    return errorResponse("Invalid user status.", 400);
  }

  const user = await getUser(env, uid);

  if (!user) {
    return errorResponse("User not found.", 404);
  }

  const updated = {
    status,
    suspended: status === "suspended",
    blocked: status === "blocked",
    updatedAt: nowISO()
  };

  await commitFirestoreWrites(env, [
    updateWithVersion(
      "users",
      uid,
      updated,
      user._updateTime
    )
  ]);

  return successResponse({
    uid,
    status,
    message: "User status updated."
  });
}

// ------------------------------------------------------
// ADMIN REGISTRATION PAYMENT DECISION
// ------------------------------------------------------

async function handleAdminPaymentDecision(
  request,
  env,
  paymentId
) {
  const admin = await requireAdmin(request);
  const data = await readJSON(request);

  const decision = getString(
    data.decision,
    30
  ).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse(
      "Decision must be approved or rejected.",
      400
    );
  }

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
      "This payment has already been reviewed.",
      409
    );
  }

  const user = await getUser(env, payment.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  const reviewedAt = nowISO();

  const paymentUpdate = {
    status: decision,
    reviewedAt,
    reviewedBy: admin.email,
    adminNote: getString(data.note, 500)
  };

  const userUpdate = decision === "approved"
    ? {
        paymentStatus: "approved",
        registrationStatus: "approved",
        status: "active",
        activatedAt: reviewedAt,
        updatedAt: reviewedAt
      }
    : {
        paymentStatus: "rejected",
        registrationStatus: "pending",
        updatedAt: reviewedAt
      };

  await commitFirestoreWrites(env, [
    updateWithVersion(
      "registrationPayments",
      paymentId,
      paymentUpdate,
      payment._updateTime
    ),
    updateWithVersion(
      "users",
      payment.uid,
      userUpdate,
      user._updateTime
    )
  ]);

  let commissions = [];

  if (decision === "approved") {
    try {
      commissions = await creditReferralCommissions(
        env,
        {
          ...user,
          ...userUpdate,
          id: payment.uid
        }
      );
    } catch (error) {
      // Payment approval remains recorded.
      // Referral processing can be retried through
      // the admin referral processing endpoint.
      console.error(
        "Referral commission processing error:",
        error.message
      );
    }
  }

  return successResponse({
    paymentId,
    status: decision,
    commissions,
    message: decision === "approved"
      ? "Registration payment approved and account activated."
      : "Registration payment rejected."
  });
}

// ------------------------------------------------------
// ADMIN REFERRAL RETRY
// ------------------------------------------------------

async function handleAdminReferralRetry(
  request,
  env,
  uid
) {
  await requireAdmin(request);

  const user = await getUser(env, uid);

  if (!user) {
    return errorResponse("User not found.", 404);
  }

  if (
    user.paymentStatus !== "approved" ||
    user.registrationStatus !== "approved"
  ) {
    return errorResponse(
      "Only activated members can receive referral processing.",
      400
    );
  }

  const commissions = await creditReferralCommissions(
    env,
    {
      ...user,
      id: uid
    }
  );

  return successResponse({
    uid,
    commissions,
    message: "Referral commission processing completed."
  });
}

// ------------------------------------------------------
// ADMIN WITHDRAWAL DECISION
// ------------------------------------------------------

async function handleAdminWithdrawalDecision(
  request,
  env,
  withdrawalId
) {
  const admin = await requireAdmin(request);
  const data = await readJSON(request);

  const decision = getString(
    data.decision,
    30
  ).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse(
      "Decision must be approved or rejected.",
      400
    );
  }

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
      "This withdrawal has already been reviewed.",
      409
    );
  }

  const user = await getUser(env, withdrawal.uid);

  if (!user) {
    return errorResponse("Member profile not found.", 404);
  }

  const withdrawalUpdate = {
    status: decision,
    reviewedAt: nowISO(),
    reviewedBy: admin.email,
    adminNote: getString(data.note, 500)
  };

  const writes = [
    updateWithVersion(
      "withdrawals",
      withdrawalId,
      withdrawalUpdate,
      withdrawal._updateTime
    )
  ];

  if (decision === "rejected") {
    const balance = Math.max(
      0,
      getNumber(user.referralBalance, 0)
    );

    writes.push(
      updateWithVersion(
        "users",
        withdrawal.uid,
        {
          referralBalance:
            balance + getNumber(withdrawal.amount, 0),
          updatedAt: nowISO()
        },
        user._updateTime
      )
    );
  }

  await commitFirestoreWrites(env, writes);

  return successResponse({
    withdrawalId,
    status: decision,
    message: decision === "approved"
      ? "Withdrawal approved. Payment must be transferred manually."
      : "Withdrawal rejected and balance refunded."
  });
}

// ------------------------------------------------------
// ADMIN ACTIVITY LOG
// ------------------------------------------------------

async function createAdminLog(
  env,
  adminEmail,
  action,
  targetId,
  details = {}
) {
  const id = generateId("LOG");

  const record = {
    id,
    adminEmail,
    action: getString(action, 100),
    targetId: getString(targetId, 150),
    details,
    createdAt: nowISO()
  };

  await commitFirestoreWrites(env, [
    createOnlyWrite(
      "adminLogs",
      id,
      record
    )
  ]);

  return record;
}

// ------------------------------------------------------
// HEALTH ENDPOINT
// ------------------------------------------------------

async function handleHealth() {
  return successResponse({
    service: "GAEL TECH API",
    version: CONFIG.VERSION,
    features: [
      "firebase-authentication",
      "verified-admin-email",
      "member-profile",
      "campaign-management",
      "task-sessions",
      "automatic-task-rewards",
      "task-completion-recovery",
      "daily-task-limit",
      "points-ledger",
      "registration-payment-submission",
      "registration-payment-review",
      "referral-commissions",
      "referral-retry",
      "withdrawal-requests",
      "withdrawal-review",
      "admin-overview",
      "admin-user-management",
      "admin-activity-logs"
    ]
  });
}

// ------------------------------------------------------
// MAIN ROUTER
// ------------------------------------------------------

async function handleRequest(request, env) {
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, "") || "/";

  if (request.method === "OPTIONS") {
    return optionsResponse();
  }

  if (
    request.headers.get("Origin") &&
    request.headers.get("Origin") !== CONFIG.ALLOWED_ORIGIN
  ) {
    return errorResponse("Origin not allowed.", 403, "CORS_DENIED");
  }

  try {
    if (pathname === "/health" && request.method === "GET") {
      return handleHealth();
    }

    const memberResponse = await handleMemberRoutes(
      request,
      env,
      pathname
    );

    if (memberResponse) return memberResponse;

    if (
      pathname === "/registration-payment" &&
      request.method === "POST"
    ) {
      return await handleRegistrationPayment(request, env);
    }

    if (
      pathname === "/withdrawals" &&
      request.method === "POST"
    ) {
      return await handleWithdrawalRequest(request, env);
    }

    if (
      pathname === "/admin/overview" &&
      request.method === "GET"
    ) {
      return await handleAdminOverview(request, env);
    }

    if (
      pathname === "/admin/users" &&
      request.method === "GET"
    ) {
      return await handleAdminCollection(
        request,
        env,
        "users"
      );
    }

    if (
      pathname === "/admin/payments" &&
      request.method === "GET"
    ) {
      return await handleAdminCollection(
        request,
        env,
        "registrationPayments"
      );
    }

    if (
      pathname === "/admin/withdrawals" &&
      request.method === "GET"
    ) {
      return await handleAdminCollection(
        request,
        env,
        "withdrawals"
      );
    }

    if (
      pathname === "/admin/referrals" &&
      request.method === "GET"
    ) {
      return await handleAdminCollection(
        request,
        env,
        "referralCommissions"
      );
    }

    if (
      pathname === "/admin/logs" &&
      request.method === "GET"
    ) {
      return await handleAdminCollection(
        request,
        env,
        "adminLogs"
      );
    }

    const paymentDecision = pathname.match(
      /^\/admin\/payments\/([^/]+)\/decision$/
    );

    if (
      paymentDecision &&
      request.method === "POST"
    ) {
      return await handleAdminPaymentDecision(
        request,
        env,
        decodeURIComponent(paymentDecision[1])
      );
    }

    const withdrawalDecision = pathname.match(
      /^\/admin\/withdrawals\/([^/]+)\/decision$/
    );

    if (
      withdrawalDecision &&
      request.method === "POST"
    ) {
      return await handleAdminWithdrawalDecision(
        request,
        env,
        decodeURIComponent(withdrawalDecision[1])
      );
    }

    const userDecision = pathname.match(
      /^\/admin\/users\/([^/]+)\/decision$/
    );

    if (
      userDecision &&
      request.method === "POST"
    ) {
      return await handleAdminUserDecision(
        request,
        env,
        decodeURIComponent(userDecision[1])
      );
    }

    const referralRetry = pathname.match(
      /^\/admin\/referrals\/([^/]+)\/retry$/
    );

    if (
      referralRetry &&
      request.method === "POST"
    ) {
      return await handleAdminReferralRetry(
        request,
        env,
        decodeURIComponent(referralRetry[1])
      );
    }

    return errorResponse(
      "API endpoint not found.",
      404,
      "NOT_FOUND"
    );

  } catch (error) {
    console.error(
      "GAEL TECH API ERROR:",
      error.message,
      error.details || ""
    );

    if (error.message === "Authentication required.") {
      return errorResponse(
        error.message,
        401,
        "UNAUTHORIZED"
      );
    }

    if (
      error.message === "Administrator access denied."
    ) {
      return errorResponse(
        error.message,
        403,
        "ADMIN_DENIED"
      );
    }

    if (
      error.message === "Your account is suspended or blocked."
    ) {
      return errorResponse(
        error.message,
        403,
        "ACCOUNT_BLOCKED"
      );
    }

    if (
      error.message ===
      "Your registration or payment is still pending approval."
    ) {
      return errorResponse(
        error.message,
        403,
        "ACCOUNT_PENDING"
      );
    }

    const status = Number(error.status);

    if (status >= 400 && status < 500) {
      return errorResponse(
        error.message || "Request could not be completed.",
        status
      );
    }

    console.error(
      "GAEL TECH API ERROR:",
      error.message,
      error.details || ""
    );

    return errorResponse(
      "An internal server error occurred. Please try again later.",
      500,
      "INTERNAL_SERVER_ERROR"
    );
  }
}

// ======================================================
// CLOUDFLARE WORKER ENTRY POINT
// ======================================================

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env);
  }
};
