/* =========================================================
   GAEL TECH WORKER v12.0
   PART 1/7
   CONFIGURATION, UTILITIES AND AUTHENTICATION
   ========================================================= */

const CONFIG = {
  VERSION: "12.0",
  PROJECT_ID: "gael-tech",
  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGINS: [
    "https://gaelpro1.github.io"
  ],

  REGISTRATION_FEE: 5000,
  MIN_WITHDRAWAL: 10000,

  TASK_REWARD: 50,
  MAX_DAILY_TASKS: 3,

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
    REGISTRATION_PAYMENTS: "registrationPayments",
    DEPOSITS: "payments",
    WITHDRAWALS: "withdrawals",
    TASKS: "tasks",
    SUBMISSIONS: "taskSubmissions",
    TRANSACTIONS: "transactions",
    REFERRALS: "referrals",
    COMMISSIONS: "referralCommissions",
    NOTIFICATIONS: "notifications",
    ADMIN_LOGS: "adminLogs",
    LOCKS: "operationLocks"
  }
};

/* =========================================================
   RESPONSE AND ERROR UTILITIES
   ========================================================= */

class APIError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function throwError(status, message) {
  throw new APIError(status, message);
}

function jsonResponse(data, status = 200, origin = null) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type"
  };

  if (origin) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }

  return new Response(JSON.stringify(data), {
    status,
    headers
  });
}

function success(data = {}, status = 200) {
  return jsonResponse({
    success: true,
    ...data
  }, status);
}

function fail(error) {
  const status = error instanceof APIError
    ? error.status
    : 500;

  return jsonResponse({
    success: false,
    error: status === 500
      ? "An internal server error occurred."
      : error.message
  }, status);
}

function corsHeaders(origin) {
  const allowed = CONFIG.ALLOWED_ORIGINS.includes(origin);

  return {
    "Access-Control-Allow-Origin": allowed ? origin : "null",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function optionsResponse(origin) {
  return new Response(null, {
    status: 204,
    headers: corsHeaders(origin)
  });
}

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    throwError(400, "Invalid JSON request.");
  }
}

function cleanString(value, max = 300) {
  return String(value ?? "").trim().slice(0, max);
}

function validAmount(value) {
  const amount = Number(value);

  if (!Number.isSafeInteger(amount) || amount <= 0) {
    throwError(400, "Invalid amount.");
  }

  return amount;
}

function randomId() {
  return crypto.randomUUID();
}

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

/* =========================================================
   FIREBASE AUTHENTICATION
   ========================================================= */

let firebaseKeysCache = null;
let firebaseKeysExpiry = 0;

function decodeBase64Url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(
    normalized + "=".repeat((4 - normalized.length % 4) % 4)
  );

  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodeJWT(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throwError(401, "Invalid authentication token.");
  }

  try {
    return {
      header: JSON.parse(
        new TextDecoder().decode(decodeBase64Url(parts[0]))
      ),
      payload: JSON.parse(
        new TextDecoder().decode(decodeBase64Url(parts[1]))
      ),
      signature: decodeBase64Url(parts[2]),
      signedData: `${parts[0]}.${parts[1]}`
    };
  } catch {
    throwError(401, "Invalid authentication token.");
  }
}

async function getFirebaseKeys() {
  if (firebaseKeysCache && Date.now() < firebaseKeysExpiry) {
    return firebaseKeysCache;
  }

  const response = await fetch(
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
  );

  if (!response.ok) {
    throwError(503, "Firebase authentication unavailable.");
  }

  firebaseKeysCache = await response.json();
  firebaseKeysExpiry = Date.now() + 3600000;

  return firebaseKeysCache;
}

async function verifyFirebaseToken(request) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    throwError(401, "Authentication required.");
  }

  const token = match[1];
  const decoded = decodeJWT(token);

  if (decoded.header.alg !== "RS256") {
    throwError(401, "Unsupported token algorithm.");
  }

  const keys = await getFirebaseKeys();
  const jwk = keys.keys.find(k => k.kid === decoded.header.kid);

  if (!jwk) {
    throwError(401, "Invalid authentication signature.");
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

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    decoded.signature,
    new TextEncoder().encode(decoded.signedData)
  );

  if (!valid) {
    throwError(401, "Invalid authentication signature.");
  }

  const payload = decoded.payload;
  const now = Math.floor(Date.now() / 1000);

  if (
    payload.aud !== CONFIG.PROJECT_ID ||
    payload.iss !== `https://securetoken.google.com/${CONFIG.PROJECT_ID}` ||
    !payload.sub ||
    payload.sub !== payload.user_id ||
    !payload.exp ||
    payload.exp <= now ||
    !payload.iat ||
    payload.iat > now ||
    !payload.auth_time ||
    payload.auth_time > now
  ) {
    throwError(401, "Authentication token expired or invalid.");
  }

  if (payload.email_verified !== true) {
    throwError(403, "Please verify your email address first.");
  }

  return {
    uid: payload.sub,
    email: String(payload.email || "").toLowerCase(),
    name: payload.name || ""
  };
}/* =========================================================
   FIREBASE SERVICE ACCOUNT
   ========================================================= */

function base64urlBytes(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64urlText(value) {
  return base64urlBytes(
    new TextEncoder().encode(value)
  );
}

async function getAccessToken(env) {
  const cached = tokenCache.get("firestore");

  if (cached && cached.expiresAt > Date.now() + 60000) {
    return cached.token;
  }

  const rawSecret = env.FIREBASE_SERVICE_ACCOUNT;

  if (!rawSecret) {
    throw new APIError(
      500,
      "Firebase service account is not configured."
    );
  }

  let serviceAccount;

  try {
    serviceAccount =
      typeof rawSecret === "string"
        ? JSON.parse(rawSecret)
        : rawSecret;
  } catch {
    throw new APIError(
      500,
      "Invalid Firebase service account JSON."
    );
  }

  if (
    !serviceAccount.client_email ||
    !serviceAccount.private_key
  ) {
    throw new APIError(
      500,
      "Firebase service account credentials are incomplete."
    );
  }

  const now = Math.floor(Date.now() / 1000);

  const header = base64urlText(
    JSON.stringify({
      alg: "RS256",
      typ: "JWT"
    })
  );

  const payload = base64urlText(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    })
  );

  const unsignedToken = `${header}.${payload}`;

  const privateKey = serviceAccount.private_key
    .replace(/\\n/g, "\n");

  const pemContents = privateKey
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binaryKey = Uint8Array.from(
    atob(pemContents),
    character => character.charCodeAt(0)
  );

  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    binaryKey,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(unsignedToken)
  );

  const assertion =
    `${unsignedToken}.${base64urlBytes(new Uint8Array(signature))}`;

  const tokenResponse = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type:
          "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    }
  );

  const tokenData = await tokenResponse.json();

  if (!tokenResponse.ok || !tokenData.access_token) {
    throw new APIError(
      502,
      "Unable to authenticate with Firebase."
    );
  }

  tokenCache.set("firestore", {
    token: tokenData.access_token,
    expiresAt: Date.now() +
      (tokenData.expires_in || 3600) * 1000
  });

  return tokenData.access_token;
}


/* =========================================================
   FIRESTORE DATABASE CONFIGURATION
   ========================================================= */

const FIRESTORE_BASE =
  "https://firestore.googleapis.com/v1/projects/" +
  CONFIG.PROJECT_ID +
  "/databases/(default)/documents";


/* =========================================================
   FIRESTORE VALUE ENCODING
   ========================================================= */

function encodeValue(value) {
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

  if (value instanceof Date) {
    return {
      timestampValue: value.toISOString()
    };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(encodeValue)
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

  return {
    stringValue: String(value)
  };
}


function encodeFields(data) {
  const fields = {};

  for (const [key, value] of Object.entries(data || {})) {
    if (value === undefined) continue;

    fields[key] = encodeValue(value);
  }

  return fields;
}


/* =========================================================
   FIRESTORE VALUE DECODING
   ========================================================= */

function decodeValue(value) {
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
      .map(decodeValue);
  }

  if ("mapValue" in value) {
    return decodeFields(
      value.mapValue.fields || {}
    );
  }

  return null;
}


function decodeFields(fields) {
  const result = {};

  for (const [key, value] of Object.entries(fields || {})) {
    result[key] = decodeValue(value);
  }

  return result;
}


/* =========================================================
   FIRESTORE DOCUMENT UTILITIES
   ========================================================= */

function documentId(path) {
  return String(path)
    .split("/")
    .filter(Boolean)
    .pop();
}


function decodeDocument(document) {
  if (!document) return null;

  return {
    id: documentId(document.name),
    ...decodeFields(document.fields || {}),
    _updateTime: document.updateTime || null,
    _createTime: document.createTime || null
  };
}


/* =========================================================
   FIRESTORE REQUEST
   ========================================================= */

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const token = await getAccessToken(env);

  const url = path.startsWith("https://")
    ? path
    : `${FIRESTORE_BASE}${path}`;

  const response = await fetch(url, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  if (response.status === 404) {
    return null;
  }

  const text = await response.text();

  let data = null;

  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = {
      error: {
        message: text || "Invalid Firestore response."
      }
    };
  }

  if (!response.ok) {
    console.error(
      "Firestore error:",
      response.status,
      data?.error?.message || "Unknown error"
    );

    throw new APIError(
      502,
      "A database operation failed. Please try again."
    );
  }

  return data;
}


/* =========================================================
   GET DOCUMENT
   ========================================================= */

async function dbGet(env, collection, id) {
  if (!collection || !id) {
    throw new APIError(
      400,
      "Invalid document reference."
    );
  }

  const path =
    `/${encodeURIComponent(collection)}/` +
    encodeURIComponent(id);

  const document = await firestoreRequest(
    env,
    path,
    {
      method: "GET"
    }
  );

  return decodeDocument(document);
}


/* =========================================================
   CREATE DOCUMENT
   ========================================================= */

async function dbCreate(
  env,
  collection,
  id,
  data
) {
  if (!collection || !id || !data) {
    throw new APIError(
      400,
      "Invalid document data."
    );
  }

  const path =
    `/${encodeURIComponent(collection)}` +
    `?documentId=${encodeURIComponent(id)}`;

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "POST",
      body: JSON.stringify({
        fields: encodeFields(data)
      })
    }
  );

  return decodeDocument(result);
}


/* =========================================================
   SET DOCUMENT
   ========================================================= */

async function dbSet(
  env,
  collection,
  id,
  data
) {
  if (!collection || !id || !data) {
    throw new APIError(
      400,
      "Invalid document data."
    );
  }

  const path =
    `/${encodeURIComponent(collection)}/` +
    encodeURIComponent(id);

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields: encodeFields(data)
      })
    }
  );

  return decodeDocument(result);
}


/* =========================================================
   DELETE DOCUMENT
   ========================================================= */

async function dbDelete(
  env,
  collection,
  id
) {
  if (!collection || !id) {
    throw new APIError(
      400,
      "Invalid document reference."
    );
  }

  const path =
    `/${encodeURIComponent(collection)}/` +
    encodeURIComponent(id);

  await firestoreRequest(
    env,
    path,
    {
      method: "DELETE"
    }
  );

  return {
    success: true,
    id
  };
}


/* =========================================================
   LIST COLLECTION
   ========================================================= */

async function dbList(
  env,
  collection,
  limit = 100
) {
  const safeLimit = Math.min(
    Math.max(Number(limit) || 100, 1),
    500
  );

  const path =
    `/${encodeURIComponent(collection)}` +
    `?pageSize=${safeLimit}`;

  const result = await firestoreRequest(
    env,
    path,
    {
      method: "GET"
    }
  );

  return (result?.documents || [])
    .map(decodeDocument);
}


/* =========================================================
   FIRESTORE QUERY
   ========================================================= */

async function dbQuery(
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
    "GREATER_THAN_OR_EQUAL",
    "NOT_EQUAL",
    "ARRAY_CONTAINS"
  ];

  if (!allowedOperators.includes(operator)) {
    throw new APIError(
      400,
      "Unsupported database query operator."
    );
  }

  const safeLimit = Math.min(
    Math.max(Number(limit) || 100, 1),
    500
  );

  const query = {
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
          value: encodeValue(value)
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
      body: JSON.stringify(query)
    }
  );

  if (!Array.isArray(result)) {
    return [];
  }

  return result
    .filter(item => item.document)
    .map(item => decodeDocument(item.document));
}


/* =========================================================
   FIRESTORE ATOMIC COMMIT
   ========================================================= */

async function atomicCommit(env, writes) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throw new APIError(
      400,
      "No database operations were provided."
    );
  }

  const token = await getAccessToken(env);

  const response = await fetch(
    `${FIRESTORE_BASE}:commit`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        writes
      })
    }
  );

  const text = await response.text();

  let result = null;

  try {
    result = text ? JSON.parse(text) : null;
  } catch {
    result = null;
  }

  if (!response.ok) {
    console.error(
      "Firestore commit error:",
      response.status,
      result?.error?.message || text
    );

    throw new APIError(
      502,
      "The database transaction could not be completed."
    );
  }

  return result;
}


/* =========================================================
   FIRESTORE DOCUMENT NAME
   ========================================================= */

function docName(collection, id) {
  return (
    `projects/${CONFIG.PROJECT_ID}` +
    `/databases/(default)/documents/` +
    `${collection}/${id}`
  );
}


/* =========================================================
   FIRESTORE CREATE WRITE
   ========================================================= */

function createWrite(collection, id, data) {
  return {
    update: {
      name: docName(collection, id),
      fields: encodeFields(data)
    },
    currentDocument: {
      exists: false
    }
  };
}


/* =========================================================
   FIRESTORE UPDATE WRITE
   ========================================================= */

function updateWrite(collection, id, data) {
  return {
    update: {
      name: docName(collection, id),
      fields: encodeFields(data)
    },
    currentDocument: {
      exists: true
    }
  };
}


/* =========================================================
   FIRESTORE OPERATION LOCK WRITE
   ========================================================= */

function lockWrite(id, data) {
  return createWrite(
    CONFIG.COLLECTIONS.LOCKS,
    id,
    {
      ...data,
      createdAt: new Date().toISOString()
    }
  );
}/* =========================================================
   AUTHORIZATION — MEMBER
   ========================================================= */

async function requireMember(request, env) {
  const authorization = request.headers.get("Authorization");

  if (!authorization || !authorization.startsWith("Bearer ")) {
    throw new APIError(
      401,
      "Authentication required."
    );
  }

  const idToken = authorization.slice(7).trim();

  if (!idToken) {
    throw new APIError(
      401,
      "Authentication token is missing."
    );
  }

  const auth = await verifyFirebaseToken(idToken);

  if (!auth || !auth.uid) {
    throw new APIError(
      401,
      "Invalid authentication."
    );
  }

  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  if (member.status === "suspended" ||
      member.status === "blocked") {
    throw new APIError(
      403,
      "Your account has been suspended."
    );
  }

  return {
    ...auth,
    member
  };
}


/* =========================================================
   AUTHORIZATION — ACTIVE MEMBER
   ========================================================= */

async function requireActiveMember(request, env) {
  const auth = await requireMember(request, env);
  const member = auth.member;

  if (
    member.registrationStatus !== "approved" ||
    member.paymentStatus !== "approved" ||
    member.status !== "active"
  ) {
    throw new APIError(
      403,
      "Your account is not active. Complete registration payment and wait for approval."
    );
  }

  return auth;
}


/* =========================================================
   AUTHORIZATION — ADMINISTRATOR
   ========================================================= */

async function requireAdmin(request, env) {
  const auth = await requireMember(request, env);

  const isAdmin =
    auth.email?.toLowerCase() ===
      CONFIG.ADMIN_EMAIL.toLowerCase() ||
    auth.member.role === "admin";

  if (!isAdmin) {
    throw new APIError(
      403,
      "Administrator access denied."
    );
  }

  return auth;
}


/* =========================================================
   ADMIN ACTIVITY LOG
   ========================================================= */

async function writeAdminLog(env, admin, data) {
  const logId = randomId();

  const log = {
    adminUid: admin.uid,
    adminEmail: admin.email || "",
    action: cleanString(data.action, 100),
    targetId: cleanString(data.targetId, 150),
    details: data.details || {},
    createdAt: new Date().toISOString()
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    logId,
    log
  );

  return {
    id: logId,
    ...log
  };
}


/* =========================================================
   MEMBER DASHBOARD DATA
   ========================================================= */

async function getMemberDashboard(env, auth) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  const [taskSubmissions, transactions] =
    await Promise.all([
      dbQuery(
        env,
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        "uid",
        "EQUAL",
        auth.uid,
        100
      ),
      dbQuery(
        env,
        CONFIG.COLLECTIONS.TRANSACTIONS,
        "uid",
        "EQUAL",
        auth.uid,
        100
      )
    ]);

  const today = todayKey();

  const approvedToday = taskSubmissions.filter(task => {
    return (
      task.dateKey === today &&
      task.status === "approved"
    );
  }).length;

  const pendingTasks = taskSubmissions.filter(task => {
    return task.status === "pending";
  }).length;

  const approvedTasks = taskSubmissions.filter(task => {
    return task.status === "approved";
  }).length;

  const cashBalance = Number(
    member.cashBalance || 0
  );

  const pointsBalance = Number(
    member.pointsBalance || 0
  );

  const referralBalance = Number(
    member.referralBalance || 0
  );

  return {
    success: true,

    member: {
      uid: auth.uid,
      name: member.name || member.fullName || "",
      fullName: member.fullName || member.name || "",
      email: auth.email || member.email || "",
      phone: member.phone || "",
      referralCode: member.referralCode || "",
      sponsorCode: member.sponsorCode || "",
      status: member.status || "pending",
      registrationStatus:
        member.registrationStatus || "pending",
      paymentStatus:
        member.paymentStatus || "pending",
      createdAt: member.createdAt || null
    },

    wallet: {
      cashBalance,
      pointsBalance,
      referralBalance
    },

    tasks: {
      approvedToday,
      pendingTasks,
      approvedTasks,
      remainingToday: Math.max(
        0,
        CONFIG.MAX_DAILY_TASKS - approvedToday
      ),
      dailyLimit: CONFIG.MAX_DAILY_TASKS,
      rewardPerTask: CONFIG.TASK_REWARD
    },

    referralCommissions:
      CONFIG.REFERRAL_COMMISSIONS,

    recentTransactions: transactions
      .sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
      .slice(0, 20)
  };
}


/* =========================================================
   UPDATE MEMBER PROFILE
   ========================================================= */

async function updateMemberProfile(env, auth, body) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  const allowedFields = [
    "name",
    "fullName",
    "phone"
  ];

  const updates = {};

  for (const field of allowedFields) {
    if (body[field] !== undefined) {
      updates[field] = cleanString(
        body[field],
        field === "phone" ? 30 : 100
      );
    }
  }

  if (Object.keys(updates).length === 0) {
    throw new APIError(
      400,
      "No valid profile changes were provided."
    );
  }

  const updatedMember = {
    ...member,
    ...updates,
    uid: auth.uid,
    updatedAt: new Date().toISOString()
  };

  delete updatedMember.id;
  delete updatedMember._updateTime;
  delete updatedMember._createTime;

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid,
    updatedMember
  );

  return {
    success: true,
    message: "Profile updated successfully.",
    profile: {
      name: updatedMember.name || "",
      fullName: updatedMember.fullName || "",
      phone: updatedMember.phone || ""
    }
  };
}


/* =========================================================
   SUBMIT REGISTRATION PAYMENT
   ========================================================= */

async function submitRegistrationPayment(
  env,
  auth,
  body
) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  if (
    member.paymentStatus === "approved" &&
    member.registrationStatus === "approved"
  ) {
    throw new APIError(
      409,
      "Your registration payment has already been approved."
    );
  }

  const amount = Number(body.amount);

  if (amount !== CONFIG.REGISTRATION_FEE) {
    throw new APIError(
      400,
      `The registration fee must be ${CONFIG.REGISTRATION_FEE} FC.`
    );
  }

  const method = cleanString(body.method, 40);

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw new APIError(
      400,
      "Unsupported payment method."
    );
  }

  const reference = cleanString(
    body.reference,
    100
  );

  if (!reference) {
    throw new APIError(
      400,
      "Payment reference is required."
    );
  }

  const existingPayments = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    "uid",
    "EQUAL",
    auth.uid,
    100
  );

  const alreadyPending = existingPayments.some(
    payment =>
      payment.status === "pending" ||
      payment.status === "approved"
  );

  if (alreadyPending) {
    throw new APIError(
      409,
      "A registration payment submission already exists."
    );
  }

  const paymentId = randomId();
  const now = new Date().toISOString();

  const payment = {
    uid: auth.uid,
    memberName:
      member.name || member.fullName || "",
    email: auth.email || member.email || "",
    amount: CONFIG.REGISTRATION_FEE,
    method,
    reference,
    status: "pending",
    createdAt: now,
    updatedAt: now
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    payment
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid,
    {
      ...member,
      paymentStatus: "pending",
      registrationStatus:
        member.registrationStatus || "pending",
      status: "pending",
      updatedAt: now
    }
  );

  return {
    success: true,
    message: "Registration payment submitted for review.",
    payment: {
      id: paymentId,
      amount: payment.amount,
      method: payment.method,
      status: payment.status
    }
  };
}


/* =========================================================
   SUBMIT DEPOSIT
   ========================================================= */

async function submitDeposit(env, auth, body) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  const amount = validAmount(body.amount);

  if (amount <= 0) {
    throw new APIError(
      400,
      "Enter a valid deposit amount."
    );
  }

  const method = cleanString(body.method, 40);

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw new APIError(
      400,
      "Unsupported deposit method."
    );
  }

  const reference = cleanString(
    body.reference,
    100
  );

  if (!reference) {
    throw new APIError(
      400,
      "Deposit transaction reference is required."
    );
  }

  const depositId = randomId();
  const now = new Date().toISOString();

  const deposit = {
    uid: auth.uid,
    memberName:
      member.name || member.fullName || "",
    amount,
    method,
    reference,
    status: "pending",
    createdAt: now,
    updatedAt: now
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.PAYMENTS,
    depositId,
    deposit
  );

  return {
    success: true,
    message: "Deposit submitted for administrator review.",
    deposit: {
      id: depositId,
      amount,
      method,
      status: "pending"
    }
  };
}


/* =========================================================
   SUBMIT WITHDRAWAL REQUEST
   ========================================================= */

async function submitWithdrawal(env, auth, body) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  const amount = validAmount(body.amount);

  if (amount < CONFIG.MIN_WITHDRAWAL) {
    throw new APIError(
      400,
      `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL} FC.`
    );
  }

  const balance = Number(
    member.cashBalance || 0
  );

  if (balance < amount) {
    throw new APIError(
      400,
      "Insufficient wallet balance."
    );
  }

  const method = cleanString(body.method, 40);

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw new APIError(
      400,
      "Unsupported withdrawal method."
    );
  }

  const accountName = cleanString(
    body.accountName,
    100
  );

  const accountNumber = cleanString(
    body.accountNumber,
    50
  );

  if (!accountName || !accountNumber) {
    throw new APIError(
      400,
      "Recipient name and mobile-money number are required."
    );
  }

  const withdrawalId = randomId();
  const now = new Date().toISOString();

  const withdrawal = {
    uid: auth.uid,
    memberName:
      member.name || member.fullName || "",
    amount,
    method,
    accountName,
    accountNumber,
    status: "pending",
    createdAt: now,
    updatedAt: now
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    withdrawal
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid,
    {
      ...member,
      cashBalance: balance - amount,
      updatedAt: now
    }
  );

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    randomId(),
    {
      uid: auth.uid,
      type: "withdrawal_request",
      amount,
      status: "pending",
      referenceId: withdrawalId,
      description: "Withdrawal request",
      createdAt: now
    }
  );

  return {
    success: true,
    message: "Withdrawal request submitted successfully.",
    withdrawal: {
      id: withdrawalId,
      amount,
      status: "pending"
    },
    remainingBalance: balance - amount
  };
}


/* =========================================================
   MEMBER TRANSACTION HISTORY
   ========================================================= */

async function memberHistory(env, auth) {
  const transactions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    "uid",
    "EQUAL",
    auth.uid,
    200
  );

  return transactions.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );
}


/* =========================================================
   MEMBER COLLECTION ACCESS
   ========================================================= */

async function memberCollection(
  env,
  auth,
  collection
) {
  const allowedCollections = [
    CONFIG.COLLECTIONS.PAYMENTS,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    CONFIG.COLLECTIONS.REFERRALS,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    CONFIG.COLLECTIONS.NOTIFICATIONS
  ];

  if (!allowedCollections.includes(collection)) {
    throw new APIError(
      403,
      "This collection is not available to members."
    );
  }

  const records = await dbQuery(
    env,
    collection,
    "uid",
    "EQUAL",
    auth.uid,
    200
  );

  return records.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );
}/* =========================================================
   ADMIN OVERVIEW
   ========================================================= */

async function getAdminOverview(env) {
  const [
    users,
    deposits,
    withdrawals,
    referrals,
    registrationPayments,
    taskSubmissions
  ] = await Promise.all([
    dbList(env, CONFIG.COLLECTIONS.USERS, 500),
    dbList(env, CONFIG.COLLECTIONS.PAYMENTS, 500),
    dbList(env, CONFIG.COLLECTIONS.WITHDRAWALS, 500),
    dbList(env, CONFIG.COLLECTIONS.REFERRALS, 500),
    dbList(env, CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS, 500),
    dbList(env, CONFIG.COLLECTIONS.TASK_SUBMISSIONS, 500)
  ]);

  const sum = (items, predicate) =>
    items
      .filter(predicate)
      .reduce(
        (total, item) =>
          total + Number(item.amount || 0),
        0
      );

  return {
    success: true,
    overview: {
      totalUsers: users.length,

      activeUsers: users.filter(
        user => user.status === "active"
      ).length,

      pendingUsers: users.filter(
        user => user.status === "pending"
      ).length,

      suspendedUsers: users.filter(
        user =>
          user.status === "suspended" ||
          user.status === "blocked"
      ).length,

      totalDeposits: deposits.length,

      pendingDeposits: deposits.filter(
        item => item.status === "pending"
      ).length,

      approvedDeposits: deposits.filter(
        item => item.status === "approved"
      ).length,

      totalDepositAmount: sum(
        deposits,
        item => item.status === "approved"
      ),

      totalWithdrawals: withdrawals.length,

      pendingWithdrawals: withdrawals.filter(
        item => item.status === "pending"
      ).length,

      approvedWithdrawals: withdrawals.filter(
        item => item.status === "approved"
      ).length,

      paidWithdrawals: withdrawals.filter(
        item => item.status === "paid"
      ).length,

      totalPaidWithdrawals: sum(
        withdrawals,
        item => item.status === "paid"
      ),

      totalReferrals: referrals.length,

      pendingRegistrationPayments:
        registrationPayments.filter(
          item => item.status === "pending"
        ).length,

      approvedRegistrationPayments:
        registrationPayments.filter(
          item => item.status === "approved"
        ).length,

      pendingTasks: taskSubmissions.filter(
        item => item.status === "pending"
      ).length,

      approvedTasks: taskSubmissions.filter(
        item => item.status === "approved"
      ).length
    },

    recentUsers: users
      .sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
      .slice(0, 10)
  };
}


/* =========================================================
   ADMIN USERS LIST
   ========================================================= */

async function adminUsers(env, url) {
  const users = await dbList(
    env,
    CONFIG.COLLECTIONS.USERS,
    500
  );

  const search = cleanString(
    url.searchParams.get("search") || "",
    100
  ).toLowerCase();

  const status = cleanString(
    url.searchParams.get("status") || "",
    30
  ).toLowerCase();

  let filtered = users;

  if (search) {
    filtered = filtered.filter(user => {
      const name = String(
        user.name || user.fullName || ""
      ).toLowerCase();

      const email = String(
        user.email || ""
      ).toLowerCase();

      const phone = String(
        user.phone || ""
      ).toLowerCase();

      const referralCode = String(
        user.referralCode || ""
      ).toLowerCase();

      return (
        name.includes(search) ||
        email.includes(search) ||
        phone.includes(search) ||
        referralCode.includes(search)
      );
    });
  }

  if (status && status !== "all") {
    filtered = filtered.filter(
      user =>
        String(user.status || "").toLowerCase() === status
    );
  }

  filtered.sort((a, b) =>
    String(b.createdAt || "")
      .localeCompare(String(a.createdAt || ""))
  );

  return {
    success: true,
    total: filtered.length,
    users: filtered.map(user => ({
      uid: user.uid || user.id,
      name: user.name || user.fullName || "",
      fullName: user.fullName || user.name || "",
      email: user.email || "",
      phone: user.phone || "",
      referralCode: user.referralCode || "",
      sponsorCode: user.sponsorCode || "",
      status: user.status || "pending",
      role: user.role || "member",
      paymentStatus: user.paymentStatus || "pending",
      registrationStatus:
        user.registrationStatus || "pending",
      cashBalance: Number(user.cashBalance || 0),
      pointsBalance: Number(user.pointsBalance || 0),
      referralBalance: Number(user.referralBalance || 0),
      createdAt: user.createdAt || null
    }))
  };
}


/* =========================================================
   ADMIN USER DETAILS
   ========================================================= */

async function adminUserDetails(env, uid) {
  if (!uid) {
    throw new APIError(
      400,
      "User ID is required."
    );
  }

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );

  if (!user) {
    throw new APIError(
      404,
      "User not found."
    );
  }

  const [
    transactions,
    deposits,
    withdrawals,
    taskSubmissions,
    referrals,
    referralCommissions,
    registrationPayments
  ] = await Promise.all([
    dbQuery(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.PAYMENTS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      "uid",
      "EQUAL",
      uid,
      100
    ),
    dbQuery(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      "uid",
      "EQUAL",
      uid,
      100
    )
  ]);

  return {
    success: true,

    user: {
      uid,
      name: user.name || user.fullName || "",
      fullName: user.fullName || user.name || "",
      email: user.email || "",
      phone: user.phone || "",
      referralCode: user.referralCode || "",
      sponsorCode: user.sponsorCode || "",
      role: user.role || "member",
      status: user.status || "pending",
      paymentStatus: user.paymentStatus || "pending",
      registrationStatus:
        user.registrationStatus || "pending",
      cashBalance: Number(user.cashBalance || 0),
      pointsBalance: Number(user.pointsBalance || 0),
      referralBalance: Number(user.referralBalance || 0),
      createdAt: user.createdAt || null,
      updatedAt: user.updatedAt || null
    },

    records: {
      transactions,
      deposits,
      withdrawals,
      taskSubmissions,
      referrals,
      referralCommissions,
      registrationPayments
    }
  };
}


/* =========================================================
   SUSPEND MEMBER
   ========================================================= */

async function suspendUser(
  env,
  admin,
  uid,
  body
) {
  if (!uid) {
    throw new APIError(
      400,
      "User ID is required."
    );
  }

  if (uid === admin.uid) {
    throw new APIError(
      400,
      "You cannot suspend your own administrator account."
    );
  }

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );

  if (!user) {
    throw new APIError(
      404,
      "User not found."
    );
  }

  if (user.role === "admin") {
    throw new APIError(
      403,
      "Administrator accounts cannot be suspended here."
    );
  }

  const reason = cleanString(
    body.reason || "Account suspended by administrator.",
    300
  );

  const now = new Date().toISOString();

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      ...user,
      status: "suspended",
      suspensionReason: reason,
      suspendedAt: now,
      suspendedBy: admin.uid,
      updatedAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "USER_SUSPENDED",
    targetId: uid,
    details: {
      reason
    }
  });

  return {
    success: true,
    message: "User suspended successfully."
  };
}


/* =========================================================
   REACTIVATE MEMBER
   ========================================================= */

async function reactivateUser(
  env,
  admin,
  uid
) {
  if (!uid) {
    throw new APIError(
      400,
      "User ID is required."
    );
  }

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );

  if (!user) {
    throw new APIError(
      404,
      "User not found."
    );
  }

  if (user.role === "admin") {
    throw new APIError(
      403,
      "This account does not require reactivation."
    );
  }

  const registrationApproved =
    user.registrationStatus === "approved";

  const paymentApproved =
    user.paymentStatus === "approved";

  const nextStatus =
    registrationApproved && paymentApproved
      ? "active"
      : "pending";

  const now = new Date().toISOString();

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {
      ...user,
      status: nextStatus,
      suspensionReason: "",
      reactivatedAt: now,
      reactivatedBy: admin.uid,
      updatedAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "USER_REACTIVATED",
    targetId: uid,
    details: {
      resultingStatus: nextStatus
    }
  });

  return {
    success: true,
    message: "User status updated successfully.",
    status: nextStatus
  };
}


/* =========================================================
   REVIEW REGISTRATION PAYMENT
   ========================================================= */

async function reviewRegistrationPayment(
  env,
  admin,
  paymentId,
  body
) {
  if (!paymentId) {
    throw new APIError(
      400,
      "Registration payment ID is required."
    );
  }

  const payment = await dbGet(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId
  );

  if (!payment) {
    throw new APIError(
      404,
      "Registration payment not found."
    );
  }

  if (payment.status !== "pending") {
    throw new APIError(
      409,
      "This registration payment has already been reviewed."
    );
  }

  const action = cleanString(
    body.action,
    30
  ).toLowerCase();

  if (!["approve", "reject"].includes(action)) {
    throw new APIError(
      400,
      "Action must be approve or reject."
    );
  }

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    payment.uid
  );

  if (!user) {
    throw new APIError(
      404,
      "Associated member account not found."
    );
  }

  const now = new Date().toISOString();

  if (action === "approve") {
    if (
      Number(payment.amount) !==
      CONFIG.REGISTRATION_FEE
    ) {
      throw new APIError(
        400,
        "Registration payment amount is invalid."
      );
    }

    await dbSet(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      paymentId,
      {
        ...payment,
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        updatedAt: now
      }
    );

    const nextUserStatus =
      user.registrationStatus === "approved"
        ? "active"
        : "active";

    await dbSet(
      env,
      CONFIG.COLLECTIONS.USERS,
      payment.uid,
      {
        ...user,
        paymentStatus: "approved",
        registrationStatus: "approved",
        status: nextUserStatus,
        registrationApprovedAt: now,
        updatedAt: now
      }
    );

    await dbCreate(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      randomId(),
      {
        uid: payment.uid,
        type: "registration_payment",
        amount: CONFIG.REGISTRATION_FEE,
        status: "approved",
        referenceId: paymentId,
        description: "Registration payment approved",
        createdAt: now
      }
    );

    await writeAdminLog(env, admin, {
      action: "REGISTRATION_PAYMENT_APPROVED",
      targetId: paymentId,
      details: {
        uid: payment.uid,
        amount: payment.amount
      }
    });

    return {
      success: true,
      message: "Registration payment approved.",
      status: "approved"
    };
  }

  const reason = cleanString(
    body.reason || "Registration payment rejected.",
    300
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId,
    {
      ...payment,
      status: "rejected",
      rejectionReason: reason,
      reviewedAt: now,
      reviewedBy: admin.uid,
      updatedAt: now
    }
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    payment.uid,
    {
      ...user,
      paymentStatus: "rejected",
      status: "pending",
      updatedAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "REGISTRATION_PAYMENT_REJECTED",
    targetId: paymentId,
    details: {
      uid: payment.uid,
      reason
    }
  });

  return {
    success: true,
    message: "Registration payment rejected.",
    status: "rejected"
  };
}/* =========================================================
   ADMIN — REVIEW DEPOSIT
   ========================================================= */

async function reviewDeposit(
  env,
  admin,
  depositId,
  body
) {
  if (!depositId) {
    throw new APIError(
      400,
      "Deposit ID is required."
    );
  }

  const deposit = await dbGet(
    env,
    CONFIG.COLLECTIONS.PAYMENTS,
    depositId
  );

  if (!deposit) {
    throw new APIError(
      404,
      "Deposit not found."
    );
  }

  if (deposit.status !== "pending") {
    throw new APIError(
      409,
      "This deposit has already been reviewed."
    );
  }

  const action = cleanString(
    body.action,
    30
  ).toLowerCase();

  if (!["approve", "reject"].includes(action)) {
    throw new APIError(
      400,
      "Action must be approve or reject."
    );
  }

  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    deposit.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Associated member account not found."
    );
  }

  const now = new Date().toISOString();
  const amount = Number(deposit.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    throw new APIError(
      400,
      "Invalid deposit amount."
    );
  }

  if (action === "approve") {
    const newBalance =
      Number(member.cashBalance || 0) + amount;

    await dbSet(
      env,
      CONFIG.COLLECTIONS.PAYMENTS,
      depositId,
      {
        ...deposit,
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        updatedAt: now
      }
    );

    await dbSet(
      env,
      CONFIG.COLLECTIONS.USERS,
      deposit.uid,
      {
        ...member,
        cashBalance: newBalance,
        updatedAt: now
      }
    );

    await dbCreate(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      randomId(),
      {
        uid: deposit.uid,
        type: "deposit",
        amount,
        status: "approved",
        referenceId: depositId,
        description: "Deposit approved",
        createdAt: now
      }
    );

    await writeAdminLog(env, admin, {
      action: "DEPOSIT_APPROVED",
      targetId: depositId,
      details: {
        uid: deposit.uid,
        amount,
        newBalance
      }
    });

    return {
      success: true,
      message: "Deposit approved successfully.",
      status: "approved",
      newBalance
    };
  }

  const reason = cleanString(
    body.reason || "Deposit rejected by administrator.",
    300
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.PAYMENTS,
    depositId,
    {
      ...deposit,
      status: "rejected",
      rejectionReason: reason,
      reviewedAt: now,
      reviewedBy: admin.uid,
      updatedAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "DEPOSIT_REJECTED",
    targetId: depositId,
    details: {
      uid: deposit.uid,
      amount,
      reason
    }
  });

  return {
    success: true,
    message: "Deposit rejected successfully.",
    status: "rejected"
  };
}


/* =========================================================
   ADMIN — REVIEW WITHDRAWAL
   ========================================================= */

async function reviewWithdrawal(
  env,
  admin,
  withdrawalId,
  body
) {
  if (!withdrawalId) {
    throw new APIError(
      400,
      "Withdrawal ID is required."
    );
  }

  const withdrawal = await dbGet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId
  );

  if (!withdrawal) {
    throw new APIError(
      404,
      "Withdrawal request not found."
    );
  }

  if (withdrawal.status !== "pending") {
    throw new APIError(
      409,
      "This withdrawal request has already been reviewed."
    );
  }

  const action = cleanString(
    body.action,
    30
  ).toLowerCase();

  if (!["approve", "reject"].includes(action)) {
    throw new APIError(
      400,
      "Action must be approve or reject."
    );
  }

  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    withdrawal.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Associated member account not found."
    );
  }

  const now = new Date().toISOString();
  const amount = Number(withdrawal.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    throw new APIError(
      400,
      "Invalid withdrawal amount."
    );
  }

  if (action === "approve") {
    await dbSet(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      withdrawalId,
      {
        ...withdrawal,
        status: "approved",
        reviewedAt: now,
        reviewedBy: admin.uid,
        updatedAt: now
      }
    );

    await dbCreate(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      randomId(),
      {
        uid: withdrawal.uid,
        type: "withdrawal_approved",
        amount,
        status: "approved",
        referenceId: withdrawalId,
        description: "Withdrawal approved for manual payment",
        createdAt: now
      }
    );

    await writeAdminLog(env, admin, {
      action: "WITHDRAWAL_APPROVED",
      targetId: withdrawalId,
      details: {
        uid: withdrawal.uid,
        amount,
        method: withdrawal.method
      }
    });

    return {
      success: true,
      message: "Withdrawal approved. Complete the mobile-money transfer manually, then mark it as paid.",
      status: "approved",
      requiresManualTransfer: true
    };
  }

  const reason = cleanString(
    body.reason || "Withdrawal rejected by administrator.",
    300
  );

  const newBalance =
    Number(member.cashBalance || 0) + amount;

  await dbSet(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    withdrawalId,
    {
      ...withdrawal,
      status: "rejected",
      rejectionReason: reason,
      reviewedAt: now,
      reviewedBy: admin.uid,
      updatedAt: now
    }
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.USERS,
    withdrawal.uid,
    {
      ...member,
      cashBalance: newBalance,
      updatedAt: now
    }
  );

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    randomId(),
    {
      uid: withdrawal.uid,
      type: "withdrawal_refund",
      amount,
      status: "completed",
      referenceId: withdrawalId,
      description: "Rejected withdrawal amount returned to wallet",
      createdAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "WITHDRAWAL_REJECTED",
    targetId: withdrawalId,
    details: {
      uid: withdrawal.uid,
      amount,
      reason,
      refundedBalance: newBalance
    }
  });

  return {
    success: true,
    message: "Withdrawal rejected and amount returned to member wallet.",
    status: "rejected",
    newBalance
  };
}/* =========================================================
   MEMBER — SUBMIT TASK
   ========================================================= */

async function submitTask(env, auth, body) {
  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Member profile not found."
    );
  }

  const taskId = cleanString(body.taskId, 100);

  if (!taskId) {
    throw new APIError(
      400,
      "Task ID is required."
    );
  }

  const task = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASKS,
    taskId
  );

  if (!task || task.status !== "active") {
    throw new APIError(
      404,
      "This task is not available."
    );
  }

  const today = todayKey();

  const submissions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    "uid",
    "EQUAL",
    auth.uid,
    500
  );

  const todaySubmissions = submissions.filter(
    item => item.dateKey === today
  );

  const approvedToday = todaySubmissions.filter(
    item => item.status === "approved"
  ).length;

  if (approvedToday >= CONFIG.MAX_DAILY_TASKS) {
    throw new APIError(
      400,
      "You have reached your daily task limit."
    );
  }

  const duplicate = todaySubmissions.some(
    item =>
      item.taskId === taskId &&
      ["pending", "approved"].includes(item.status)
  );

  if (duplicate) {
    throw new APIError(
      409,
      "You have already submitted this task today."
    );
  }

  const proof = cleanString(
    body.proof || "",
    1000
  );

  if (task.requiresProof && !proof) {
    throw new APIError(
      400,
      "Please provide the required task proof."
    );
  }

  const submissionId = randomId();
  const now = new Date().toISOString();

  const submission = {
    uid: auth.uid,
    taskId,
    taskTitle: task.title || task.name || "",
    proof,
    reward: CONFIG.TASK_REWARD,
    status: "pending",
    dateKey: today,
    createdAt: now,
    updatedAt: now
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    submission
  );

  return {
    success: true,
    message: "Task submitted for review.",
    submission: {
      id: submissionId,
      taskId,
      reward: CONFIG.TASK_REWARD,
      status: "pending"
    }
  };
}


/* =========================================================
   ADMIN — REVIEW TASK
   ========================================================= */

async function reviewTask(
  env,
  admin,
  submissionId,
  body
) {
  if (!submissionId) {
    throw new APIError(
      400,
      "Task submission ID is required."
    );
  }

  const submission = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId
  );

  if (!submission) {
    throw new APIError(
      404,
      "Task submission not found."
    );
  }

  if (submission.status !== "pending") {
    throw new APIError(
      409,
      "This task submission has already been reviewed."
    );
  }

  const action = cleanString(
    body.action,
    30
  ).toLowerCase();

  if (!["approve", "reject"].includes(action)) {
    throw new APIError(
      400,
      "Action must be approve or reject."
    );
  }

  const member = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    submission.uid
  );

  if (!member) {
    throw new APIError(
      404,
      "Associated member account not found."
    );
  }

  const now = new Date().toISOString();

  if (action === "approve") {
    const points = CONFIG.TASK_REWARD;

    const newBalance =
      Number(member.pointsBalance || 0) + points;

    await dbSet(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      submissionId,
      {
        ...submission,
        status: "approved",
        reward: points,
        reviewedAt: now,
        reviewedBy: admin.uid,
        updatedAt: now
      }
    );

    await dbSet(
      env,
      CONFIG.COLLECTIONS.USERS,
      submission.uid,
      {
        ...member,
        pointsBalance: newBalance,
        updatedAt: now
      }
    );

    await dbCreate(
      env,
      CONFIG.COLLECTIONS.TRANSACTIONS,
      randomId(),
      {
        uid: submission.uid,
        type: "task_reward",
        amount: points,
        currency: "POINTS",
        status: "approved",
        referenceId: submissionId,
        description: "Approved task reward",
        createdAt: now
      }
    );

    await writeAdminLog(env, admin, {
      action: "TASK_APPROVED",
      targetId: submissionId,
      details: {
        uid: submission.uid,
        points
      }
    });

    return {
      success: true,
      message: "Task approved and points awarded.",
      status: "approved",
      pointsAwarded: points,
      pointsBalance: newBalance
    };
  }

  const reason = cleanString(
    body.reason || "Task submission rejected.",
    300
  );

  await dbSet(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    {
      ...submission,
      status: "rejected",
      rejectionReason: reason,
      reviewedAt: now,
      reviewedBy: admin.uid,
      updatedAt: now
    }
  );

  await writeAdminLog(env, admin, {
    action: "TASK_REJECTED",
    targetId: submissionId,
    details: {
      uid: submission.uid,
      reason
    }
  });

  return {
    success: true,
    message: "Task submission rejected.",
    status: "rejected"
  };
}


/* =========================================================
   ADMIN — CREATE NOTIFICATION
   ========================================================= */

async function createNotification(
  env,
  admin,
  body
) {
  const title = cleanString(
    body.title,
    120
  );

  const message = cleanString(
    body.message,
    2000
  );

  const targetUid = cleanString(
    body.uid || "",
    150
  );

  if (!title || !message) {
    throw new APIError(
      400,
      "Notification title and message are required."
    );
  }

  if (targetUid) {
    const targetUser = await dbGet(
      env,
      CONFIG.COLLECTIONS.USERS,
      targetUid
    );

    if (!targetUser) {
      throw new APIError(
        404,
        "Target member not found."
      );
    }
  }

  const notificationId = randomId();
  const now = new Date().toISOString();

  const notification = {
    title,
    message,
    uid: targetUid || null,
    audience: targetUid ? "member" : "all",
    createdBy: admin.uid,
    read: false,
    createdAt: now
  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    notificationId,
    notification
  );

  await writeAdminLog(env, admin, {
    action: "NOTIFICATION_CREATED",
    targetId: notificationId,
    details: {
      audience: notification.audience,
      targetUid
    }
  });

  return {
    success: true,
    message: "Notification created successfully.",
    notification: {
      id: notificationId,
      ...notification
    }
  };
}


/* =========================================================
   ADMIN ROUTER
   ========================================================= */

async function handleAdminRoutes(
  request,
  env,
  url
) {
  const admin = await requireAdmin(request, env);

  const method = request.method.toUpperCase();

  const path = url.pathname
    .replace(/\/+$/, "")
    .toLowerCase();

  if (method === "GET" && path === "/admin/overview") {
    return success(
      await getAdminOverview(env)
    );
  }

  if (method === "GET" && path === "/admin/users") {
    return success(
      await adminUsers(env, url)
    );
  }

  if (
    method === "GET" &&
    path.startsWith("/admin/users/")
  ) {
    const uid = decodeURIComponent(
      path.slice("/admin/users/".length)
    );

    return success(
      await adminUserDetails(env, uid)
    );
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/users/") &&
    path.endsWith("/suspend")
  ) {
    const uid = decodeURIComponent(
      path.slice("/admin/users/".length)
        .replace(/\/suspend$/, "")
    );

    const body = await readJSON(request);

    return success(
      await suspendUser(env, admin, uid, body)
    );
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/users/") &&
    path.endsWith("/reactivate")
  ) {
    const uid = decodeURIComponent(
      path.slice("/admin/users/".length)
        .replace(/\/reactivate$/, "")
    );

    return success(
      await reactivateUser(env, admin, uid)
    );
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/registration-payments/") &&
    path.endsWith("/review")
  ) {
    const paymentId = decodeURIComponent(
      path.slice("/admin/registration-payments/".length)
        .replace(/\/review$/, "")
    );

    const body = await readJSON(request);

    return success(
      await reviewRegistrationPayment(
        env,
        admin,
        paymentId,
        body
      )
    );
  }

  if (
    method === "GET" &&
    path === "/admin/registration-payments"
  ) {
    const payments = await dbList(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      500
    );

    return success({
      payments: payments.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "GET" &&
    path === "/admin/deposits"
  ) {
    const deposits = await dbList(
      env,
      CONFIG.COLLECTIONS.PAYMENTS,
      500
    );

    return success({
      deposits: deposits.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/deposits/") &&
    path.endsWith("/review")
  ) {
    const depositId = decodeURIComponent(
      path.slice("/admin/deposits/".length)
        .replace(/\/review$/, "")
    );

    const body = await readJSON(request);

    return success(
      await reviewDeposit(
        env,
        admin,
        depositId,
        body
      )
    );
  }

  if (
    method === "GET" &&
    path === "/admin/withdrawals"
  ) {
    const withdrawals = await dbList(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      500
    );

    return success({
      withdrawals: withdrawals.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/withdrawals/") &&
    path.endsWith("/review")
  ) {
    const withdrawalId = decodeURIComponent(
      path.slice("/admin/withdrawals/".length)
        .replace(/\/review$/, "")
    );

    const body = await readJSON(request);

    return success(
      await reviewWithdrawal(
        env,
        admin,
        withdrawalId,
        body
      )
    );
  }

  if (
    method === "GET" &&
    path === "/admin/tasks"
  ) {
    const tasks = await dbList(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      500
    );

    return success({
      submissions: tasks.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "POST" &&
    path.startsWith("/admin/tasks/") &&
    path.endsWith("/review")
  ) {
    const submissionId = decodeURIComponent(
      path.slice("/admin/tasks/".length)
        .replace(/\/review$/, "")
    );

    const body = await readJSON(request);

    return success(
      await reviewTask(
        env,
        admin,
        submissionId,
        body
      )
    );
  }

  if (
    method === "POST" &&
    path === "/admin/notifications"
  ) {
    const body = await readJSON(request);

    return success(
      await createNotification(
        env,
        admin,
        body
      )
    );
  }

  if (
    method === "GET" &&
    path === "/admin/notifications"
  ) {
    const notifications = await dbList(
      env,
      CONFIG.COLLECTIONS.NOTIFICATIONS,
      500
    );

    return success({
      notifications: notifications.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "GET" &&
    path === "/admin/activity-logs"
  ) {
    const logs = await dbList(
      env,
      CONFIG.COLLECTIONS.ADMIN_LOGS,
      500
    );

    return success({
      logs: logs.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  throw new APIError(
    404,
    "Administrator endpoint not found."
  );
}/* =========================================================
   MEMBER ROUTER
   ========================================================= */

async function handleMemberRoutes(
  request,
  env,
  url
) {
  const method = request.method.toUpperCase();

  const path = url.pathname
    .replace(/\/+$/, "")
    .toLowerCase();

  const auth = await requireMember(request, env);

  if (
    method === "GET" &&
    path === "/member"
  ) {
    return success(
      await getMemberDashboard(env, auth)
    );
  }

  if (
    method === "GET" &&
    path === "/member/dashboard"
  ) {
    return success(
      await getMemberDashboard(env, auth)
    );
  }

  if (
    method === "PATCH" &&
    path === "/member/profile"
  ) {
    const body = await readJSON(request);

    return success(
      await updateMemberProfile(env, auth, body)
    );
  }

  if (
    method === "POST" &&
    path === "/member/registration-payment"
  ) {
    const body = await readJSON(request);

    return success(
      await submitRegistrationPayment(
        env,
        auth,
        body
      )
    );
  }

  if (
    method === "POST" &&
    path === "/member/deposits"
  ) {
    await requireActiveMember(request, env);

    const body = await readJSON(request);

    return success(
      await submitDeposit(env, auth, body)
    );
  }

  if (
    method === "POST" &&
    path === "/member/withdrawals"
  ) {
    await requireActiveMember(request, env);

    const body = await readJSON(request);

    return success(
      await submitWithdrawal(env, auth, body)
    );
  }

  if (
    method === "GET" &&
    path === "/member/transactions"
  ) {
    await requireActiveMember(request, env);

    return success({
      transactions: await memberHistory(env, auth)
    });
  }

  if (
    method === "POST" &&
    path === "/member/tasks"
  ) {
    await requireActiveMember(request, env);

    const body = await readJSON(request);

    return success(
      await submitTask(env, auth, body)
    );
  }

  if (
    method === "GET" &&
    path === "/member/tasks"
  ) {
    await requireActiveMember(request, env);

    const tasks = await dbList(
      env,
      CONFIG.COLLECTIONS.TASKS,
      200
    );

    return success({
      tasks: tasks.filter(
        task => task.status === "active"
      )
    });
  }

  if (
    method === "GET" &&
    path === "/member/task-submissions"
  ) {
    await requireActiveMember(request, env);

    const submissions = await dbQuery(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      "uid",
      "EQUAL",
      auth.uid,
      200
    );

    return success({
      submissions: submissions.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "GET" &&
    path === "/member/notifications"
  ) {
    const notifications = await dbList(
      env,
      CONFIG.COLLECTIONS.NOTIFICATIONS,
      500
    );

    const visible = notifications.filter(
      item =>
        !item.uid ||
        item.uid === auth.uid
    );

    return success({
      notifications: visible.sort((a, b) =>
        String(b.createdAt || "")
          .localeCompare(String(a.createdAt || ""))
      )
    });
  }

  if (
    method === "GET" &&
    path === "/member/referrals"
  ) {
    await requireActiveMember(request, env);

    const referrals = await dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      "sponsorUid",
      "EQUAL",
      auth.uid,
      200
    );

    const commissions = await dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
      "uid",
      "EQUAL",
      auth.uid,
      200
    );

    return success({
      referrals,
      commissions
    });
  }

  if (
    method === "GET" &&
    path === "/member/withdrawals"
  ) {
    await requireActiveMember(request, env);

    return success({
      withdrawals: await memberCollection(
        env,
        auth,
        CONFIG.COLLECTIONS.WITHDRAWALS
      )
    });
  }

  if (
    method === "GET" &&
    path === "/member/deposits"
  ) {
    await requireActiveMember(request, env);

    return success({
      deposits: await memberCollection(
        env,
        auth,
        CONFIG.COLLECTIONS.PAYMENTS
      )
    });
  }

  throw new APIError(
    404,
    "Member endpoint not found."
  );
}


/* =========================================================
   HEALTH RESPONSE
   ========================================================= */

function healthResponse() {
  return success({
    success: true,
    service: "GAEL TECH API",
    version: CONFIG.VERSION,
    status: "online",
    features: [
      "firebase-authentication",
      "firestore-database",
      "member-profile",
      "member-dashboard",
      "registration-payments",
      "deposit-submission",
      "deposit-review",
      "withdrawal-requests",
      "withdrawal-review",
      "task-submissions",
      "task-review",
      "points-ledger",
      "referral-collections",
      "admin-overview",
      "admin-user-management",
      "admin-notifications",
      "admin-activity-logs"
    ]
  });
}


/* =========================================================
   MAIN REQUEST HANDLER
   ========================================================= */

async function handleRequest(request, env) {
  const url = new URL(request.url);

  const path = url.pathname
    .replace(/\/+$/, "")
    .toLowerCase();

  try {
    if (request.method === "OPTIONS") {
      return optionsResponse(request);
    }

    if (path === "/health") {
      return healthResponse();
    }

    if (path === "/") {
      return success({
        service: "GAEL TECH API",
        version: CONFIG.VERSION,
        status: "online",
        health: "/health"
      });
    }

    if (path.startsWith("/admin")) {
      return await handleAdminRoutes(
        request,
        env,
        url
      );
    }

    if (path.startsWith("/member")) {
      return await handleMemberRoutes(
        request,
        env,
        url
      );
    }

    throw new APIError(
      404,
      "API endpoint not found."
    );

  } catch (error) {
    console.error(
      "GAEL TECH API error:",
      error?.message || error
    );

    if (error instanceof APIError) {
      return fail(
        error.status,
        error.message
      );
    }

    return fail(
      500,
      "An internal server error occurred. Please try again later."
    );
  }
}


/* =========================================================
   CLOUDFLARE WORKER ENTRY POINT
   ========================================================= */

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env);
  }
};

/* =========================================================
   END OF GAEL TECH WORKER v12.0
   ========================================================= */
