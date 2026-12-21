// ============================================================
// GAEL TECH API
// WORKER REPLACEMENT — PART 1/5
// FOUNDATION & FIREBASE CONNECTION
// ============================================================

const PROJECT_ID = "gael-tech";
const API_VERSION = "6.2";

const ADMIN_EMAIL = "gaelmpango080@gmail.com";

const ALLOWED_ORIGIN =
  "https://gaelpro1.github.io";

const FIREBASE_AUTH_ISSUER =
  `https://securetoken.google.com/${PROJECT_ID}`;

const FIRESTORE_BASE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

const FIREBASE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

// ============================================================
// CORS
// ============================================================

function corsHeaders(origin = ALLOWED_ORIGIN) {
  const allowed =
    origin === ALLOWED_ORIGIN
      ? origin
      : ALLOWED_ORIGIN;

  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods":
      "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

// ============================================================
// JSON RESPONSE
// ============================================================

function json(data, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders(origin),
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

// ============================================================
// ERROR RESPONSE
// ============================================================

function errorResponse(message, status = 400) {
  return json({
    success: false,
    error: message
  }, status);
}

// ============================================================
// REQUEST BODY
// ============================================================

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// ============================================================
// BASE64URL HELPERS
// ============================================================

function base64UrlEncode(input) {
  let bytes;

  if (typeof input === "string") {
    bytes = new TextEncoder().encode(input);
  } else {
    bytes = input;
  }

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
  let base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  while (base64.length % 4) {
    base64 += "=";
  }

  return Uint8Array.from(
    atob(base64),
    character => character.charCodeAt(0)
  );
}

// ============================================================
// SERVICE ACCOUNT
// Cloudflare Worker secret:
// FIREBASE_SERVICE_ACCOUNT
// ============================================================

function getServiceAccount(env) {
  const secret = env.FIREBASE_SERVICE_ACCOUNT;

  if (!secret) {
    throw new Error(
      "FIREBASE_SERVICE_ACCOUNT secret is missing."
    );
  }

  let account;

  try {
    account = JSON.parse(secret);
  } catch {
    throw new Error(
      "Firebase service account JSON is invalid."
    );
  }

  if (
    !account.client_email ||
    !account.private_key ||
    !account.project_id
  ) {
    throw new Error(
      "Firebase service account configuration is incomplete."
    );
  }

  if (account.project_id !== PROJECT_ID) {
    throw new Error(
      "Firebase service account project mismatch."
    );
  }

  return account;
}

// ============================================================
// FIREBASE SERVICE ACCOUNT ACCESS TOKEN
// ============================================================

let cachedGoogleToken = null;
let cachedGoogleTokenExpiry = 0;

async function createServiceAccountToken(env) {
  const now = Math.floor(Date.now() / 1000);

  if (
    cachedGoogleToken &&
    cachedGoogleTokenExpiry > now + 60
  ) {
    return cachedGoogleToken;
  }

  const account = getServiceAccount(env);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const claim = {
    iss: account.client_email,
    scope:
      "https://www.googleapis.com/auth/datastore",
    aud: FIREBASE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsignedToken =
    base64UrlEncode(JSON.stringify(header)) +
    "." +
    base64UrlEncode(JSON.stringify(claim));

  const privateKey = account.private_key
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const keyBytes = Uint8Array.from(
    atob(privateKey),
    character => character.charCodeAt(0)
  );

  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBytes,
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

  const signedJWT =
    unsignedToken +
    "." +
    base64UrlEncode(new Uint8Array(signature));

  const response = await fetch(FIREBASE_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type":
        "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type:
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: signedJWT
    })
  });

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    throw new Error(
      "Unable to obtain Firebase access token."
    );
  }

  cachedGoogleToken = result.access_token;

  cachedGoogleTokenExpiry =
    now + Number(result.expires_in || 3600);

  return cachedGoogleToken;
}

// ============================================================
// FIRESTORE REQUEST
// ============================================================

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const token = await createServiceAccountToken(env);

  const response = await fetch(
    `${FIRESTORE_BASE}/${path}`,
    {
      ...options,
      headers: {
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const text = await response.text();

  let data = {};

  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = {
      rawResponse: text
    };
  }

  if (!response.ok) {
    const message =
      data.error?.message ||
      "Firestore request failed.";

    throw new Error(message);
  }

  return data;
}

// ============================================================
// FIRESTORE DOCUMENT HELPERS
// ============================================================

async function firestoreGet(env, collection, documentId) {
  return firestoreRequest(
    env,
    `${collection}/${encodeURIComponent(documentId)}`
  );
}

async function firestoreCreate(
  env,
  collection,
  documentId,
  fields
) {
  const query =
    `?documentId=${encodeURIComponent(documentId)}`;

  return firestoreRequest(
    env,
    `${collection}${query}`,
    {
      method: "POST",
      body: JSON.stringify({
        fields
      })
    }
  );
}

async function firestorePatch(
  env,
  collection,
  documentId,
  fields
) {
  const mask = Object.keys(fields)
    .map(key => `updateMask.fieldPaths=${encodeURIComponent(key)}`)
    .join("&");

  const separator = mask ? "?" : "";

  return firestoreRequest(
    env,
    `${collection}/${encodeURIComponent(documentId)}${separator}${mask}`,
    {
      method: "PATCH",
      body: JSON.stringify({
        fields
      })
    }
  );
}

async function firestoreDelete(
  env,
  collection,
  documentId
) {
  return firestoreRequest(
    env,
    `${collection}/${encodeURIComponent(documentId)}`,
    {
      method: "DELETE"
    }
  );
}

// ============================================================
// END OF PART 1/5
// ============================================================// ============================================================
// GAEL TECH API
// WORKER REPLACEMENT — PART 2/5
// AUTHENTICATION & DATABASE HELPERS
// ============================================================

// ============================================================
// FIREBASE ID TOKEN VERIFICATION
// ============================================================

async function verifyFirebaseToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    throw new Error("Authentication required.");
  }

  const idToken = authorization.substring(7).trim();

  if (!idToken) {
    throw new Error("Firebase token is missing.");
  }

  const response = await fetch(
    "https://oauth2.googleapis.com/tokeninfo?id_token=" +
    encodeURIComponent(idToken)
  );

  if (!response.ok) {
    throw new Error("Invalid or expired Firebase token.");
  }

  const claims = await response.json();

  if (claims.aud !== PROJECT_ID) {
    throw new Error("Invalid authentication audience.");
  }

  if (
    claims.iss !== FIREBASE_AUTH_ISSUER &&
    claims.iss !==
      `https://securetoken.google.com/${PROJECT_ID}`
  ) {
    throw new Error("Invalid authentication issuer.");
  }

  if (
    !claims.sub ||
    !claims.user_id ||
    claims.sub !== claims.user_id
  ) {
    throw new Error("Invalid user identity.");
  }

  if (
    Number(claims.exp || 0) <=
    Math.floor(Date.now() / 1000)
  ) {
    throw new Error("Authentication token expired.");
  }

  return {
    uid: claims.sub,
    email: String(claims.email || "").toLowerCase(),
    emailVerified:
      claims.email_verified === true ||
      claims.email_verified === "true",
    name: claims.name || "",
    claims
  };
}

// ============================================================
// ADMIN AUTHORIZATION
// ============================================================

function isAdmin(auth) {
  return (
    String(auth.email || "").toLowerCase() ===
    ADMIN_EMAIL.toLowerCase()
  );
}

function requireAdmin(auth) {
  if (!isAdmin(auth)) {
    throw new Error("Administrator access denied.");
  }
}

// ============================================================
// FIRESTORE VALUE CONVERSION
// ============================================================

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
    return Number(value.doubleValue);
  }

  if ("booleanValue" in value) {
    return value.booleanValue;
  }

  if ("timestampValue" in value) {
    return value.timestampValue;
  }

  if ("nullValue" in value) {
    return null;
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

// ============================================================
// FIRESTORE VALUE ENCODING
// ============================================================

function encodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return {
      nullValue: null
    };
  }

  if (typeof value === "string") {
    return {
      stringValue: value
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

function encodeFirestoreFields(data = {}) {
  const fields = {};

  for (const [key, value] of Object.entries(data)) {
    if (value !== undefined) {
      fields[key] = encodeFirestoreValue(value);
    }
  }

  return fields;
}

// ============================================================
// GET DOCUMENT AS NORMAL JAVASCRIPT OBJECT
// ============================================================

async function getDocument(env, collection, documentId) {
  try {
    const document = await firestoreGet(
      env,
      collection,
      documentId
    );

    return {
      id: documentId,
      ...decodeFirestoreFields(document.fields || {}),
      _updateTime: document.updateTime || null,
      _createTime: document.createTime || null
    };
  } catch (error) {
    if (
      String(error.message).includes("NOT_FOUND") ||
      String(error.message).includes("not found")
    ) {
      return null;
    }

    throw error;
  }
}

// ============================================================
// CREATE DOCUMENT FROM JAVASCRIPT OBJECT
// ============================================================

async function createDocument(
  env,
  collection,
  documentId,
  data
) {
  return firestoreCreate(
    env,
    collection,
    documentId,
    encodeFirestoreFields(data)
  );
}

// ============================================================
// UPDATE DOCUMENT FROM JAVASCRIPT OBJECT
// ============================================================

async function updateDocument(
  env,
  collection,
  documentId,
  data
) {
  return firestorePatch(
    env,
    collection,
    documentId,
    encodeFirestoreFields(data)
  );
}

// ============================================================
// FIRESTORE COLLECTION QUERY
// ============================================================

async function queryCollection(
  env,
  collection,
  options = {}
) {
  const token = await createServiceAccountToken(env);

  const pageSize = Math.min(
    Math.max(Number(options.pageSize || 100), 1),
    500
  );

  const body = {
    structuredQuery: {
      from: [
        {
          collectionId: collection
        }
      ],
      limit: pageSize
    }
  };

  if (options.orderBy) {
    body.structuredQuery.orderBy = [
      {
        field: {
          fieldPath: options.orderBy
        },
        direction:
          options.descending === false
            ? "ASCENDING"
            : "DESCENDING"
      }
    ];
  }

  if (options.where) {
    body.structuredQuery.where = {
      fieldFilter: {
        field: {
          fieldPath: options.where.field
        },
        op: options.where.operator || "EQUAL",
        value: encodeFirestoreValue(
          options.where.value
        )
      }
    };
  }

  const response = await fetch(
    `${FIRESTORE_BASE}:runQuery`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(body)
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Firestore query failed."
    );
  }

  return (Array.isArray(result) ? result : [])
    .filter(item => item.document)
    .map(item => {
      const document = item.document;

      const parts = document.name.split("/");
      const id = parts[parts.length - 1];

      return {
        id,
        ...decodeFirestoreFields(
          document.fields || {}
        ),
        _updateTime: document.updateTime || null,
        _createTime: document.createTime || null
      };
    });
}

// ============================================================
// COLLECTION HELPERS
// ============================================================

async function getUser(env, uid) {
  return getDocument(env, "users", uid);
}

async function getCampaign(env, campaignId) {
  return getDocument(env, "campaigns", campaignId);
}

async function getTaskSubmission(env, submissionId) {
  return getDocument(
    env,
    "taskSubmissions",
    submissionId
  );
}

// ============================================================
// BASIC VALIDATION HELPERS
// ============================================================

function cleanString(value, maxLength = 500) {
  return String(value || "")
    .trim()
    .slice(0, maxLength);
}

function isValidDocumentId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 150 &&
    !value.includes("/") &&
    value !== "." &&
    value !== ".."
  );
}

function toNumber(value, fallback = 0) {
  const number = Number(value);

  return Number.isFinite(number)
    ? number
    : fallback;
}

function timestampNow() {
  return new Date().toISOString();
}

// ============================================================
// END OF PART 2/5
// ============================================================// ============================================================
// GAEL TECH API
// WORKER REPLACEMENT — PART 3/5
// ATOMIC OPERATIONS & TASK SECURITY
// ============================================================

// ============================================================
// TASK CONFIGURATION
// ============================================================

const TASK_REWARD_POINTS = 50;
const DAILY_TASK_LIMIT = 3;
const MINIMUM_TASK_DURATION_SECONDS = 60;

// ============================================================
// FIRESTORE DOCUMENT PATH
// ============================================================

function firestoreDocumentPath(collection, id) {
  if (!isValidDocumentId(id)) {
    throw new Error("Invalid document ID.");
  }

  return `projects/${PROJECT_ID}/databases/(default)/documents/${collection}/${id}`;
}

// ============================================================
// ATOMIC FIRESTORE COMMIT
// ============================================================

async function firestoreCommit(env, writes) {
  if (!Array.isArray(writes) || writes.length === 0) {
    throw new Error("No database operations supplied.");
  }

  const token = await createServiceAccountToken(env);

  const response = await fetch(
    `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:commit`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        writes
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Atomic Firestore operation failed."
    );
  }

  return result;
}

// ============================================================
// FIRESTORE CREATE-ONLY WRITE
// Prevents duplicate document creation.
// ============================================================

function createOnlyWrite(collection, id, data) {
  return {
    update: {
      name: firestoreDocumentPath(collection, id),
      fields: encodeFirestoreFields(data)
    },
    currentDocument: {
      exists: false
    }
  };
}

// ============================================================
// FIRESTORE UPDATE WITH VERSION CHECK
// ============================================================

function updateWithVersion(
  collection,
  id,
  data,
  updateTime
) {
  if (!updateTime) {
    throw new Error("Document version is missing.");
  }

  return {
    update: {
      name: firestoreDocumentPath(collection, id),
      fields: encodeFirestoreFields(data)
    },
    currentDocument: {
      updateTime
    }
  };
}

// ============================================================
// FIRESTORE DELETE WITH VERSION CHECK
// ============================================================

function deleteWithVersion(
  collection,
  id,
  updateTime
) {
  if (!updateTime) {
    throw new Error("Document version is missing.");
  }

  return {
    delete: firestoreDocumentPath(collection, id),
    currentDocument: {
      updateTime
    }
  };
}

// ============================================================
// DATE HELPERS
// ============================================================

function getUTCDateKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function getUTCMidnight(date = new Date()) {
  const value = new Date(date);

  value.setUTCHours(0, 0, 0, 0);

  return value;
}

function getNextUTCMidnight(date = new Date()) {
  const value = getUTCMidnight(date);

  value.setUTCDate(value.getUTCDate() + 1);

  return value;
}

// ============================================================
// TASK SESSION ID
// ============================================================

function createTaskSessionId(uid, campaignId) {
  return `${uid}_${campaignId}_${crypto.randomUUID()}`;
}

// ============================================================
// TASK STATUS HELPERS
// ============================================================

function isCampaignActive(campaign) {
  if (!campaign) return false;

  if (campaign.active === false) return false;

  if (campaign.status === "inactive") return false;

  if (campaign.status === "paused") return false;

  if (campaign.status === "disabled") return false;

  return true;
}

// ============================================================
// ACCOUNT ACCESS CHECK
// ============================================================

function isAccountActive(user) {
  if (!user) return false;

  const status = String(
    user.status || user.accountStatus || ""
  ).toLowerCase();

  const paymentStatus = String(
    user.paymentStatus || ""
  ).toLowerCase();

  const registrationStatus = String(
    user.registrationStatus || ""
  ).toLowerCase();

  if (
    status === "suspended" ||
    status === "blocked" ||
    status === "disabled"
  ) {
    return false;
  }

  if (
    paymentStatus !== "approved" ||
    registrationStatus !== "approved"
  ) {
    return false;
  }

  return true;
}

// ============================================================
// TASK DAILY COUNT
// Counts approved task submissions for the current UTC day.
// ============================================================

async function getApprovedTasksToday(env, uid) {
  const today = getUTCDateKey();

  const submissions = await queryCollection(
    env,
    "taskSubmissions",
    {
      pageSize: 500,
      where: {
        field: "uid",
        operator: "EQUAL",
        value: uid
      }
    }
  );

  return submissions.filter(submission => {
    if (submission.status !== "approved") {
      return false;
    }

    const approvedAt =
      submission.approvedAt ||
      submission.completedAt ||
      submission.createdAt;

    if (!approvedAt) return false;

    return String(approvedAt).slice(0, 10) === today;
  }).length;
}

// ============================================================
// DAILY TASK LIMIT CHECK
// ============================================================

async function checkDailyTaskLimit(env, uid) {
  const approved = await getApprovedTasksToday(env, uid);

  return {
    approved,
    limit: DAILY_TASK_LIMIT,
    remaining: Math.max(
      0,
      DAILY_TASK_LIMIT - approved
    ),
    allowed: approved < DAILY_TASK_LIMIT
  };
}

// ============================================================
// TASK SESSION VALIDATION
// ============================================================

function validateTaskSession(session, uid) {
  if (!session) {
    throw new Error("Task session not found.");
  }

  if (session.uid !== uid) {
    throw new Error("Task session ownership mismatch.");
  }

  if (session.status !== "started") {
    throw new Error("Task session is not active.");
  }

  const startedAt = Date.parse(session.startedAt);

  if (!Number.isFinite(startedAt)) {
    throw new Error("Invalid task start time.");
  }

  const elapsedSeconds =
    (Date.now() - startedAt) / 1000;

  if (
    elapsedSeconds <
    MINIMUM_TASK_DURATION_SECONDS
  ) {
    const remaining = Math.ceil(
      MINIMUM_TASK_DURATION_SECONDS - elapsedSeconds
    );

    throw new Error(
      `Please wait ${remaining} more seconds before completing this task.`
    );
  }

  return {
    elapsedSeconds: Math.floor(elapsedSeconds)
  };
}

// ============================================================
// POINTS LEDGER DOCUMENT
// ============================================================

function createTaskRewardLedger(
  uid,
  submissionId,
  campaignId
) {
  return {
    uid,
    type: "task_reward",
    source: "automatic_task_completion",
    referenceId: submissionId,
    campaignId,
    points: TASK_REWARD_POINTS,
    currency: "POINTS",
    withdrawable: false,
    createdAt: timestampNow()
  };
}

// ============================================================
// TASK REWARD VALIDATION
// ============================================================

function validateTaskReward(user, campaign) {
  if (!isAccountActive(user)) {
    throw new Error(
      "Your account is not eligible for task rewards."
    );
  }

  if (!isCampaignActive(campaign)) {
    throw new Error(
      "This task is currently unavailable."
    );
  }

  if (
    Number(user.entertainmentPoints || 0) < 0
  ) {
    throw new Error(
      "Invalid points balance."
    );
  }
}

// ============================================================
// TASK REWARD BALANCE
// ============================================================

function calculateTaskRewardBalance(user) {
  const current = toNumber(
    user.entertainmentPoints,
    0
  );

  if (current < 0) {
    throw new Error("Invalid points balance.");
  }

  return current + TASK_REWARD_POINTS;
}

// ============================================================
// END OF PART 3/5
// ============================================================// ============================================================
// GAEL TECH API
// WORKER REPLACEMENT — PART 4/5
// AUTOMATIC TASK PROCESSING
// ============================================================

// ============================================================
// TASK LIST
// ============================================================

async function handleGetTasks(env, auth) {
  const user = await getUser(env, auth.uid);

  if (!user || !isAccountActive(user)) {
    return {
      success: false,
      error: "Your account is not active."
    };
  }

  const campaigns = await queryCollection(
    env,
    "campaigns",
    {
      pageSize: 100
    }
  );

  const availableCampaigns = campaigns.filter(
    campaign => isCampaignActive(campaign)
  );

  const daily = await checkDailyTaskLimit(
    env,
    auth.uid
  );

  const submissions = await queryCollection(
    env,
    "taskSubmissions",
    {
      pageSize: 100,
      where: {
        field: "uid",
        operator: "EQUAL",
        value: auth.uid
      }
    }
  );

  return {
    success: true,
    campaigns: availableCampaigns,
    limits: {
      dailyLimit: DAILY_TASK_LIMIT,
      approvedToday: daily.approved,
      remaining: daily.remaining,
      rewardPerTask: TASK_REWARD_POINTS,
      minimumDurationSeconds:
        MINIMUM_TASK_DURATION_SECONDS
    },
    taskSubmissions: submissions
  };
}

// ============================================================
// START TASK
// Creates a server-side task session.
// ============================================================

async function handleStartTask(env, auth, body) {
  const campaignId = cleanString(
    body?.campaignId,
    150
  );

  if (!isValidDocumentId(campaignId)) {
    return {
      success: false,
      error: "Invalid task campaign."
    };
  }

  const user = await getUser(env, auth.uid);

  if (!user || !isAccountActive(user)) {
    return {
      success: false,
      error: "Your account is not active."
    };
  }

  const campaign = await getCampaign(
    env,
    campaignId
  );

  if (!isCampaignActive(campaign)) {
    return {
      success: false,
      error: "This task is unavailable."
    };
  }

  const daily = await checkDailyTaskLimit(
    env,
    auth.uid
  );

  if (!daily.allowed) {
    return {
      success: false,
      error: "You have reached your daily task limit."
    };
  }

  const sessionId = createTaskSessionId(
    auth.uid,
    campaignId
  );

  const startedAt = timestampNow();

  const session = {
    uid: auth.uid,
    campaignId,
    status: "started",
    startedAt,
    minimumDurationSeconds:
      MINIMUM_TASK_DURATION_SECONDS,
    createdAt: startedAt
  };

  await createDocument(
    env,
    "taskSessions",
    sessionId,
    session
  );

  return {
    success: true,
    message: "Task started successfully.",
    sessionId,
    campaignId,
    startedAt,
    minimumDurationSeconds:
      MINIMUM_TASK_DURATION_SECONDS,
    rewardPoints: TASK_REWARD_POINTS
  };
}

// ============================================================
// COMPLETE TASK
// Automatically approves and rewards the task.
// ============================================================

async function handleCompleteTask(env, auth, body) {
  const sessionId = cleanString(
    body?.sessionId,
    250
  );

  if (!isValidDocumentId(sessionId)) {
    return {
      success: false,
      error: "Invalid task session."
    };
  }

  // Load session.
  const session = await getDocument(
    env,
    "taskSessions",
    sessionId
  );

  const timing = validateTaskSession(
    session,
    auth.uid
  );

  // Load account.
  const user = await getUser(
    env,
    auth.uid
  );

  if (!user) {
    return {
      success: false,
      error: "Member account not found."
    };
  }

  // Load campaign.
  const campaign = await getCampaign(
    env,
    session.campaignId
  );

  validateTaskReward(user, campaign);

  // Check daily limit.
  const daily = await checkDailyTaskLimit(
    env,
    auth.uid
  );

  if (!daily.allowed) {
    return {
      success: false,
      error: "You have reached your daily task limit."
    };
  }

  // Create unique reward reference.
  const submissionId = sessionId;

  const ledgerId =
    `task_reward_${sessionId}`;

  const completedAt = timestampNow();

  const newBalance =
    calculateTaskRewardBalance(user);

  const submission = {
    uid: auth.uid,
    campaignId: session.campaignId,
    sessionId,
    status: "approved",
    pointsAwarded: TASK_REWARD_POINTS,
    withdrawable: false,
    createdAt: session.startedAt,
    completedAt,
    approvedAt: completedAt,
    elapsedSeconds: timing.elapsedSeconds
  };

  const ledger = createTaskRewardLedger(
    auth.uid,
    submissionId,
    session.campaignId
  );

  // Firestore update masks preserve all unrelated fields.
  const userWrite = {
    update: {
      name: firestoreDocumentPath(
        "users",
        auth.uid
      ),
      fields: encodeFirestoreFields({
        entertainmentPoints: newBalance,
        updatedAt: completedAt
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
  };

  const sessionWrite = {
    update: {
      name: firestoreDocumentPath(
        "taskSessions",
        sessionId
      ),
      fields: encodeFirestoreFields({
        status: "completed",
        completedAt,
        submissionId
      })
    },
    updateMask: {
      fieldPaths: [
        "status",
        "completedAt",
        "submissionId"
      ]
    },
    currentDocument: {
      updateTime: session._updateTime
    }
  };

  const submissionWrite = createOnlyWrite(
    "taskSubmissions",
    submissionId,
    submission
  );

  const ledgerWrite = createOnlyWrite(
    "pointsLedger",
    ledgerId,
    ledger
  );

  // All four changes succeed together or none do.
  try {
    await firestoreCommit(env, [
      userWrite,
      sessionWrite,
      submissionWrite,
      ledgerWrite
    ]);
  } catch (error) {
    // A duplicate request must never award twice.
    const existingSubmission =
      await getTaskSubmission(
        env,
        submissionId
      );

    if (
      existingSubmission &&
      existingSubmission.status === "approved"
    ) {
      return {
        success: true,
        alreadyCompleted: true,
        message: "This task has already been rewarded.",
        pointsAwarded: 0
      };
    }

    throw error;
  }

  const updatedDaily =
    await checkDailyTaskLimit(
      env,
      auth.uid
    );

  return {
    success: true,
    message: "Task completed and approved automatically.",
    submissionId,
    status: "approved",
    pointsAwarded: TASK_REWARD_POINTS,
    entertainmentPoints: newBalance,
    dailyLimit: DAILY_TASK_LIMIT,
    approvedToday: updatedDaily.approved,
    remainingToday: updatedDaily.remaining,
    withdrawable: false
  };
}

// ============================================================
// TASK HISTORY
// ============================================================

async function handleTaskHistory(env, auth) {
  const submissions = await queryCollection(
    env,
    "taskSubmissions",
    {
      pageSize: 100,
      where: {
        field: "uid",
        operator: "EQUAL",
        value: auth.uid
      }
    }
  );

  submissions.sort((a, b) => {
    return String(b.completedAt || "")
      .localeCompare(
        String(a.completedAt || "")
      );
  });

  return {
    success: true,
    submissions
  };
}

// ============================================================
// END OF PART 4/5
// ============================================================// ============================================================
// GAEL TECH API
// WORKER REPLACEMENT — PART 5/5
// API ROUTER & FINAL EXPORT
// ============================================================

// ============================================================
// HEALTH CHECK
// ============================================================

function handleHealth() {
  return json({
    success: true,
    service: "GAEL TECH API",
    version: API_VERSION,
    features: [
      "firebase-authentication",
      "member-profile",
      "automatic-task-approval",
      "task-sessions",
      "daily-task-limits",
      "atomic-task-rewards",
      "points-ledger",
      "duplicate-reward-protection",
      "campaign-management"
    ]
  });
}

// ============================================================
// MEMBER PROFILE
// ============================================================

async function handleGetMember(env, auth) {
  const user = await getUser(env, auth.uid);

  if (!user) {
    return {
      success: false,
      error: "Member account not found."
    };
  }

  return {
    success: true,
    member: {
      ...user,
      uid: auth.uid,
      email: auth.email,
      emailVerified: auth.emailVerified
    }
  };
}

// ============================================================
// ROUTER
// ============================================================

async function handleApiRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  // Public health endpoint.
  if (path === "/health" && method === "GET") {
    return handleHealth();
  }

  // Authentication required for all other routes.
  let auth;

  try {
    auth = await verifyFirebaseToken(request);
  } catch (error) {
    return json({
      success: false,
      error: error.message || "Authentication failed."
    }, 401);
  }

  try {

    // --------------------------------------------------------
    // MEMBER
    // --------------------------------------------------------

    if (path === "/member" && method === "GET") {
      return json(
        await handleGetMember(env, auth)
      );
    }

    // --------------------------------------------------------
    // TASK LIST
    // --------------------------------------------------------

    if (path === "/tasks" && method === "GET") {
      return json(
        await handleGetTasks(env, auth)
      );
    }

    // --------------------------------------------------------
    // START TASK
    // --------------------------------------------------------

    if (path === "/tasks/start" && method === "POST") {
      const body = await readBody(request);

      if (!body) {
        return errorResponse(
          "Invalid request body."
        );
      }

      return json(
        await handleStartTask(env, auth, body)
      );
    }

    // --------------------------------------------------------
    // COMPLETE TASK
    // --------------------------------------------------------

    if (path === "/tasks/complete" && method === "POST") {
      const body = await readBody(request);

      if (!body) {
        return errorResponse(
          "Invalid request body."
        );
      }

      return json(
        await handleCompleteTask(env, auth, body)
      );
    }

    // --------------------------------------------------------
    // TASK HISTORY
    // --------------------------------------------------------

    if (
      path === "/tasks/history" &&
      method === "GET"
    ) {
      return json(
        await handleTaskHistory(env, auth)
      );
    }

    // --------------------------------------------------------
    // ADMIN ROUTE
    // --------------------------------------------------------

    if (path.startsWith("/admin")) {
      if (!isAdmin(auth)) {
        return errorResponse(
          "Administrator access denied.",
          403
        );
      }

      return errorResponse(
        "Admin handlers have not been connected in this replacement.",
        501
      );
    }

    // --------------------------------------------------------
    // OTHER EXISTING ROUTES
    // --------------------------------------------------------

    const existingRoutes = [
      "/withdrawals",
      "/registration-payment",
      "/payments",
      "/referrals",
      "/profile"
    ];

    if (existingRoutes.includes(path)) {
      return errorResponse(
        "This endpoint needs its existing handler reconnected.",
        501
      );
    }

    return errorResponse(
      "Endpoint not found.",
      404
    );

  } catch (error) {
    return json({
      success: false,
      error: error.message || "Internal server error."
    }, 500);
  }
}

// ============================================================
// CLOUDFLARE WORKER ENTRY POINT
// ============================================================

const worker_default = {
  async fetch(request, env) {

    const origin =
      request.headers.get("Origin") || "";

    // CORS preflight.
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders(origin)
      });
    }

    // Reject unexpected browser origins.
    if (
      origin &&
      origin !== ALLOWED_ORIGIN
    ) {
      return json({
        success: false,
        error: "Origin not allowed."
      }, 403);
    }

    try {
      const response = await handleApiRequest(
        request,
        env
      );

      // Apply CORS headers to every response.
      const headers = new Headers(
        response.headers
      );

      Object.entries(corsHeaders(origin)).forEach(
        ([key, value]) => {
          headers.set(key, value);
        }
      );

      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers
      });

    } catch (error) {
      return json({
        success: false,
        error: error.message ||
          "Unexpected server error."
      }, 500, origin);
    }
  }
};

export default worker_default;

// ============================================================
// END OF GAEL TECH WORKER — PART 5/5
// ============================================================
