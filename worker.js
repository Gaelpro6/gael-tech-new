// ============================================================
// GAEL TECH API — VERSION 6.2
// INTEGRATED WORKER REPLACEMENT
// PART 1/5 — FOUNDATION
// ============================================================

// ------------------------------------------------------------
// PROJECT CONFIGURATION
// ------------------------------------------------------------

const PROJECT_ID = "gael-tech";

const API_VERSION = "6.2";

const ADMIN_EMAIL = "gaelmpango080@gmail.com";

const ALLOWED_ORIGIN =
  "https://gaelpro1.github.io";

const FIREBASE_AUTH_ISSUER =
  `https://securetoken.google.com/${PROJECT_ID}`;

const FIRESTORE_BASE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

const GOOGLE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

// ------------------------------------------------------------
// BUSINESS RULES
// ------------------------------------------------------------

const REGISTRATION_FEE = 5000;

const TASK_REWARD_POINTS = 50;

const DAILY_TASK_LIMIT = 3;

const MINIMUM_TASK_DURATION_SECONDS = 60;

const MINIMUM_WITHDRAWAL = 10000;

// Referral commissions
const REFERRAL_LEVEL_1 = 1500;
const REFERRAL_LEVEL_2 = 750;
const REFERRAL_LEVEL_3 = 300;

// ------------------------------------------------------------
// CORS
// ------------------------------------------------------------

function corsHeaders(origin = ALLOWED_ORIGIN) {
  return {
    "Access-Control-Allow-Origin":
      origin === ALLOWED_ORIGIN
        ? origin
        : ALLOWED_ORIGIN,

    "Access-Control-Allow-Methods":
      "GET, POST, PATCH, DELETE, OPTIONS",

    "Access-Control-Allow-Headers":
      "Content-Type, Authorization",

    "Access-Control-Max-Age": "86400",

    "Vary": "Origin"
  };
}

// ------------------------------------------------------------
// JSON RESPONSE
// ------------------------------------------------------------

function json(data, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        ...corsHeaders(origin),
        "Content-Type":
          "application/json; charset=utf-8",
        "Cache-Control": "no-store"
      }
    }
  );
}

// ------------------------------------------------------------
// ERROR RESPONSE
// ------------------------------------------------------------

function jsonError(message, status = 400) {
  return json({
    success: false,
    error: message
  }, status);
}

// ------------------------------------------------------------
// REQUEST BODY
// ------------------------------------------------------------

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// ------------------------------------------------------------
// GENERAL HELPERS
// ------------------------------------------------------------

function cleanString(value, maxLength = 500) {
  return String(value ?? "")
    .trim()
    .slice(0, maxLength);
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

function createId() {
  return crypto.randomUUID();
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

// ------------------------------------------------------------
// BASE64URL ENCODING
// ------------------------------------------------------------

function base64UrlEncode(input) {
  const bytes =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : input;

  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

// ------------------------------------------------------------
// FIREBASE SERVICE ACCOUNT
// CLOUDFLARE SECRET:
// FIREBASE_SERVICE_ACCOUNT
// ------------------------------------------------------------

function getServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error(
      "FIREBASE_SERVICE_ACCOUNT secret is missing."
    );
  }

  let account;

  try {
    account = JSON.parse(
      env.FIREBASE_SERVICE_ACCOUNT
    );
  } catch {
    throw new Error(
      "Firebase service account JSON is invalid."
    );
  }

  if (
    !account.client_email ||
    !account.private_key ||
    account.project_id !== PROJECT_ID
  ) {
    throw new Error(
      "Firebase service account configuration is invalid."
    );
  }

  return account;
}

// ------------------------------------------------------------
// GOOGLE SERVICE ACCOUNT TOKEN CACHE
// ------------------------------------------------------------

let cachedGoogleToken = null;

let cachedGoogleTokenExpiry = 0;

// ------------------------------------------------------------
// CREATE GOOGLE ACCESS TOKEN
// ------------------------------------------------------------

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

    aud: GOOGLE_TOKEN_URL,

    iat: now,

    exp: now + 3600
  };

  const unsignedToken =
    base64UrlEncode(JSON.stringify(header)) +
    "." +
    base64UrlEncode(JSON.stringify(claim));

  const privateKey = account.private_key
    .replace(
      /-----BEGIN PRIVATE KEY-----/g,
      ""
    )
    .replace(
      /-----END PRIVATE KEY-----/g,
      ""
    )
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
    base64UrlEncode(
      new Uint8Array(signature)
    );

  const response = await fetch(
    GOOGLE_TOKEN_URL,
    {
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
    }
  );

  const result = await response.json();

  if (
    !response.ok ||
    !result.access_token
  ) {
    throw new Error(
      "Unable to obtain Google access token."
    );
  }

  cachedGoogleToken = result.access_token;

  cachedGoogleTokenExpiry =
    now + Number(result.expires_in || 3600);

  return cachedGoogleToken;
}

// ------------------------------------------------------------
// FIRESTORE REQUEST ENGINE
// ------------------------------------------------------------

async function firestoreRequest(
  env,
  path,
  options = {}
) {
  const token =
    await createServiceAccountToken(env);

  const response = await fetch(
    `${FIRESTORE_BASE}/${path}`,
    {
      ...options,

      headers: {
        Authorization: `Bearer ${token}`,

        "Content-Type": "application/json",

        ...(options.headers || {})
      }
    }
  );

  const responseText =
    await response.text();

  let result = {};

  try {
    result = responseText
      ? JSON.parse(responseText)
      : {};
  } catch {
    result = {};
  }

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      `Firestore request failed: ${response.status}`
    );
  }

  return result;
}

// ------------------------------------------------------------
// FIRESTORE VALUE DECODER
// ------------------------------------------------------------

function decodeFirestoreValue(value) {
  if (!value) return null;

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
    result[key] =
      decodeFirestoreValue(value);
  }

  return result;
}

// ------------------------------------------------------------
// FIRESTORE VALUE ENCODER
// ------------------------------------------------------------

function encodeFirestoreValue(value) {
  if (
    value === null ||
    value === undefined
  ) {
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
    return Number.isInteger(value)
      ? {
          integerValue: String(value)
        }
      : {
          doubleValue: value
        };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(
          encodeFirestoreValue
        )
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
      fields[key] =
        encodeFirestoreValue(value);
    }
  }

  return fields;
}

// ------------------------------------------------------------
// FIRESTORE DOCUMENT PATH
// ------------------------------------------------------------

function firestoreDocumentPath(
  collection,
  documentId
) {
  if (!isValidDocumentId(documentId)) {
    throw new Error(
      "Invalid Firestore document ID."
    );
  }

  return (
    `projects/${PROJECT_ID}` +
    `/databases/(default)/documents/` +
    `${collection}/${documentId}`
  );
}

// ------------------------------------------------------------
// GET FIRESTORE DOCUMENT
// ------------------------------------------------------------

async function getDocument(
  env,
  collection,
  documentId
) {
  try {
    const result = await firestoreRequest(
      env,
      `${collection}/${encodeURIComponent(documentId)}`
    );

    return {
      id: documentId,

      ...decodeFirestoreFields(
        result.fields || {}
      ),

      _updateTime:
        result.updateTime || null,

      _createTime:
        result.createTime || null
    };

  } catch (error) {
    if (
      String(error.message).includes("NOT_FOUND") ||
      String(error.message).toLowerCase().includes("not found")
    ) {
      return null;
    }

    throw error;
  }
}

// ------------------------------------------------------------
// END OF PART 1/5
// ------------------------------------------------------------// ============================================================
// GAEL TECH API — VERSION 6.2
// PART 2/5 — AUTHENTICATION & DATABASE OPERATIONS
// ============================================================

// ------------------------------------------------------------
// FIREBASE ID TOKEN VERIFICATION
// ------------------------------------------------------------

async function verifyFirebaseToken(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    throw new Error("Authentication required.");
  }

  const idToken = authorization.slice(7).trim();

  if (!idToken) {
    throw new Error("Firebase ID token is missing.");
  }

  const response = await fetch(
    "https://oauth2.googleapis.com/tokeninfo?id_token=" +
    encodeURIComponent(idToken)
  );

  if (!response.ok) {
    throw new Error("Invalid or expired Firebase token.");
  }

  const claims = await response.json();

  if (
    claims.aud !== PROJECT_ID ||
    claims.iss !== FIREBASE_AUTH_ISSUER ||
    !claims.sub ||
    !claims.user_id ||
    claims.sub !== claims.user_id
  ) {
    throw new Error("Invalid Firebase authentication.");
  }

  if (
    Number(claims.exp || 0) <=
    Math.floor(Date.now() / 1000)
  ) {
    throw new Error("Firebase token has expired.");
  }

  return {
    uid: claims.sub,
    email: String(claims.email || "").toLowerCase(),
    emailVerified:
      claims.email_verified === true ||
      claims.email_verified === "true",
    name: claims.name || ""
  };
}

// ------------------------------------------------------------
// ADMIN AUTHORIZATION
// ------------------------------------------------------------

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

// ------------------------------------------------------------
// FIRESTORE CREATE DOCUMENT
// ------------------------------------------------------------

async function createDocument(
  env,
  collection,
  documentId,
  data
) {
  if (!isValidDocumentId(documentId)) {
    throw new Error("Invalid document ID.");
  }

  const token =
    await createServiceAccountToken(env);

  const response = await fetch(
    `${FIRESTORE_BASE}/${collection}?documentId=${encodeURIComponent(documentId)}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: encodeFirestoreFields(data)
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Unable to create Firestore document."
    );
  }

  return result;
}

// ------------------------------------------------------------
// FIRESTORE UPDATE DOCUMENT
// ------------------------------------------------------------

async function updateDocument(
  env,
  collection,
  documentId,
  data
) {
  if (!isValidDocumentId(documentId)) {
    throw new Error("Invalid document ID.");
  }

  const token =
    await createServiceAccountToken(env);

  const fieldPaths = Object.keys(data)
    .filter(key => data[key] !== undefined);

  if (fieldPaths.length === 0) {
    throw new Error("No fields supplied for update.");
  }

  const query = fieldPaths
    .map(key =>
      `updateMask.fieldPaths=${encodeURIComponent(key)}`
    )
    .join("&");

  const response = await fetch(
    `${FIRESTORE_BASE}/${collection}/${encodeURIComponent(documentId)}?${query}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: encodeFirestoreFields(data)
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Unable to update Firestore document."
    );
  }

  return result;
}

// ------------------------------------------------------------
// FIRESTORE DELETE DOCUMENT
// ------------------------------------------------------------

async function deleteDocument(
  env,
  collection,
  documentId
) {
  const token =
    await createServiceAccountToken(env);

  const response = await fetch(
    `${FIRESTORE_BASE}/${collection}/${encodeURIComponent(documentId)}`,
    {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${token}`
      }
    }
  );

  if (!response.ok && response.status !== 404) {
    const result = await response.json();

    throw new Error(
      result.error?.message ||
      "Unable to delete Firestore document."
    );
  }

  return true;
}

// ------------------------------------------------------------
// FIRESTORE COLLECTION QUERY
// ------------------------------------------------------------

async function queryCollection(
  env,
  collection,
  options = {}
) {
  const token =
    await createServiceAccountToken(env);

  const pageSize = Math.min(
    Math.max(
      Number(options.pageSize || 100),
      1
    ),
    500
  );

  const structuredQuery = {
    from: [
      {
        collectionId: collection
      }
    ],
    limit: pageSize
  };

  if (options.where) {
    structuredQuery.where = {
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

  if (options.orderBy) {
    structuredQuery.orderBy = [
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

  const response = await fetch(
    `${FIRESTORE_BASE}:runQuery`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        structuredQuery
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Firestore collection query failed."
    );
  }

  return (Array.isArray(result) ? result : [])
    .filter(item => item.document)
    .map(item => {
      const document = item.document;

      const id =
        document.name.split("/").pop();

      return {
        id,
        ...decodeFirestoreFields(
          document.fields || {}
        ),
        _updateTime:
          document.updateTime || null,
        _createTime:
          document.createTime || null
      };
    });
}

// ------------------------------------------------------------
// FIRESTORE ATOMIC COMMIT
// ------------------------------------------------------------

async function firestoreCommit(env, writes) {
  if (
    !Array.isArray(writes) ||
    writes.length === 0
  ) {
    throw new Error("No atomic operations supplied.");
  }

  const token =
    await createServiceAccountToken(env);

  const response = await fetch(
    `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:commit`,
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

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Firestore atomic transaction failed."
    );
  }

  return result;
}

// ------------------------------------------------------------
// CREATE-ONLY WRITE
// Prevents overwriting an existing reward or record.
// ------------------------------------------------------------

function createOnlyWrite(
  collection,
  documentId,
  data
) {
  return {
    update: {
      name: firestoreDocumentPath(
        collection,
        documentId
      ),
      fields: encodeFirestoreFields(data)
    },
    currentDocument: {
      exists: false
    }
  };
}

// ------------------------------------------------------------
// VERSION-CHECKED UPDATE
// ------------------------------------------------------------

function updateWithVersion(
  collection,
  documentId,
  data,
  updateTime
) {
  if (!updateTime) {
    throw new Error("Firestore update version is missing.");
  }

  return {
    update: {
      name: firestoreDocumentPath(
        collection,
        documentId
      ),
      fields: encodeFirestoreFields(data)
    },
    updateMask: {
      fieldPaths: Object.keys(data)
        .filter(key => data[key] !== undefined)
    },
    currentDocument: {
      updateTime
    }
  };
}

// ------------------------------------------------------------
// COMMON COLLECTION ACCESS
// ------------------------------------------------------------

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

// ------------------------------------------------------------
// END OF PART 2/5
// ------------------------------------------------------------// ============================================================
// GAEL TECH API — VERSION 6.2
// PART 3/5 — BUSINESS LOGIC & SECURITY
// ============================================================

// ------------------------------------------------------------
// DATE HELPERS
// ------------------------------------------------------------

function getUTCDateKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function getUTCMidnight(date = new Date()) {
  const result = new Date(date);
  result.setUTCHours(0, 0, 0, 0);
  return result;
}

function getNextUTCMidnight(date = new Date()) {
  const result = getUTCMidnight(date);
  result.setUTCDate(result.getUTCDate() + 1);
  return result;
}

// ------------------------------------------------------------
// ACCOUNT STATUS VALIDATION
// ------------------------------------------------------------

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
    ["suspended", "blocked", "disabled"].includes(status)
  ) {
    return false;
  }

  return (
    paymentStatus === "approved" &&
    registrationStatus === "approved"
  );
}

// ------------------------------------------------------------
// CAMPAIGN VALIDATION
// ------------------------------------------------------------

function isCampaignActive(campaign) {
  if (!campaign) return false;

  if (campaign.active === false) return false;

  const status = String(
    campaign.status || "active"
  ).toLowerCase();

  return ![
    "inactive",
    "paused",
    "disabled",
    "completed"
  ].includes(status);
}

// ------------------------------------------------------------
// TASK CONFIGURATION
// ------------------------------------------------------------

function getTaskMinimumDuration(campaign) {
  const configured = Number(
    campaign?.minimumDurationSeconds
  );

  if (
    Number.isFinite(configured) &&
    configured >= MINIMUM_TASK_DURATION_SECONDS &&
    configured <= 3600
  ) {
    return configured;
  }

  return MINIMUM_TASK_DURATION_SECONDS;
}

// ------------------------------------------------------------
// TASK SESSION ID
// ------------------------------------------------------------

function createTaskSessionId(uid, campaignId) {
  return `${uid}_${campaignId}_${createId()}`;
}

// ------------------------------------------------------------
// TASK SESSION VALIDATION
// ------------------------------------------------------------

function validateTaskSession(
  session,
  uid,
  campaign
) {
  if (!session) {
    throw new Error("Task session not found.");
  }

  if (session.uid !== uid) {
    throw new Error("Task session ownership mismatch.");
  }

  if (session.status !== "started") {
    throw new Error("This task session is no longer active.");
  }

  const startedAt = Date.parse(session.startedAt);

  if (!Number.isFinite(startedAt)) {
    throw new Error("Invalid task start time.");
  }

  const minimumSeconds =
    Number(session.minimumDurationSeconds) ||
    getTaskMinimumDuration(campaign);

  const elapsedSeconds =
    (Date.now() - startedAt) / 1000;

  if (elapsedSeconds < minimumSeconds) {
    const remaining = Math.ceil(
      minimumSeconds - elapsedSeconds
    );

    throw new Error(
      `Please wait ${remaining} more seconds.`
    );
  }

  return {
    elapsedSeconds: Math.floor(elapsedSeconds),
    minimumDurationSeconds: minimumSeconds
  };
}

// ------------------------------------------------------------
// DAILY APPROVED TASK COUNT
// ------------------------------------------------------------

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

  return submissions.filter(item => {
    if (item.status !== "approved") {
      return false;
    }

    const approvedAt =
      item.approvedAt ||
      item.completedAt ||
      "";

    return (
      String(approvedAt).slice(0, 10) === today
    );
  }).length;
}

// ------------------------------------------------------------
// DAILY TASK LIMIT
// ------------------------------------------------------------

async function getDailyTaskStatus(env, uid) {
  const approved = await getApprovedTasksToday(
    env,
    uid
  );

  return {
    approvedToday: approved,
    dailyLimit: DAILY_TASK_LIMIT,
    remaining: Math.max(
      0,
      DAILY_TASK_LIMIT - approved
    ),
    allowed: approved < DAILY_TASK_LIMIT
  };
}

// ------------------------------------------------------------
// TASK REWARD BALANCE
// ------------------------------------------------------------

function calculateTaskRewardBalance(user) {
  const current = toNumber(
    user.entertainmentPoints,
    0
  );

  if (current < 0) {
    throw new Error("Invalid entertainment points balance.");
  }

  return current + TASK_REWARD_POINTS;
}

// ------------------------------------------------------------
// TASK REWARD LEDGER
// ------------------------------------------------------------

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

// ------------------------------------------------------------
// TASK REWARD VALIDATION
// ------------------------------------------------------------

function validateTaskReward(user, campaign) {
  if (!isAccountActive(user)) {
    throw new Error(
      "Your account is not eligible for task rewards."
    );
  }

  if (!isCampaignActive(campaign)) {
    throw new Error("This campaign is unavailable.");
  }

  const points = toNumber(
    user.entertainmentPoints,
    0
  );

  if (points < 0) {
    throw new Error("Invalid points balance.");
  }
}

// ------------------------------------------------------------
// REFERRAL COMMISSION CONFIGURATION
// ------------------------------------------------------------

const REFERRAL_COMMISSIONS = {
  1: REFERRAL_LEVEL_1,
  2: REFERRAL_LEVEL_2,
  3: REFERRAL_LEVEL_3
};

// ------------------------------------------------------------
// REFERRAL CODE GENERATOR
// ------------------------------------------------------------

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

// ------------------------------------------------------------
// REFERRAL COMMISSION RECORD
// ------------------------------------------------------------

function createReferralCommissionRecord({
  beneficiaryUid,
  referredUid,
  level,
  amount
}) {
  return {
    beneficiaryUid,
    referredUid,
    level,
    amount,
    currency: "FC",
    status: "credited",
    creditedAt: timestampNow(),
    source: "referral_activation",
    withdrawable: true
  };
}

// ------------------------------------------------------------
// REFERRAL COMMISSION AMOUNT
// ------------------------------------------------------------

function getReferralCommission(level) {
  return REFERRAL_COMMISSIONS[level] || 0;
}

// ------------------------------------------------------------
// FINANCIAL VALIDATION
// ------------------------------------------------------------

function validateWithdrawalAmount(amount) {
  const value = Number(amount);

  if (!Number.isFinite(value)) {
    throw new Error("Invalid withdrawal amount.");
  }

  if (value < MINIMUM_WITHDRAWAL) {
    throw new Error(
      `Minimum withdrawal is ${MINIMUM_WITHDRAWAL} FC.`
    );
  }

  return value;
}

// ------------------------------------------------------------
// REGISTRATION PAYMENT VALIDATION
// ------------------------------------------------------------

function validateRegistrationPayment(data) {
  const amount = Number(data?.amount);

  if (amount !== REGISTRATION_FEE) {
    throw new Error(
      `Registration fee must be ${REGISTRATION_FEE} FC.`
    );
  }

  const methods = [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ];

  const method = cleanString(
    data?.method,
    50
  );

  if (!methods.includes(method)) {
    throw new Error("Invalid payment method.");
  }

  return {
    amount,
    method,
    reference: cleanString(
      data?.reference,
      150
    )
  };
}

// ------------------------------------------------------------
// END OF PART 3/5
// ------------------------------------------------------------// ======================================================
// PART 4/5 — MEMBER, TASKS, AUTOMATIC APPROVAL
// ======================================================

// ------------------------------------------------------
// GENERAL RESPONSE HELPERS
// ------------------------------------------------------

function successResponse(data = {}, status = 200) {
  return json({
    success: true,
    ...data
  }, status);
}

function errorResponse(message, status = 400, code = "ERROR") {
  return json({
    success: false,
    error: message,
    code
  }, status);
}

function getRequestBody(request) {
  return request.json().catch(() => ({}));
}

function getBearerToken(request) {
  const header = request.headers.get("Authorization") || "";
  return header.startsWith("Bearer ")
    ? header.substring(7).trim()
    : "";
}

function getString(value, maxLength = 500) {
  return typeof value === "string"
    ? value.trim().slice(0, maxLength)
    : "";
}

// ------------------------------------------------------
// MEMBER PROFILE
// ------------------------------------------------------

async function handleMember(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user) {
    return errorResponse("Member account not found.", 404);
  }

  const active = isAccountActive(user);

  return successResponse({
    member: {
      uid: auth.uid,
      fullName: user.fullName || user.name || "",
      name: user.name || user.fullName || "",
      email: user.email || auth.email || "",
      phone: user.phone || "",
      referralCode: user.referralCode || "",
      role: user.role || "member",
      status: user.status || "pending",
      registrationStatus: user.registrationStatus || "pending",
      paymentStatus: user.paymentStatus || "pending",
      accountActive: active,
      cashBalance: Number(user.cashBalance || 0),
      referralBalance: Number(user.referralBalance || 0),
      entertainmentPoints: Number(user.entertainmentPoints || 0),
      createdAt: user.createdAt || null
    }
  });
}

// ------------------------------------------------------
// AVAILABLE CAMPAIGNS / TASKS
// ------------------------------------------------------

async function handleGetTasks(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user || !isAccountActive(user)) {
    return errorResponse("Your account is not active.", 403);
  }

  const result = await queryCollection("campaigns", {
    pageSize: 100
  });

  const campaigns = (result.documents || [])
    .map(document => ({
      id: document.id,
      ...document.data
    }))
    .filter(campaign => isCampaignActive(campaign))
    .map(campaign => ({
      id: campaign.id,
      title: campaign.title || "Available task",
      description: campaign.description || "",
      category: campaign.category || "daily",
      reward: 50,
      durationSeconds: getTaskMinimumDuration(campaign),
      status: "available",
      url: campaign.url || "",
      dailyLimit: 3
    }));

  const dailyStatus = await getDailyTaskStatus(auth.uid);

  return successResponse({
    tasks: campaigns,
    daily: dailyStatus,
    rewardPerTask: 50,
    dailyLimit: 3
  });
}

// ------------------------------------------------------
// START TASK SESSION
// ------------------------------------------------------

async function handleStartTask(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user || !isAccountActive(user)) {
    return errorResponse("Your account is not active.", 403);
  }

  const body = await getRequestBody(request);
  const campaignId = getString(body.campaignId, 150);

  if (!campaignId) {
    return errorResponse("Campaign ID is required.");
  }

  const campaign = await getCampaign(campaignId);

  if (!campaign || !isCampaignActive(campaign)) {
    return errorResponse("This task is no longer available.", 404);
  }

  const dailyStatus = await getDailyTaskStatus(auth.uid);

  if (dailyStatus.approved >= 3) {
    return errorResponse(
      "You have reached your daily limit of 3 approved tasks.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const sessionId = createTaskSessionId();
  const now = new Date();
  const minimumDuration = getTaskMinimumDuration(campaign);

  const session = {
    uid: auth.uid,
    campaignId,
    status: "started",
    startedAt: now.toISOString(),
    minimumDurationSeconds: minimumDuration,
    dateKey: getUTCDateKey(now),
    createdAt: now.toISOString(),
    updatedAt: now.toISOString()
  };

  await createOnlyWrite("taskSessions", sessionId, session);

  return successResponse({
    sessionId,
    campaignId,
    startedAt: session.startedAt,
    minimumDurationSeconds: minimumDuration,
    reward: 50,
    message: "Task started. Complete the required activity before submitting."
  }, 201);
}

// ------------------------------------------------------
// COMPLETE TASK — AUTOMATIC APPROVAL
// ------------------------------------------------------

async function handleCompleteTask(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const body = await getRequestBody(request);

  const sessionId = getString(body.sessionId, 150);

  if (!sessionId) {
    return errorResponse("Task session ID is required.");
  }

  const session = await getTaskSubmission(sessionId);

  if (!session) {
    return errorResponse("Task session not found.", 404);
  }

  if (session.uid !== auth.uid) {
    return errorResponse("You cannot complete another member's task.", 403);
  }

  // A completed session must never receive another reward.
  if (session.status === "approved" || session.status === "completed") {
    return successResponse({
      alreadyCompleted: true,
      reward: 0,
      message: "This task has already been completed."
    });
  }

  if (session.status !== "started") {
    return errorResponse("This task session is not valid.", 409);
  }

  const user = await getUser(auth.uid);

  if (!user || !isAccountActive(user)) {
    return errorResponse("Your account is not active.", 403);
  }

  const campaign = await getCampaign(session.campaignId);

  if (!campaign || !isCampaignActive(campaign)) {
    return errorResponse("This campaign is no longer active.", 403);
  }

  const startedAt = new Date(session.startedAt).getTime();
  const now = Date.now();

  if (!Number.isFinite(startedAt)) {
    return errorResponse("Invalid task start time.", 400);
  }

  const requiredSeconds = getTaskMinimumDuration(campaign);
  const elapsedSeconds = Math.floor((now - startedAt) / 1000);

  if (elapsedSeconds < requiredSeconds) {
    return errorResponse(
      `Please wait ${requiredSeconds - elapsedSeconds} more seconds.`,
      429,
      "TASK_NOT_FINISHED"
    );
  }

  const dailyStatus = await getDailyTaskStatus(auth.uid);

  if (dailyStatus.approved >= 3) {
    return errorResponse(
      "You have reached your daily limit of 3 approved tasks.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const reward = 50;
  const nowISO = new Date().toISOString();

  // Prepare the updated member balance.
  const currentPoints = Number(user.entertainmentPoints || 0);

  const updatedUser = {
    entertainmentPoints: currentPoints + reward,
    updatedAt: nowISO
  };

  // The ledger ID is deterministic to prevent duplicate rewards.
  const ledgerId = `task_${sessionId}`;

  const ledger = createTaskRewardLedger(
    auth.uid,
    session.campaignId,
    sessionId,
    reward
  );

  // Record the approval and completion time.
  const updatedSession = {
    status: "approved",
    approved: true,
    reward,
    approvedAt: nowISO,
    completedAt: nowISO,
    updatedAt: nowISO
  };

  /*
   * IMPORTANT:
   * These writes must be committed atomically.
   *
   * The user document update must use its Firestore
   * updateTime precondition. The task session update
   * must also use its updateTime precondition.
   *
   * The ledger and session reward must be create-only
   * or version-checked to prevent duplicate rewards.
   *
   * If another completion request wins the race,
   * this request must fail without awarding points.
   */

  try {
    await commitAutomaticTaskReward({
      uid: auth.uid,
      user,
      session,
      updatedUser,
      updatedSession,
      ledgerId,
      ledger
    });
  } catch (error) {
    return errorResponse(
      "The task could not be completed. Refresh your account and try again.",
      409,
      "TASK_COMPLETION_CONFLICT"
    );
  }

  return successResponse({
    approved: true,
    reward,
    pointsBalance: currentPoints + reward,
    message: "Task approved automatically. 50 entertainment points have been credited."
  });
}

// ------------------------------------------------------
// DAILY TASK STATUS
// ------------------------------------------------------

async function handleTaskDailyStatus(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user || !isAccountActive(user)) {
    return errorResponse("Your account is not active.", 403);
  }

  const daily = await getDailyTaskStatus(auth.uid);

  return successResponse({
    daily,
    rewardPerTask: 50,
    dailyLimit: 3,
    remaining: Math.max(0, 3 - daily.approved)
  });
}

// ------------------------------------------------------
// SUBMIT LEGACY TASK REQUEST
// ------------------------------------------------------

async function handleSubmitTask(request) {
  return errorResponse(
    "Manual task submissions are disabled. Use the automatic task start and completion system.",
    410,
    "LEGACY_TASK_SUBMISSION_DISABLED"
  );
}// ======================================================
// PART 5/5 — ATOMIC REWARDS, PAYMENTS, WITHDRAWALS,
// ADMIN ROUTES AND MAIN WORKER ROUTER
// ======================================================

// ------------------------------------------------------
// ATOMIC TASK REWARD COMMIT
// ------------------------------------------------------

async function commitAutomaticTaskReward(options) {
  const {
    uid,
    user,
    session,
    updatedUser,
    updatedSession,
    ledgerId,
    ledger
  } = options;

  if (!user._updateTime || !session._updateTime) {
    throw new Error("Missing Firestore update-time precondition.");
  }

  const userPath = firestoreDocumentPath("users", uid);
  const sessionPath = firestoreDocumentPath(
    "taskSessions",
    session.id || session.sessionId
  );
  const ledgerPath = firestoreDocumentPath("pointsLedger", ledgerId);

  const writes = [
    {
      update: {
        name: userPath,
        fields: encodeFirestoreFields({
          entertainmentPoints: updatedUser.entertainmentPoints,
          updatedAt: updatedUser.updatedAt
        })
      },
      updateMask: {
        fieldPaths: ["entertainmentPoints", "updatedAt"]
      },
      currentDocument: {
        updateTime: user._updateTime
      }
    },
    {
      update: {
        name: sessionPath,
        fields: encodeFirestoreFields(updatedSession)
      },
      updateMask: {
        fieldPaths: [
          "status",
          "approved",
          "reward",
          "approvedAt",
          "completedAt",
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
        fields: encodeFirestoreFields(ledger)
      },
      currentDocument: {
        exists: false
      }
    }
  ];

  await firestoreCommit(writes);
}

// ------------------------------------------------------
// REGISTRATION PAYMENT SUBMISSION
// ------------------------------------------------------

async function handleRegistrationPayment(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user) {
    return errorResponse("Member account not found.", 404);
  }

  const body = await getRequestBody(request);

  const method = getString(body.method, 50);
  const transactionReference = getString(
    body.transactionReference || body.reference,
    100
  );

  const validation = validateRegistrationPayment({
    amount: Number(body.amount),
    method
  });

  if (!validation.valid) {
    return errorResponse(
      validation.message || "Invalid registration payment."
    );
  }

  if (!transactionReference) {
    return errorResponse("Payment transaction reference is required.");
  }

  const paymentId = crypto.randomUUID();
  const now = new Date().toISOString();

  const payment = {
    uid: auth.uid,
    amount: 5000,
    currency: "FC",
    method,
    transactionReference,
    status: "pending",
    createdAt: now,
    updatedAt: now
  };

  await createOnlyWrite(
    "registrationPayments",
    paymentId,
    payment
  );

  return successResponse({
    paymentId,
    status: "pending",
    message: "Your registration payment has been submitted for administrator review."
  }, 201);
}

// ------------------------------------------------------
// WITHDRAWAL REQUEST
// ------------------------------------------------------

async function handleCreateWithdrawal(request) {
  const token = getBearerToken(request);

  if (!token) {
    return errorResponse("Authentication required.", 401);
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return errorResponse("Invalid authentication token.", 401);
  }

  const user = await getUser(auth.uid);

  if (!user || !isAccountActive(user)) {
    return errorResponse("Your account is not active.", 403);
  }

  const body = await getRequestBody(request);
  const amount = Number(body.amount);
  const method = getString(body.method, 50);
  const accountNumber = getString(body.accountNumber, 100);
  const accountName = getString(body.accountName, 100);

  const validation = validateWithdrawalAmount(amount);

  if (!validation.valid) {
    return errorResponse(
      validation.message || "Invalid withdrawal amount."
    );
  }

  if (!method || !accountNumber || !accountName) {
    return errorResponse("Complete all withdrawal details.");
  }

  const availableBalance = Number(user.referralBalance || 0);

  if (amount > availableBalance) {
    return errorResponse("Insufficient referral balance.", 400);
  }

  const withdrawalId = crypto.randomUUID();
  const now = new Date().toISOString();

  const withdrawal = {
    uid: auth.uid,
    amount,
    currency: "FC",
    method,
    accountNumber,
    accountName,
    status: "pending",
    createdAt: now,
    updatedAt: now
  };

  /*
   * This request creates a pending withdrawal only.
   * It does not transfer money automatically.
   *
   * Balance reservation and withdrawal creation
   * should be made atomic before production use.
   */

  await createOnlyWrite(
    "withdrawals",
    withdrawalId,
    withdrawal
  );

  return successResponse({
    withdrawalId,
    status: "pending",
    message: "Your withdrawal request has been submitted for review."
  }, 201);
}

// ------------------------------------------------------
// ADMIN AUTHORIZATION
// ------------------------------------------------------

async function getAuthorizedAdmin(request) {
  const token = getBearerToken(request);

  if (!token) {
    return null;
  }

  const auth = await verifyFirebaseToken(token);

  if (!auth || !auth.uid) {
    return null;
  }

  const user = await getUser(auth.uid);

  const email = String(auth.email || "").toLowerCase();

  const isAuthorized =
    email === ADMIN_EMAIL.toLowerCase() ||
    user?.role === "admin";

  if (!isAuthorized) {
    return null;
  }

  return {
    auth,
    user
  };
}

// ------------------------------------------------------
// ADMIN OVERVIEW
// ------------------------------------------------------

async function handleAdminOverview(request) {
  const admin = await getAuthorizedAdmin(request);

  if (!admin) {
    return errorResponse("Administrator access denied.", 403);
  }

  const [
    usersResult,
    withdrawalsResult,
    paymentsResult,
    referralsResult
  ] = await Promise.all([
    queryCollection("users", { pageSize: 500 }),
    queryCollection("withdrawals", { pageSize: 500 }),
    queryCollection("registrationPayments", { pageSize: 500 }),
    queryCollection("referrals", { pageSize: 500 })
  ]);

  const users = (usersResult.documents || []).map(item => item.data);
  const withdrawals = (withdrawalsResult.documents || []).map(item => item.data);
  const payments = (paymentsResult.documents || []).map(item => item.data);

  return successResponse({
    overview: {
      totalUsers: users.length,
      activeUsers: users.filter(isAccountActive).length,
      suspendedUsers: users.filter(
        user => user.status === "suspended" || user.status === "blocked"
      ).length,
      totalReferrals: (referralsResult.documents || []).length,
      totalWithdrawals: withdrawals.length,
      pendingWithdrawals: withdrawals.filter(
        item => item.status === "pending"
      ).length,
      pendingRegistrationPayments: payments.filter(
        item => item.status === "pending"
      ).length
    }
  });
}

// ------------------------------------------------------
// ADMIN LIST COLLECTION
// ------------------------------------------------------

async function handleAdminList(request, collection) {
  const admin = await getAuthorizedAdmin(request);

  if (!admin) {
    return errorResponse("Administrator access denied.", 403);
  }

  const result = await queryCollection(collection, {
    pageSize: 500
  });

  return successResponse({
    items: (result.documents || []).map(item => ({
      id: item.id,
      ...item.data
    }))
  });
}

// ------------------------------------------------------
// ADMIN WITHDRAWAL DECISION
// ------------------------------------------------------

async function handleAdminWithdrawalDecision(request, withdrawalId) {
  const admin = await getAuthorizedAdmin(request);

  if (!admin) {
    return errorResponse("Administrator access denied.", 403);
  }

  const body = await getRequestBody(request);
  const decision = getString(body.decision, 20).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Decision must be approved or rejected.");
  }

  const withdrawal = await getDocument("withdrawals", withdrawalId);

  if (!withdrawal) {
    return errorResponse("Withdrawal not found.", 404);
  }

  if (withdrawal.status !== "pending") {
    return errorResponse("This withdrawal has already been processed.", 409);
  }

  await updateDocument("withdrawals", withdrawalId, {
    status: decision,
    reviewedAt: new Date().toISOString(),
    reviewedBy: admin.auth.uid,
    updatedAt: new Date().toISOString()
  });

  return successResponse({
    status: decision,
    message: `Withdrawal ${decision}.`
  });
}

// ------------------------------------------------------
// ADMIN REGISTRATION PAYMENT DECISION
// ------------------------------------------------------

async function handleAdminPaymentDecision(request, paymentId) {
  const admin = await getAuthorizedAdmin(request);

  if (!admin) {
    return errorResponse("Administrator access denied.", 403);
  }

  const body = await getRequestBody(request);
  const decision = getString(body.decision, 20).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Decision must be approved or rejected.");
  }

  const payment = await getDocument(
    "registrationPayments",
    paymentId
  );

  if (!payment) {
    return errorResponse("Registration payment not found.", 404);
  }

  if (payment.status !== "pending") {
    return errorResponse("This payment has already been processed.", 409);
  }

  const now = new Date().toISOString();

  await updateDocument(
    "registrationPayments",
    paymentId,
    {
      status: decision,
      reviewedAt: now,
      reviewedBy: admin.auth.uid,
      updatedAt: now
    }
  );

  if (decision === "approved") {
    await updateDocument("users", payment.uid, {
      paymentStatus: "approved",
      registrationStatus: "approved",
      status: "active",
      activatedAt: now,
      updatedAt: now
    });
  }

  return successResponse({
    status: decision,
    message: `Registration payment ${decision}.`
  });
}

// ------------------------------------------------------
// HEALTH CHECK
// ------------------------------------------------------

async function handleHealth() {
  return successResponse({
    service: "GAEL TECH API",
    version: "6.2",
    features: [
      "firebase-authentication",
      "member-profile",
      "campaign-management",
      "task-sessions",
      "automatic-task-approval",
      "atomic-task-rewards",
      "daily-task-limit",
      "points-ledger",
      "registration-payment-submission",
      "withdrawal-requests",
      "admin-overview",
      "admin-payment-review",
      "admin-withdrawal-review"
    ]
  });
}

// ------------------------------------------------------
// MAIN ROUTER
// ------------------------------------------------------

async function handleRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders
    });
  }

  try {
    if (method === "GET" && path === "/health") {
      return await handleHealth();
    }

    if (method === "GET" && path === "/member") {
      return await handleMember(request);
    }

    if (method === "GET" && path === "/tasks") {
      return await handleGetTasks(request);
    }

    if (method === "POST" && path === "/tasks/start") {
      return await handleStartTask(request);
    }

    if (method === "POST" && path === "/tasks/complete") {
      return await handleCompleteTask(request);
    }

    if (method === "GET" && path === "/tasks/daily") {
      return await handleTaskDailyStatus(request);
    }

    if (method === "POST" && path === "/tasks/submit") {
      return await handleSubmitTask(request);
    }

    if (method === "POST" && path === "/registration-payment") {
      return await handleRegistrationPayment(request);
    }

    if (method === "POST" && path === "/withdrawals") {
      return await handleCreateWithdrawal(request);
    }

    if (method === "GET" && path === "/admin/overview") {
      return await handleAdminOverview(request);
    }

    if (method === "GET" && path === "/admin/users") {
      return await handleAdminList(request, "users");
    }

    if (method === "GET" && path === "/admin/withdrawals") {
      return await handleAdminList(request, "withdrawals");
    }

    if (method === "GET" && path === "/admin/payments") {
      return await handleAdminList(request, "registrationPayments");
    }

    if (method === "GET" && path === "/admin/referrals") {
      return await handleAdminList(request, "referrals");
    }

    const withdrawalMatch = path.match(
      /^\/admin\/withdrawals\/([^/]+)\/decision$/
    );

    if (method === "POST" && withdrawalMatch) {
      return await handleAdminWithdrawalDecision(
        request,
        withdrawalMatch[1]
      );
    }

    const paymentMatch = path.match(
      /^\/admin\/payments\/([^/]+)\/decision$/
    );

    if (method === "POST" && paymentMatch) {
      return await handleAdminPaymentDecision(
        request,
        paymentMatch[1]
      );
    }

    return errorResponse("Endpoint not found.", 404, "NOT_FOUND");

  } catch (error) {
    console.error("GAEL TECH API error:", error);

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
    return handleRequest(request);
  }
};
