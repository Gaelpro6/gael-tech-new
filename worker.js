/* =========================================================
   GAEL TECH WORKER v10.0
   PART 1/7

   CONFIGURATION
   SECURITY
   API UTILITIES
   FIREBASE AUTHENTICATION
   SERVICE ACCOUNT CONFIGURATION
   ========================================================= */

const CONFIG = {

  VERSION: "10.0",

  PROJECT_ID: "gael-tech",

  ADMIN_EMAIL: "gaelmpango080@gmail.com",

  ALLOWED_ORIGINS: [
    "https://gaelpro1.github.io"
  ],

  FIREBASE_AUTH_DOMAIN:
    "gael-tech.firebaseapp.com",

  FIREBASE_API_KEY:
    "REPLACE_WITH_YOUR_FIREBASE_WEB_API_KEY",

  FIRESTORE_BASE:
    "https://firestore.googleapis.com/v1",

  FIRESTORE_DATABASE:
    "(default)",

  FIREBASE_JWK_URL:
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",

  GOOGLE_TOKEN_URL:
    "https://oauth2.googleapis.com/token",

  GOOGLE_SCOPE:
    "https://www.googleapis.com/auth/datastore",

  COLLECTIONS: {

    USERS: "users",
    REFERRAL_CODES: "referralCodes",
    REFERRALS: "referrals",
    REFERRAL_COMMISSIONS: "referralCommissions",
    PAYMENTS: "payments",
    REGISTRATION_PAYMENTS: "registrationPayments",
    DEPOSITS: "deposits",
    WITHDRAWALS: "withdrawals",
    TRANSACTIONS: "transactions",
    TASKS: "tasks",
    TASK_SUBMISSIONS: "taskSubmissions",
    NOTIFICATIONS: "notifications",
    ADMIN_LOGS: "adminLogs"

  },

  REGISTRATION_FEE: 5000,

  MIN_WITHDRAWAL: 10000,

  TASK_REWARD_POINTS: 50,

  DAILY_TASK_LIMIT: 3,

  REFERRAL_COMMISSIONS: {

    LEVEL_1: 1500,
    LEVEL_2: 750,
    LEVEL_3: 300

  },

  SUPPORTED_PAYMENT_METHODS: [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ]

};


/* =========================================================
   API ERROR CLASS
   ========================================================= */

class APIError extends Error {

  constructor(
    message,
    status = 400,
    code = "ERROR"
  ) {

    super(message);

    this.name = "APIError";

    this.status = status;

    this.code = code;

  }

}


/* =========================================================
   JSON RESPONSE
   ========================================================= */

function jsonResponse(
  data,
  status = 200,
  origin = null
) {

  const headers = {

    "Content-Type":
      "application/json; charset=utf-8",

    "Cache-Control": "no-store",

    "X-Content-Type-Options": "nosniff",

    "Referrer-Policy": "no-referrer"

  };

  if (
    origin &&
    CONFIG.ALLOWED_ORIGINS.includes(origin)
  ) {

    headers["Access-Control-Allow-Origin"] = origin;

    headers["Vary"] = "Origin";

  }

  return new Response(
    JSON.stringify(data),
    {
      status,
      headers
    }
  );

}


function successResponse(
  data = {},
  message = "Success"
) {

  return {

    success: true,

    message,

    data

  };

}


function errorResponse(
  error,
  origin = null
) {

  if (error instanceof APIError) {

    return jsonResponse({

      success: false,

      error: error.code,

      message: error.message

    }, error.status, origin);

  }

  console.error(
    "GAEL TECH INTERNAL ERROR:",
    error
  );

  return jsonResponse({

    success: false,

    error: "INTERNAL_SERVER_ERROR",

    message:
      "An internal server error occurred. Please try again later."

  }, 500, origin);

}


/* =========================================================
   REQUEST UTILITIES
   ========================================================= */

function getOrigin(request) {

  return request.headers.get("Origin") || "";

}


function getPath(request) {

  const url = new URL(request.url);

  return url.pathname.replace(/\/+$/, "") || "/";

}


function getMethod(request) {

  return request.method.toUpperCase();

}


function corsHeaders(origin) {

  const headers = {

    "Access-Control-Allow-Methods":
      "GET, POST, PATCH, PUT, DELETE, OPTIONS",

    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Request-ID",

    "Access-Control-Max-Age": "86400",

    "Vary": "Origin"

  };

  if (CONFIG.ALLOWED_ORIGINS.includes(origin)) {

    headers["Access-Control-Allow-Origin"] = origin;

  }

  return headers;

}


function handleOptions(request) {

  const origin = getOrigin(request);

  if (!CONFIG.ALLOWED_ORIGINS.includes(origin)) {

    return new Response(null, {
      status: 403
    });

  }

  return new Response(null, {

    status: 204,

    headers: corsHeaders(origin)

  });

}


/* =========================================================
   REQUEST BODY VALIDATION
   ========================================================= */

async function readJSON(request) {

  const contentType =
    request.headers.get("Content-Type") || "";

  if (
    !contentType.toLowerCase()
      .includes("application/json")
  ) {

    throw new APIError(
      "Content-Type must be application/json.",
      415,
      "INVALID_CONTENT_TYPE"
    );

  }

  let data;

  try {

    data = await request.json();

  } catch {

    throw new APIError(
      "Invalid JSON request body.",
      400,
      "INVALID_JSON"
    );

  }

  if (
    !data ||
    typeof data !== "object" ||
    Array.isArray(data)
  ) {

    throw new APIError(
      "Invalid request data.",
      400,
      "INVALID_BODY"
    );

  }

  return data;

}


/* =========================================================
   GENERAL VALIDATION
   ========================================================= */

function assert(
  condition,
  message,
  status = 400,
  code = "INVALID_REQUEST"
) {

  if (!condition) {

    throw new APIError(
      message,
      status,
      code
    );

  }

}


function cleanString(
  value,
  maxLength = 200
) {

  if (typeof value !== "string") {

    return "";

  }

  return value.trim().slice(0, maxLength);

}


function normalizeEmail(email) {

  return cleanString(
    email,
    254
  ).toLowerCase();

}


function normalizePhone(phone) {

  return cleanString(
    phone,
    30
  ).replace(/[\s()-]/g, "");

}


function validEmail(email) {

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    .test(email);

}


function validPhone(phone) {

  return /^\+?[0-9]{8,15}$/
    .test(phone);

}


function validAmount(value) {

  const amount = Number(value);

  return (

    Number.isSafeInteger(amount) &&

    amount > 0 &&

    amount <= 1000000000

  );

}


function nowISO() {

  return new Date().toISOString();

}


function generateId() {

  return crypto.randomUUID();

}


/* =========================================================
   BASE64URL UTILITIES
   ========================================================= */

function base64UrlDecode(value) {

  let base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  while (base64.length % 4) {

    base64 += "=";

  }

  const binary = atob(base64);

  const bytes =
    new Uint8Array(binary.length);

  for (
    let i = 0;
    i < binary.length;
    i++
  ) {

    bytes[i] = binary.charCodeAt(i);

  }

  return bytes;

}


function base64UrlEncode(value) {

  const bytes =
    typeof value === "string"
      ? new TextEncoder().encode(value)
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


/* =========================================================
   JWT DECODER
   ========================================================= */

function decodeJWT(token) {

  const parts = token.split(".");

  if (parts.length !== 3) {

    throw new APIError(
      "Invalid authentication token.",
      401,
      "INVALID_TOKEN"
    );

  }

  try {

    return {

      header: JSON.parse(
        new TextDecoder().decode(
          base64UrlDecode(parts[0])
        )
      ),

      payload: JSON.parse(
        new TextDecoder().decode(
          base64UrlDecode(parts[1])
        )
      ),

      signature: base64UrlDecode(parts[2]),

      signingInput:
        `${parts[0]}.${parts[1]}`

    };

  } catch {

    throw new APIError(
      "Invalid authentication token.",
      401,
      "INVALID_TOKEN"
    );

  }

}


/* =========================================================
   FIREBASE PUBLIC KEY CACHE
   ========================================================= */

let firebaseJWKCache = null;

let firebaseJWKExpiry = 0;


async function getFirebasePublicKeys() {

  if (
    firebaseJWKCache &&
    Date.now() < firebaseJWKExpiry
  ) {

    return firebaseJWKCache;

  }

  const response = await fetch(
    CONFIG.FIREBASE_JWK_URL
  );

  if (!response.ok) {

    throw new APIError(
      "Unable to verify Firebase authentication.",
      503,
      "AUTH_VERIFICATION_UNAVAILABLE"
    );

  }

  const result = await response.json();

  firebaseJWKCache = result.keys || [];

  const cacheControl =
    response.headers.get("Cache-Control") || "";

  const match =
    cacheControl.match(/max-age=(\d+)/);

  const maxAge = match
    ? Number(match[1])
    : 3600;

  firebaseJWKExpiry =
    Date.now() + maxAge * 1000;

  return firebaseJWKCache;

}


/* =========================================================
   FIREBASE ID TOKEN VERIFICATION
   ========================================================= */

async function verifyFirebaseToken(token) {

  if (
    !token ||
    typeof token !== "string"
  ) {

    throw new APIError(
      "Authentication required.",
      401,
      "AUTH_REQUIRED"
    );

  }

  const jwt = decodeJWT(token);

  const header = jwt.header;

  const payload = jwt.payload;

  const now = Math.floor(
    Date.now() / 1000
  );

  assert(
    header.alg === "RS256",
    "Unsupported authentication token.",
    401,
    "INVALID_TOKEN"
  );

  assert(
    typeof header.kid === "string",
    "Invalid authentication token.",
    401,
    "INVALID_TOKEN"
  );

  assert(
    payload.aud === CONFIG.PROJECT_ID,
    "Invalid Firebase project.",
    401,
    "INVALID_AUDIENCE"
  );

  assert(
    payload.iss ===
      `https://securetoken.google.com/${CONFIG.PROJECT_ID}`,
    "Invalid authentication issuer.",
    401,
    "INVALID_ISSUER"
  );

  assert(
    typeof payload.sub === "string" &&
    payload.sub.length > 0 &&
    payload.sub.length <= 128,
    "Invalid user identity.",
    401,
    "INVALID_SUBJECT"
  );

  assert(
    typeof payload.exp === "number" &&
    payload.exp > now,
    "Your session has expired. Please log in again.",
    401,
    "TOKEN_EXPIRED"
  );

  assert(
    typeof payload.iat === "number" &&
    payload.iat <= now + 60,
    "Invalid authentication token.",
    401,
    "INVALID_TOKEN_TIME"
  );

  assert(
    typeof payload.auth_time === "number" &&
    payload.auth_time <= now + 60,
    "Invalid authentication session.",
    401,
    "INVALID_AUTH_TIME"
  );

  const keys =
    await getFirebasePublicKeys();

  const jwk = keys.find(
    key => key.kid === header.kid
  );

  if (!jwk) {

    throw new APIError(
      "Authentication key not found.",
      401,
      "INVALID_SIGNING_KEY"
    );

  }

  const publicKey =
    await crypto.subtle.importKey(

      "jwk",

      jwk,

      {

        name: "RSASSA-PKCS1-v1_5",

        hash: "SHA-256"

      },

      false,

      ["verify"]

    );

  const verified =
    await crypto.subtle.verify(

      "RSASSA-PKCS1-v1_5",

      publicKey,

      jwt.signature,

      new TextEncoder().encode(
        jwt.signingInput
      )

    );

  assert(
    verified,
    "Authentication verification failed.",
    401,
    "INVALID_SIGNATURE"
  );

  return {

    uid: payload.sub,

    email: normalizeEmail(
      payload.email || ""
    ),

    emailVerified:
      payload.email_verified === true,

    phoneNumber:
      payload.phone_number || null,

    name:
      payload.name || null,

    claims: payload

  };

}


/* =========================================================
   AUTHENTICATION MIDDLEWARE
   ========================================================= */

async function requireAuthentication(request) {

  const authorization =
    request.headers.get("Authorization") || "";

  const match =
    authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {

    throw new APIError(
      "Please log in to continue.",
      401,
      "AUTH_REQUIRED"
    );

  }

  return verifyFirebaseToken(match[1]);

}


/* =========================================================
   FIREBASE SERVICE ACCOUNT
   ========================================================= */

function parseServiceAccount(env) {

  const secret =
    env.FIREBASE_SERVICE_ACCOUNT;

  if (!secret) {

    throw new APIError(
      "Firebase service account is not configured.",
      500,
      "FIREBASE_CONFIGURATION_ERROR"
    );

  }

  let account;

  try {

    account = JSON.parse(secret);

  } catch {

    throw new APIError(
      "Firebase service account configuration is invalid.",
      500,
      "FIREBASE_CONFIGURATION_ERROR"
    );

  }

  assert(
    account.project_id === CONFIG.PROJECT_ID,
    "Firebase service account project mismatch.",
    500,
    "PROJECT_MISMATCH"
  );

  assert(
    typeof account.client_email === "string" &&
    typeof account.private_key === "string",
    "Firebase service account credentials are incomplete.",
    500,
    "INVALID_SERVICE_ACCOUNT"
  );

  return account;

}


/* =========================================================
   GOOGLE ACCESS TOKEN CACHE
   ========================================================= */

let googleAccessTokenCache = null;

let googleAccessTokenExpiry = 0;


/* =========================================================
   END OF PART 1/7

   NEXT PART 2/7:

   GOOGLE SERVICE AUTHENTICATION
   FIRESTORE CONNECTION
   FIRESTORE DATA CONVERSION
   DATABASE HELPERS

   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 2/7

   GOOGLE SERVICE AUTHENTICATION
   FIRESTORE CONNECTION
   FIRESTORE DATA CONVERSION
   DATABASE HELPERS
   DATABASE QUERIES
   ========================================================= */


/* =========================================================
   GOOGLE SERVICE ACCOUNT JWT
   ========================================================= */

async function createGoogleAssertion(env) {

  const account = parseServiceAccount(env);

  const now = Math.floor(Date.now() / 1000);

  const header = {

    alg: "RS256",

    typ: "JWT"

  };

  const payload = {

    iss: account.client_email,

    scope: CONFIG.GOOGLE_SCOPE,

    aud: CONFIG.GOOGLE_TOKEN_URL,

    iat: now,

    exp: now + 3600

  };

  const unsignedToken =

    base64UrlEncode(JSON.stringify(header)) +

    "." +

    base64UrlEncode(JSON.stringify(payload));

  const privateKeyPem =
    account.private_key
      .replace(/-----BEGIN PRIVATE KEY-----/g, "")
      .replace(/-----END PRIVATE KEY-----/g, "")
      .replace(/\s/g, "");

  const privateKeyBytes =
    base64UrlDecode(privateKeyPem);

  const privateKey =
    await crypto.subtle.importKey(

      "pkcs8",

      privateKeyBytes,

      {

        name: "RSASSA-PKCS1-v1_5",

        hash: "SHA-256"

      },

      false,

      ["sign"]

    );

  const signature =
    await crypto.subtle.sign(

      "RSASSA-PKCS1-v1_5",

      privateKey,

      new TextEncoder().encode(unsignedToken)

    );

  return (
    unsignedToken +
    "." +
    base64UrlEncode(signature)
  );

}


/* =========================================================
   GOOGLE ACCESS TOKEN
   ========================================================= */

async function getGoogleAccessToken(env) {

  if (
    googleAccessTokenCache &&
    Date.now() < googleAccessTokenExpiry - 60000
  ) {

    return googleAccessTokenCache;

  }

  const assertion =
    await createGoogleAssertion(env);

  const response = await fetch(
    CONFIG.GOOGLE_TOKEN_URL,
    {

      method: "POST",

      headers: {

        "Content-Type":
          "application/x-www-form-urlencoded"

      },

      body: new URLSearchParams({

        grant_type:
          "urn:ietf:params:oauth:grant-type:jwt-bearer",

        assertion

      })

    }
  );

  const result = await response.json();

  if (
    !response.ok ||
    !result.access_token
  ) {

    console.error(
      "Google OAuth error:",
      result.error || "Unknown error"
    );

    throw new APIError(
      "Unable to connect securely to Firebase.",
      503,
      "FIREBASE_AUTHORIZATION_FAILED"
    );

  }

  googleAccessTokenCache =
    result.access_token;

  googleAccessTokenExpiry =
    Date.now() +
    Number(result.expires_in || 3600) * 1000;

  return googleAccessTokenCache;

}


/* =========================================================
   FIRESTORE DOCUMENT URL
   ========================================================= */

function firestoreDocumentURL(
  collection,
  documentId = null
) {

  const database =
    encodeURIComponent(
      CONFIG.FIRESTORE_DATABASE
    );

  const safeCollection =
    collection
      .split("/")
      .map(encodeURIComponent)
      .join("/");

  let url =
    `${CONFIG.FIRESTORE_BASE}` +
    `/projects/${CONFIG.PROJECT_ID}` +
    `/databases/${database}` +
    `/documents/${safeCollection}`;

  if (documentId) {

    url += "/" + encodeURIComponent(documentId);

  }

  return url;

}


/* =========================================================
   FIRESTORE REQUEST HANDLER
   ========================================================= */

async function firestoreRequest(

  env,

  method,

  collection,

  documentId = null,

  body = null,

  query = ""

) {

  const token =
    await getGoogleAccessToken(env);

  let url = firestoreDocumentURL(
    collection,
    documentId
  );

  if (query) {

    url += "?" + query;

  }

  const headers = {

    "Authorization":
      `Bearer ${token}`,

    "Content-Type":
      "application/json"

  };

  const options = {

    method,

    headers

  };

  if (body !== null) {

    options.body =
      JSON.stringify(body);

  }

  const response = await fetch(
    url,
    options
  );

  const responseText =
    await response.text();

  let result = null;

  if (responseText) {

    try {

      result = JSON.parse(responseText);

    } catch {

      result = {
        raw: responseText
      };

    }

  }

  if (!response.ok) {

    console.error(
      "Firestore error:",
      method,
      collection,
      response.status,
      result?.error?.message || "Unknown error"
    );

    if (response.status === 404) {

      return null;

    }

    if (
      response.status === 409 ||
      response.status === 412
    ) {

      throw new APIError(
        "This record has changed. Refresh and try again.",
        409,
        "RECORD_CONFLICT"
      );

    }

    if (response.status === 400) {

      throw new APIError(
        "Invalid database request.",
        400,
        "DATABASE_VALIDATION_ERROR"
      );

    }

    throw new APIError(
      "Database operation failed.",
      500,
      "DATABASE_ERROR"
    );

  }

  return result;

}


/* =========================================================
   FIRESTORE ENCODING
   ========================================================= */

function firestoreEncodeValue(value) {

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

    if (!Number.isFinite(value)) {

      throw new APIError(
        "Invalid numeric database value.",
        400,
        "INVALID_DATABASE_VALUE"
      );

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

        values:
          value.map(firestoreEncodeValue)

      }

    };

  }

  if (typeof value === "object") {

    const fields = {};

    for (
      const [key, item]
      of Object.entries(value)
    ) {

      fields[key] =
        firestoreEncodeValue(item);

    }

    return {

      mapValue: {

        fields

      }

    };

  }

  throw new APIError(
    "Unsupported database value.",
    400,
    "INVALID_DATABASE_VALUE"
  );

}


function firestoreEncodeFields(data = {}) {

  const fields = {};

  for (
    const [key, value]
    of Object.entries(data)
  ) {

    if (value !== undefined) {

      fields[key] =
        firestoreEncodeValue(value);

    }

  }

  return fields;

}


/* =========================================================
   FIRESTORE DECODING
   ========================================================= */

function firestoreDecodeValue(value) {

  if (
    !value ||
    typeof value !== "object"
  ) {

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
    ).map(firestoreDecodeValue);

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

  for (
    const [key, value]
    of Object.entries(fields)
  ) {

    result[key] =
      firestoreDecodeValue(value);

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

  const name =
    document.name || "";

  const id =
    name.split("/").pop();

  return {

    id,

    ...firestoreDecodeFields(
      document.fields || {}
    )

  };

}


/* =========================================================
   DATABASE GET
   ========================================================= */

async function dbGet(
  env,
  collection,
  id
) {

  const result =
    await firestoreRequest(

      env,

      "GET",

      collection,

      id

    );

  return firestoreDocumentToObject(result);

}


/* =========================================================
   DATABASE CREATE
   ========================================================= */

async function dbCreate(
  env,
  collection,
  id,
  data
) {

  const result =
    await firestoreRequest(

      env,

      "POST",

      collection,

      null,

      {

        fields:
          firestoreEncodeFields(data)

      },

      `documentId=${encodeURIComponent(id)}`

    );

  return firestoreDocumentToObject(result);

}


/* =========================================================
   DATABASE SET
   ========================================================= */

async function dbSet(
  env,
  collection,
  id,
  data
) {

  const result =
    await firestoreRequest(

      env,

      "PATCH",

      collection,

      id,

      {

        fields:
          firestoreEncodeFields(data)

      }

    );

  return firestoreDocumentToObject(result);

}


/* =========================================================
   DATABASE DELETE
   ========================================================= */

async function dbDelete(
  env,
  collection,
  id
) {

  await firestoreRequest(

    env,

    "DELETE",

    collection,

    id

  );

  return true;

}


/* =========================================================
   FIRESTORE COLLECTION QUERY
   ========================================================= */

async function dbQuery(
  env,
  collection,
  options = {}
) {

  const token =
    await getGoogleAccessToken(env);

  const url =
    `${CONFIG.FIRESTORE_BASE}` +
    `/projects/${CONFIG.PROJECT_ID}` +
    `/databases/${encodeURIComponent(CONFIG.FIRESTORE_DATABASE)}` +
    `/documents:runQuery`;

  const structuredQuery = {

    from: [

      {

        collectionId: collection

      }

    ]

  };

  if (options.where) {

    structuredQuery.where =
      options.where;

  }

  if (options.orderBy) {

    structuredQuery.orderBy =
      options.orderBy;

  }

  if (options.limit) {

    structuredQuery.limit =
      Math.min(
        Math.max(Number(options.limit), 1),
        500
      );

  }

  if (options.startAfter) {

    structuredQuery.startAt =
      options.startAfter;

  }

  const response = await fetch(
    url,
    {

      method: "POST",

      headers: {

        "Authorization":
          `Bearer ${token}`,

        "Content-Type":
          "application/json"

      },

      body: JSON.stringify({

        structuredQuery

      })

    }
  );

  const result =
    await response.json();

  if (!response.ok) {

    console.error(
      "Firestore query error:",
      result?.error?.message || "Unknown error"
    );

    throw new APIError(
      "Unable to retrieve database records.",
      500,
      "DATABASE_QUERY_ERROR"
    );

  }

  return (result || [])

    .filter(item => item.document)

    .map(item =>
      firestoreDocumentToObject(
        item.document
      )
    );

}


/* =========================================================
   DATABASE QUERY HELPERS
   ========================================================= */

function firestoreFieldEquals(
  field,
  value
) {

  return {

    fieldFilter: {

      field: {

        fieldPath: field

      },

      op: "EQUAL",

      value:
        firestoreEncodeValue(value)

    }

  };

}


function firestoreFieldGreaterThanOrEqual(
  field,
  value
) {

  return {

    fieldFilter: {

      field: {

        fieldPath: field

      },

      op: "GREATER_THAN_OR_EQUAL",

      value:
        firestoreEncodeValue(value)

    }

  };

}


function firestoreFieldLessThanOrEqual(
  field,
  value
) {

  return {

    fieldFilter: {

      field: {

        fieldPath: field

      },

      op: "LESS_THAN_OR_EQUAL",

      value:
        firestoreEncodeValue(value)

    }

  };

}


function firestoreAnd(filters) {

  if (
    !Array.isArray(filters) ||
    filters.length === 0
  ) {

    throw new APIError(
      "At least one database filter is required.",
      400,
      "INVALID_QUERY"
    );

  }

  if (filters.length === 1) {

    return filters[0];

  }

  return {

    compositeFilter: {

      op: "AND",

      filters

    }

  };

}


/* =========================================================
   PAGINATION HELPER
   ========================================================= */

function normalizeLimit(value, fallback = 50) {

  const limit = Number(value);

  if (
    !Number.isInteger(limit) ||
    limit < 1
  ) {

    return fallback;

  }

  return Math.min(limit, 100);

}


/* =========================================================
   END OF PART 2/7

   NEXT PART 3/7:

   MEMBER PROFILE MANAGEMENT
   ADMIN AUTHORIZATION
   ACCOUNT STATUS
   MEMBER DASHBOARD DATA
   NOTIFICATIONS
   ACTIVITY LOGS

   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 3/7

   MEMBER PROFILE MANAGEMENT
   ADMIN AUTHORIZATION
   ACCOUNT STATUS
   MEMBER DASHBOARD DATA
   NOTIFICATIONS
   ACTIVITY LOGS
   ========================================================= */


/* =========================================================
   MEMBER PROFILE
   ========================================================= */

async function getMemberProfile(env, uid) {

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid
  );

  if (!user) {

    throw new APIError(
      "Member account was not found.",
      404,
      "MEMBER_NOT_FOUND"
    );

  }

  return user;

}


async function createMemberProfile(
  env,
  auth,
  data = {}
) {

  const existing = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  if (existing) {

    throw new APIError(
      "This member account already exists.",
      409,
      "ACCOUNT_ALREADY_EXISTS"
    );

  }

  const email = normalizeEmail(
    data.email || auth.email
  );

  assert(
    validEmail(email),
    "A valid email address is required."
  );

  const phone = normalizePhone(
    data.phone || auth.phoneNumber || ""
  );

  assert(
    validPhone(phone),
    "A valid phone number is required."
  );

  const fullName = cleanString(
    data.fullName || data.name || auth.name,
    120
  );

  assert(
    fullName.length >= 2,
    "Please enter your full name."
  );

  const referralCode = cleanString(
    data.referralCode,
    30
  ).toUpperCase();

  const profile = {

    uid: auth.uid,

    email,

    phone,

    fullName,

    referralCode,

    role: "member",

    accountStatus: "pending",

    registrationStatus: "pending",

    paymentStatus: "pending",

    walletBalance: 0,

    cashBalance: 0,

    entertainmentPoints: 0,

    referralEarnings: 0,

    totalDeposits: 0,

    totalWithdrawals: 0,

    createdAt: nowISO(),

    updatedAt: nowISO()

  };

  return dbCreate(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid,
    profile
  );

}


/* =========================================================
   MEMBER ACCOUNT STATUS
   ========================================================= */

function isMemberSuspended(user) {

  return (

    user.accountStatus === "suspended" ||

    user.accountStatus === "blocked" ||

    user.status === "suspended" ||

    user.status === "blocked"

  );

}


function isMemberActive(user) {

  return (

    user.accountStatus === "active" ||

    user.status === "active"

  );

}


function isRegistrationApproved(user) {

  return (

    user.registrationStatus === "approved" &&

    user.paymentStatus === "approved"

  );

}


function assertMemberNotSuspended(user) {

  if (isMemberSuspended(user)) {

    throw new APIError(
      "Your account has been suspended. Contact support.",
      403,
      "ACCOUNT_SUSPENDED"
    );

  }

}


function assertMemberActive(user) {

  assertMemberNotSuspended(user);

  if (!isMemberActive(user)) {

    throw new APIError(
      "Your account is not active yet.",
      403,
      "ACCOUNT_NOT_ACTIVE"
    );

  }

}


/* =========================================================
   AUTHENTICATED MEMBER CONTEXT
   ========================================================= */

async function requireMember(request, env) {

  const auth = await requireAuthentication(request);

  const user = await getMemberProfile(
    env,
    auth.uid
  );

  assertMemberNotSuspended(user);

  return {

    auth,

    user,

    uid: auth.uid

  };

}


async function requireActiveMember(request, env) {

  const member = await requireMember(
    request,
    env
  );

  assertMemberActive(member.user);

  if (!isRegistrationApproved(member.user)) {

    throw new APIError(
      "Your registration payment has not yet been approved.",
      403,
      "REGISTRATION_NOT_APPROVED"
    );

  }

  return member;

}


/* =========================================================
   ADMIN AUTHORIZATION
   ========================================================= */

async function requireAdmin(request, env) {

  const auth = await requireAuthentication(request);

  const email = normalizeEmail(auth.email);

  if (email !== CONFIG.ADMIN_EMAIL) {

    throw new APIError(
      "Administrator access denied.",
      403,
      "ADMIN_ACCESS_DENIED"
    );

  }

  const user = await dbGet(
    env,
    CONFIG.COLLECTIONS.USERS,
    auth.uid
  );

  /*
   * The configured administrator email is the primary
   * administrator identity.
   *
   * The role field is maintained by the server and is
   * not accepted from member-submitted profile updates.
   */

  if (
    user &&
    user.accountStatus === "suspended"
  ) {

    throw new APIError(
      "Administrator account is suspended.",
      403,
      "ADMIN_SUSPENDED"
    );

  }

  return {

    auth,

    user,

    uid: auth.uid,

    email,

    role: "admin"

  };

}


/* =========================================================
   MEMBER DATA SANITIZATION
   ========================================================= */

function publicMemberData(user) {

  if (!user) {

    return null;

  }

  return {

    uid: user.uid || user.id,

    fullName: user.fullName || user.name || "",

    email: user.email || "",

    phone: user.phone || "",

    referralCode: user.referralCode || "",

    accountStatus:
      user.accountStatus || user.status || "pending",

    registrationStatus:
      user.registrationStatus || "pending",

    paymentStatus:
      user.paymentStatus || "pending",

    walletBalance:
      Number(user.walletBalance ?? user.cashBalance ?? 0),

    cashBalance:
      Number(user.cashBalance ?? user.walletBalance ?? 0),

    entertainmentPoints:
      Number(user.entertainmentPoints || 0),

    referralEarnings:
      Number(user.referralEarnings || 0),

    totalDeposits:
      Number(user.totalDeposits || 0),

    totalWithdrawals:
      Number(user.totalWithdrawals || 0),

    createdAt: user.createdAt || null,

    updatedAt: user.updatedAt || null

  };

}


/* =========================================================
   MEMBER PROFILE UPDATE
   ========================================================= */

async function updateMemberProfile(
  env,
  member,
  data
) {

  const allowed = {};

  if (data.fullName !== undefined) {

    const fullName = cleanString(
      data.fullName,
      120
    );

    assert(
      fullName.length >= 2,
      "Please enter a valid full name."
    );

    allowed.fullName = fullName;

  }

  if (data.phone !== undefined) {

    const phone = normalizePhone(
      data.phone
    );

    assert(
      validPhone(phone),
      "Please enter a valid phone number."
    );

    allowed.phone = phone;

  }

  assert(
    Object.keys(allowed).length > 0,
    "No valid profile information was provided."
  );

  allowed.updatedAt = nowISO();

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    member.uid,
    allowed
  );

  return getMemberProfile(
    env,
    member.uid
  );

}


/* =========================================================
   MEMBER WALLET SUMMARY
   ========================================================= */

function getWalletSummary(user) {

  return {

    walletBalance: Number(
      user.walletBalance ??
      user.cashBalance ??
      0
    ),

    cashBalance: Number(
      user.cashBalance ??
      user.walletBalance ??
      0
    ),

    entertainmentPoints: Number(
      user.entertainmentPoints || 0
    ),

    referralEarnings: Number(
      user.referralEarnings || 0
    ),

    totalDeposits: Number(
      user.totalDeposits || 0
    ),

    totalWithdrawals: Number(
      user.totalWithdrawals || 0
    ),

    minimumWithdrawal:
      CONFIG.MIN_WITHDRAWAL

  };

}


/* =========================================================
   MEMBER DASHBOARD SUMMARY
   ========================================================= */

async function getMemberDashboard(
  env,
  member
) {

  const user = await getMemberProfile(
    env,
    member.uid
  );

  const wallet = getWalletSummary(user);

  const referrals = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    {

      where: firestoreFieldEquals(
        "referrerUid",
        member.uid
      ),

      limit: 100

    }
  );

  const notifications = await dbQuery(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    {

      where: firestoreFieldEquals(
        "userId",
        member.uid
      ),

      limit: 30

    }
  );

  const unreadNotifications =
    notifications.filter(
      item => item.read !== true
    ).length;

  return {

    profile: publicMemberData(user),

    wallet,

    referrals: {

      total: referrals.length

    },

    notifications: {

      total: notifications.length,

      unread: unreadNotifications

    },

    platform: {

      registrationFee:
        CONFIG.REGISTRATION_FEE,

      minimumWithdrawal:
        CONFIG.MIN_WITHDRAWAL,

      taskRewardPoints:
        CONFIG.TASK_REWARD_POINTS,

      dailyTaskLimit:
        CONFIG.DAILY_TASK_LIMIT

    }

  };

}


/* =========================================================
   ADMIN ACTIVITY LOG
   ========================================================= */

async function createAdminLog(
  env,
  admin,
  action,
  details = {}
) {

  const id = generateId();

  const log = {

    id,

    adminUid: admin.uid,

    adminEmail: admin.email,

    action: cleanString(action, 100),

    details,

    createdAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    id,
    log
  );

  return log;

}


/* =========================================================
   MEMBER NOTIFICATION CREATION
   ========================================================= */

async function createNotification(
  env,
  userId,
  title,
  message,
  type = "info",
  metadata = {}
) {

  assert(
    typeof userId === "string" &&
    userId.length > 0,
    "Notification recipient is invalid."
  );

  const id = generateId();

  const notification = {

    id,

    userId,

    title: cleanString(title, 120),

    message: cleanString(message, 1000),

    type: cleanString(type, 30),

    metadata,

    read: false,

    createdAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    id,
    notification
  );

  return notification;

}


/* =========================================================
   GET MEMBER NOTIFICATIONS
   ========================================================= */

async function getMemberNotifications(
  env,
  uid,
  limit = 30
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    {

      where: firestoreFieldEquals(
        "userId",
        uid
      ),

      limit: normalizeLimit(limit, 30)

    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   MARK NOTIFICATION AS READ
   ========================================================= */

async function markNotificationRead(
  env,
  uid,
  notificationId
) {

  const notification = await dbGet(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    notificationId
  );

  if (!notification) {

    throw new APIError(
      "Notification not found.",
      404,
      "NOTIFICATION_NOT_FOUND"
    );

  }

  if (notification.userId !== uid) {

    throw new APIError(
      "You cannot access this notification.",
      403,
      "NOTIFICATION_ACCESS_DENIED"
    );

  }

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.NOTIFICATIONS,
    notificationId,
    {

      read: true,

      readAt: nowISO()

    }
  );

  return {

    id: notificationId,

    read: true

  };

}


/* =========================================================
   ADMIN NOTIFICATION
   ========================================================= */

async function sendAdminNotification(
  env,
  admin,
  data
) {

  const title = cleanString(
    data.title,
    120
  );

  const message = cleanString(
    data.message,
    1000
  );

  assert(
    title.length >= 2,
    "Notification title is required."
  );

  assert(
    message.length >= 2,
    "Notification message is required."
  );

  let recipients = [];

  if (data.userId) {

    const user = await dbGet(
      env,
      CONFIG.COLLECTIONS.USERS,
      cleanString(data.userId, 128)
    );

    assert(
      !!user,
      "Member not found.",
      404,
      "MEMBER_NOT_FOUND"
    );

    recipients = [user];

  } else if (data.allMembers === true) {

    recipients = await dbQuery(
      env,
      CONFIG.COLLECTIONS.USERS,
      {
        limit: 500
      }
    );

  } else {

    throw new APIError(
      "Select a member or choose all members.",
      400,
      "NOTIFICATION_RECIPIENT_REQUIRED"
    );

  }

  const results = [];

  for (const user of recipients) {

    const notification =
      await createNotification(

        env,

        user.uid || user.id,

        title,

        message,

        "admin"

      );

    results.push(notification.id);

  }

  await createAdminLog(
    env,
    admin,
    "NOTIFICATION_SENT",
    {

      title,

      recipientCount: results.length

    }
  );

  return {

    sent: results.length,

    notificationIds: results

  };

}


/* =========================================================
   ADMIN ACTIVITY LOG RETRIEVAL
   ========================================================= */

async function getAdminActivityLogs(
  env,
  limit = 100
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.ADMIN_LOGS,
    {

      limit: normalizeLimit(limit, 100)

    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   FIRESTORE PARTIAL UPDATE HELPER
   ========================================================= */

async function dbUpdateFields(
  env,
  collection,
  id,
  data
) {

  const fields =
    firestoreEncodeFields(data);

  const params = new URLSearchParams();

  for (const key of Object.keys(fields)) {

    params.append(
      "updateMask.fieldPaths",
      key
    );

  }

  const result = await firestoreRequest(

    env,

    "PATCH",

    collection,

    id,

    {

      fields

    },

    params.toString()

  );

  return firestoreDocumentToObject(result);

}


/* =========================================================
   END OF PART 3/7

   NEXT PART 4/7:

   REGISTRATION PAYMENTS
   MEMBER DEPOSITS
   ADMIN DEPOSIT REVIEW
   TRANSACTION LEDGER
   WALLET CREDITING

   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 4/7

   REGISTRATION PAYMENTS
   MEMBER DEPOSITS
   ADMIN DEPOSIT REVIEW
   TRANSACTION LEDGER
   WALLET OPERATIONS
   ========================================================= */


/* =========================================================
   PAYMENT METHOD VALIDATION
   ========================================================= */

function validatePaymentMethod(method) {

  const value = cleanString(method, 50);

  assert(
    CONFIG.SUPPORTED_PAYMENT_METHODS.includes(value),
    "Unsupported payment method.",
    400,
    "INVALID_PAYMENT_METHOD"
  );

  return value;

}


/* =========================================================
   TRANSACTION RECORD CREATION
   ========================================================= */

async function createTransaction(
  env,
  data
) {

  const id = generateId();

  const transaction = {

    id,

    userId: data.userId,

    type: cleanString(data.type, 50),

    amount: Number(data.amount || 0),

    currency: "FC",

    status: cleanString(
      data.status || "completed",
      30
    ),

    description: cleanString(
      data.description || "",
      300
    ),

    reference: cleanString(
      data.reference || "",
      120
    ),

    relatedId: cleanString(
      data.relatedId || "",
      128
    ),

    createdAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    id,
    transaction
  );

  return transaction;

}


/* =========================================================
   MEMBER TRANSACTION HISTORY
   ========================================================= */

async function getMemberTransactions(
  env,
  uid,
  limit = 50
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TRANSACTIONS,
    {

      where: firestoreFieldEquals(
        "userId",
        uid
      ),

      limit: normalizeLimit(limit, 50)

    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   REGISTRATION PAYMENT SUBMISSION
   ========================================================= */

async function submitRegistrationPayment(
  env,
  member,
  data
) {

  const user = await getMemberProfile(
    env,
    member.uid
  );

  assertMemberNotSuspended(user);

  if (isRegistrationApproved(user)) {

    throw new APIError(
      "Your registration payment is already approved.",
      409,
      "REGISTRATION_ALREADY_APPROVED"
    );

  }

  const method = validatePaymentMethod(
    data.method
  );

  const phone = normalizePhone(
    data.phone
  );

  assert(
    validPhone(phone),
    "Enter a valid payment phone number."
  );

  const reference = cleanString(
    data.reference,
    120
  );

  assert(
    reference.length >= 4,
    "Enter your mobile-money transaction reference."
  );

  const existing = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    {

      where: firestoreFieldEquals(
        "userId",
        member.uid
      ),

      limit: 50

    }
  );

  const duplicatePending = existing.some(
    payment =>
      payment.status === "pending"
  );

  assert(
    !duplicatePending,
    "You already have a registration payment awaiting review.",
    409,
    "REGISTRATION_PAYMENT_PENDING"
  );

  const duplicateReference = await findPaymentReference(
    env,
    reference
  );

  assert(
    !duplicateReference,
    "This transaction reference has already been submitted.",
    409,
    "DUPLICATE_PAYMENT_REFERENCE"
  );

  const id = generateId();

  const payment = {

    id,

    userId: member.uid,

    memberName:
      user.fullName || user.name || "",

    email: user.email || "",

    amount: CONFIG.REGISTRATION_FEE,

    currency: "FC",

    method,

    phone,

    reference,

    status: "pending",

    createdAt: nowISO(),

    updatedAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    id,
    payment
  );

  await createNotification(

    env,

    member.uid,

    "Registration payment submitted",

    "Your 5,000 FC registration payment is awaiting administrator review.",

    "payment",

    {
      paymentId: id
    }

  );

  return {

    paymentId: id,

    amount: CONFIG.REGISTRATION_FEE,

    status: "pending",

    message:
      "Your registration payment was submitted successfully."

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
    {

      where: firestoreFieldEquals(
        "userId",
        uid
      ),

      limit: 50

    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   REGULAR DEPOSIT SUBMISSION
   ========================================================= */

async function submitDeposit(
  env,
  member,
  data
) {

  const user = await getMemberProfile(
    env,
    member.uid
  );

  assertMemberActive(user);

  assert(
    isRegistrationApproved(user),
    "Your registration must be approved before making deposits.",
    403,
    "REGISTRATION_NOT_APPROVED"
  );

  const amount = Number(data.amount);

  assert(
    validAmount(amount),
    "Enter a valid deposit amount."
  );

  const method = validatePaymentMethod(
    data.method
  );

  const phone = normalizePhone(
    data.phone
  );

  assert(
    validPhone(phone),
    "Enter a valid mobile-money phone number."
  );

  const reference = cleanString(
    data.reference,
    120
  );

  assert(
    reference.length >= 4,
    "Enter your transaction reference number."
  );

  const duplicateReference =
    await findPaymentReference(
      env,
      reference
    );

  assert(
    !duplicateReference,
    "This transaction reference has already been used.",
    409,
    "DUPLICATE_PAYMENT_REFERENCE"
  );

  const id = generateId();

  const deposit = {

    id,

    userId: member.uid,

    memberName:
      user.fullName || user.name || "",

    email: user.email || "",

    amount,

    currency: "FC",

    method,

    phone,

    reference,

    status: "pending",

    createdAt: nowISO(),

    updatedAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null,

    rejectionReason: null

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    id,
    deposit
  );

  await createNotification(

    env,

    member.uid,

    "Deposit submitted",

    `Your deposit of ${amount.toLocaleString()} FC is awaiting administrator review.`,

    "deposit",

    {
      depositId: id,
      amount
    }

  );

  return {

    depositId: id,

    amount,

    method,

    status: "pending",

    message:
      "Your deposit request was submitted successfully."

  };

}


/* =========================================================
   PAYMENT REFERENCE DUPLICATE CHECK
   ========================================================= */

async function findPaymentReference(
  env,
  reference
) {

  const normalized = cleanString(
    reference,
    120
  ).toLowerCase();

  const collections = [

    CONFIG.COLLECTIONS.DEPOSITS,

    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS

  ];

  for (const collection of collections) {

    const records = await dbQuery(
      env,
      collection,
      {

        where: firestoreFieldEquals(
          "reference",
          reference
        ),

        limit: 20

      }
    );

    const found = records.some(
      item =>
        cleanString(
          item.reference,
          120
        ).toLowerCase() === normalized &&
        item.status !== "rejected"
    );

    if (found) {

      return true;

    }

  }

  return false;

}


/* =========================================================
   MEMBER DEPOSIT HISTORY
   ========================================================= */

async function getMemberDeposits(
  env,
  uid,
  limit = 50
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    {

      where: firestoreFieldEquals(
        "userId",
        uid
      ),

      limit: normalizeLimit(limit, 50)

    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN DEPOSIT LIST
   ========================================================= */

async function getAdminDeposits(
  env,
  limit = 100,
  status = null
) {

  let records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    {

      limit: normalizeLimit(limit, 100)

    }
  );

  if (status) {

    records = records.filter(
      item => item.status === status
    );

  }

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN REGISTRATION PAYMENT LIST
   ========================================================= */

async function getAdminRegistrationPayments(
  env,
  limit = 100,
  status = null
) {

  let records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    {

      limit: normalizeLimit(limit, 100)

    }
  );

  if (status) {

    records = records.filter(
      item => item.status === status
    );

  }

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN DEPOSIT APPROVAL
   ========================================================= */

async function approveDeposit(
  env,
  admin,
  depositId
) {

  const deposit = await dbGet(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    depositId
  );

  assert(
    !!deposit,
    "Deposit request not found.",
    404,
    "DEPOSIT_NOT_FOUND"
  );

  assert(
    deposit.status === "pending",
    "This deposit has already been reviewed.",
    409,
    "DEPOSIT_ALREADY_REVIEWED"
  );

  const amount = Number(deposit.amount);

  assert(
    validAmount(amount),
    "Invalid deposit amount.",
    400,
    "INVALID_DEPOSIT_AMOUNT"
  );

  const user = await getMemberProfile(
    env,
    deposit.userId
  );

  assertMemberNotSuspended(user);

  /*
   * The atomic financial helper is implemented
   * in Part 7. It must atomically:
   *
   * 1. Confirm the deposit is still pending.
   * 2. Update the deposit to approved.
   * 3. Credit the member wallet once.
   * 4. Create the transaction ledger entry once.
   *
   * If any operation fails, no partial credit is allowed.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "DEPOSIT_APPROVAL",

      recordId: depositId,

      userId: deposit.userId,

      amount,

      adminUid: admin.uid,

      adminEmail: admin.email

    }
  );

  await createNotification(

    env,

    deposit.userId,

    "Deposit approved",

    `Your deposit of ${amount.toLocaleString()} FC has been approved and credited to your wallet.`,

    "success",

    {
      depositId,
      amount
    }

  );

  await createAdminLog(
    env,
    admin,
    "DEPOSIT_APPROVED",
    {
      depositId,
      userId: deposit.userId,
      amount
    }
  );

  return {

    depositId,

    status: "approved",

    amount,

    message:
      "Deposit approved and wallet credited."

  };

}


/* =========================================================
   ADMIN DEPOSIT REJECTION
   ========================================================= */

async function rejectDeposit(
  env,
  admin,
  depositId,
  reason
) {

  const deposit = await dbGet(
    env,
    CONFIG.COLLECTIONS.DEPOSITS,
    depositId
  );

  assert(
    !!deposit,
    "Deposit request not found.",
    404,
    "DEPOSIT_NOT_FOUND"
  );

  assert(
    deposit.status === "pending",
    "This deposit has already been reviewed.",
    409,
    "DEPOSIT_ALREADY_REVIEWED"
  );

  const rejectionReason = cleanString(
    reason,
    500
  );

  assert(
    rejectionReason.length >= 3,
    "A rejection reason is required."
  );

  await runAtomicFinancialOperation(
    env,
    {

      operation: "DEPOSIT_REJECTION",

      recordId: depositId,

      userId: deposit.userId,

      amount: Number(deposit.amount),

      adminUid: admin.uid,

      adminEmail: admin.email,

      rejectionReason

    }
  );

  await createNotification(

    env,

    deposit.userId,

    "Deposit rejected",

    `Your deposit request was rejected. Reason: ${rejectionReason}`,

    "warning",

    {
      depositId
    }

  );

  await createAdminLog(
    env,
    admin,
    "DEPOSIT_REJECTED",
    {
      depositId,
      userId: deposit.userId,
      reason: rejectionReason
    }
  );

  return {

    depositId,

    status: "rejected",

    rejectionReason

  };

}


/* =========================================================
   ADMIN REGISTRATION PAYMENT APPROVAL
   ========================================================= */

async function approveRegistrationPayment(
  env,
  admin,
  paymentId
) {

  const payment = await dbGet(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId
  );

  assert(
    !!payment,
    "Registration payment not found.",
    404,
    "REGISTRATION_PAYMENT_NOT_FOUND"
  );

  assert(
    payment.status === "pending",
    "Registration payment has already been reviewed.",
    409,
    "REGISTRATION_PAYMENT_ALREADY_REVIEWED"
  );

  assert(
    Number(payment.amount) === CONFIG.REGISTRATION_FEE,
    "Invalid registration payment amount.",
    400,
    "INVALID_REGISTRATION_AMOUNT"
  );

  const user = await getMemberProfile(
    env,
    payment.userId
  );

  assertMemberNotSuspended(user);

  await runAtomicFinancialOperation(
    env,
    {

      operation: "REGISTRATION_PAYMENT_APPROVAL",

      recordId: paymentId,

      userId: payment.userId,

      amount: CONFIG.REGISTRATION_FEE,

      adminUid: admin.uid,

      adminEmail: admin.email

    }
  );

  await createNotification(

    env,

    payment.userId,

    "Registration approved",

    "Your 5,000 FC registration payment has been approved. Your account can now be activated.",

    "success",

    {
      paymentId
    }

  );

  await createAdminLog(
    env,
    admin,
    "REGISTRATION_PAYMENT_APPROVED",
    {
      paymentId,
      userId: payment.userId
    }
  );

  return {

    paymentId,

    status: "approved",

    registrationStatus: "approved",

    message:
      "Registration payment approved."

  };

}


/* =========================================================
   ADMIN REGISTRATION PAYMENT REJECTION
   ========================================================= */

async function rejectRegistrationPayment(
  env,
  admin,
  paymentId,
  reason
) {

  const payment = await dbGet(
    env,
    CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
    paymentId
  );

  assert(
    !!payment,
    "Registration payment not found.",
    404,
    "REGISTRATION_PAYMENT_NOT_FOUND"
  );

  assert(
    payment.status === "pending",
    "Registration payment has already been reviewed.",
    409,
    "REGISTRATION_PAYMENT_ALREADY_REVIEWED"
  );

  const rejectionReason = cleanString(
    reason,
    500
  );

  assert(
    rejectionReason.length >= 3,
    "A rejection reason is required."
  );

  await runAtomicFinancialOperation(
    env,
    {

      operation: "REGISTRATION_PAYMENT_REJECTION",

      recordId: paymentId,

      userId: payment.userId,

      amount: Number(payment.amount),

      adminUid: admin.uid,

      adminEmail: admin.email,

      rejectionReason

    }
  );

  await createNotification(

    env,

    payment.userId,

    "Registration payment rejected",

    `Your registration payment was rejected. Reason: ${rejectionReason}`,

    "warning",

    {
      paymentId
    }

  );

  await createAdminLog(
    env,
    admin,
    "REGISTRATION_PAYMENT_REJECTED",
    {
      paymentId,
      userId: payment.userId,
      reason: rejectionReason
    }
  );

  return {

    paymentId,

    status: "rejected",

    rejectionReason

  };

}


/* =========================================================
   END OF PART 4/7

   NEXT PART 5/7:

   WITHDRAWAL REQUESTS
   WITHDRAWAL APPROVAL
   WITHDRAWAL REJECTION
   WALLET RESERVATIONS
   REFUNDS
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 5/7

   WITHDRAWAL REQUESTS
   WALLET RESERVATIONS
   ADMIN WITHDRAWAL REVIEW
   REFUNDS
   MANUAL TRANSFER CONFIRMATION
   ========================================================= */


/* =========================================================
   WITHDRAWAL METHOD VALIDATION
   ========================================================= */

function validateWithdrawalMethod(method) {

  const value = cleanString(method, 50);

  assert(
    CONFIG.SUPPORTED_PAYMENT_METHODS.includes(value),
    "Unsupported withdrawal method.",
    400,
    "INVALID_WITHDRAWAL_METHOD"
  );

  return value;

}


/* =========================================================
   MEMBER WITHDRAWAL HISTORY
   ========================================================= */

async function getMemberWithdrawals(
  env,
  uid,
  limit = 50
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    {
      where: firestoreFieldEquals(
        "userId",
        uid
      ),
      limit: normalizeLimit(limit, 50)
    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN WITHDRAWAL LIST
   ========================================================= */

async function getAdminWithdrawals(
  env,
  limit = 100,
  status = null
) {

  let records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.WITHDRAWALS,
    {
      limit: normalizeLimit(limit, 100)
    }
  );

  if (status) {

    records = records.filter(
      item => item.status === status
    );

  }

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   MEMBER WITHDRAWAL REQUEST
   ========================================================= */

async function submitWithdrawal(
  env,
  member,
  data
) {

  const user = await getMemberProfile(
    env,
    member.uid
  );

  assertMemberActive(user);

  assert(
    isRegistrationApproved(user),
    "Your registration must be approved before requesting a withdrawal.",
    403,
    "REGISTRATION_NOT_APPROVED"
  );

  const amount = Number(data.amount);

  assert(
    validAmount(amount),
    "Enter a valid withdrawal amount."
  );

  assert(
    amount >= CONFIG.MIN_WITHDRAWAL,
    `The minimum withdrawal amount is ${CONFIG.MIN_WITHDRAWAL.toLocaleString()} FC.`,
    400,
    "WITHDRAWAL_BELOW_MINIMUM"
  );

  const method = validateWithdrawalMethod(
    data.method
  );

  const phone = normalizePhone(
    data.phone
  );

  assert(
    validPhone(phone),
    "Enter a valid mobile-money phone number."
  );

  const accountName = cleanString(
    data.accountName || user.fullName || user.name || "",
    100
  );

  assert(
    accountName.length >= 2,
    "Enter the recipient account name."
  );

  const id = generateId();

  const withdrawal = {

    id,

    userId: member.uid,

    memberName:
      user.fullName || user.name || "",

    email: user.email || "",

    amount,

    currency: "FC",

    method,

    phone,

    accountName,

    status: "pending",

    createdAt: nowISO(),

    updatedAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null,

    paidAt: null,

    paidBy: null,

    transferReference: null,

    rejectionReason: null

  };

  /*
   * Part 7 implements this operation atomically.
   *
   * It must:
   * - Read the current wallet balance.
   * - Confirm sufficient available balance.
   * - Create the pending withdrawal.
   * - Reserve/debit the requested amount once.
   * - Create one withdrawal ledger entry.
   *
   * The member must not receive an approved or paid
   * status merely because the request was submitted.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "WITHDRAWAL_REQUEST",

      recordId: id,

      userId: member.uid,

      amount,

      recordData: withdrawal

    }
  );

  await createNotification(

    env,

    member.uid,

    "Withdrawal request submitted",

    `Your withdrawal request for ${amount.toLocaleString()} FC has been submitted and is awaiting review.`,

    "withdrawal",

    {
      withdrawalId: id,
      amount
    }

  );

  return {

    withdrawalId: id,

    amount,

    status: "pending",

    message:
      "Your withdrawal request was submitted successfully."

  };

}


/* =========================================================
   ADMIN WITHDRAWAL APPROVAL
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

  assert(
    !!withdrawal,
    "Withdrawal request not found.",
    404,
    "WITHDRAWAL_NOT_FOUND"
  );

  assert(
    withdrawal.status === "pending",
    "This withdrawal has already been reviewed.",
    409,
    "WITHDRAWAL_ALREADY_REVIEWED"
  );

  /*
   * Approval does not mean money has been transferred.
   * The funds remain reserved until the administrator
   * records the actual mobile-money transfer.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "WITHDRAWAL_APPROVAL",

      recordId: withdrawalId,

      userId: withdrawal.userId,

      amount: Number(withdrawal.amount),

      adminUid: admin.uid,

      adminEmail: admin.email

    }
  );

  await createNotification(

    env,

    withdrawal.userId,

    "Withdrawal approved",

    `Your withdrawal of ${Number(withdrawal.amount).toLocaleString()} FC has been approved. The transfer is not yet confirmed.`,

    "success",

    {
      withdrawalId,
      amount: withdrawal.amount
    }

  );

  await createAdminLog(
    env,
    admin,
    "WITHDRAWAL_APPROVED",
    {
      withdrawalId,
      userId: withdrawal.userId,
      amount: withdrawal.amount
    }
  );

  return {

    withdrawalId,

    status: "approved",

    transferStatus: "not_paid",

    message:
      "Withdrawal approved. Complete the mobile-money transfer separately."

  };

}


/* =========================================================
   ADMIN WITHDRAWAL REJECTION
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

  assert(
    !!withdrawal,
    "Withdrawal request not found.",
    404,
    "WITHDRAWAL_NOT_FOUND"
  );

  assert(
    withdrawal.status === "pending" ||
    withdrawal.status === "approved",
    "This withdrawal cannot be rejected.",
    409,
    "WITHDRAWAL_NOT_REJECTABLE"
  );

  const rejectionReason = cleanString(
    reason,
    500
  );

  assert(
    rejectionReason.length >= 3,
    "A rejection reason is required."
  );

  /*
   * Part 7 implements the atomic refund operation.
   *
   * It must:
   * - Confirm the withdrawal is pending or approved.
   * - Confirm it has not been paid.
   * - Change status to rejected.
   * - Refund the reserved amount exactly once.
   * - Create one refund ledger entry.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "WITHDRAWAL_REJECTION",

      recordId: withdrawalId,

      userId: withdrawal.userId,

      amount: Number(withdrawal.amount),

      adminUid: admin.uid,

      adminEmail: admin.email,

      rejectionReason

    }
  );

  await createNotification(

    env,

    withdrawal.userId,

    "Withdrawal rejected",

    `Your withdrawal request was rejected. Reason: ${rejectionReason}. The reserved amount has been returned to your wallet.`,

    "warning",

    {
      withdrawalId,
      amount: withdrawal.amount
    }

  );

  await createAdminLog(
    env,
    admin,
    "WITHDRAWAL_REJECTED",
    {
      withdrawalId,
      userId: withdrawal.userId,
      amount: withdrawal.amount,
      reason: rejectionReason
    }
  );

  return {

    withdrawalId,

    status: "rejected",

    refundedAmount: Number(withdrawal.amount),

    rejectionReason

  };

}


/* =========================================================
   ADMIN MARK WITHDRAWAL AS PAID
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

  assert(
    !!withdrawal,
    "Withdrawal request not found.",
    404,
    "WITHDRAWAL_NOT_FOUND"
  );

  assert(
    withdrawal.status === "approved",
    "Only approved withdrawals can be marked as paid.",
    409,
    "WITHDRAWAL_NOT_APPROVED"
  );

  const reference = cleanString(
    transferReference,
    120
  );

  assert(
    reference.length >= 3,
    "Enter the actual mobile-money transfer reference.",
    400,
    "TRANSFER_REFERENCE_REQUIRED"
  );

  /*
   * This operation records the administrator's
   * confirmation of the external transfer.
   *
   * It does not send money automatically.
   * The administrator must complete the transfer
   * through the selected mobile-money provider first.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "WITHDRAWAL_MARK_PAID",

      recordId: withdrawalId,

      userId: withdrawal.userId,

      amount: Number(withdrawal.amount),

      adminUid: admin.uid,

      adminEmail: admin.email,

      transferReference: reference

    }
  );

  await createNotification(

    env,

    withdrawal.userId,

    "Withdrawal marked as paid",

    `Your withdrawal of ${Number(withdrawal.amount).toLocaleString()} FC has been marked as paid. Transfer reference: ${reference}`,

    "success",

    {
      withdrawalId,
      transferReference: reference
    }

  );

  await createAdminLog(
    env,
    admin,
    "WITHDRAWAL_MARKED_PAID",
    {
      withdrawalId,
      userId: withdrawal.userId,
      amount: withdrawal.amount,
      transferReference: reference
    }
  );

  return {

    withdrawalId,

    status: "paid",

    transferReference: reference,

    message:
      "Withdrawal recorded as paid."

  };

}


/* =========================================================
   MEMBER WALLET DETAILS
   ========================================================= */

async function getMemberWallet(
  env,
  uid
) {

  const user = await getMemberProfile(
    env,
    uid
  );

  const wallet = await getWalletSummary(
    env,
    user
  );

  const transactions = await getMemberTransactions(
    env,
    uid,
    30
  );

  const withdrawals = await getMemberWithdrawals(
    env,
    uid,
    30
  );

  const pendingWithdrawals = withdrawals.filter(
    item =>
      item.status === "pending" ||
      item.status === "approved"
  );

  const reservedAmount = pendingWithdrawals.reduce(
    (total, item) =>
      total + Number(item.amount || 0),
    0
  );

  return {

    ...wallet,

    reservedAmount,

    availableBalance: Math.max(
      0,
      Number(wallet.balance || 0)
    ),

    transactions,

    withdrawals

  };

}


/* =========================================================
   ADMIN FINANCIAL SUMMARY
   ========================================================= */

async function getAdminFinancialSummary(
  env
) {

  const [
    deposits,
    withdrawals,
    registrationPayments
  ] = await Promise.all([

    dbQuery(
      env,
      CONFIG.COLLECTIONS.DEPOSITS,
      { limit: 500 }
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.WITHDRAWALS,
      { limit: 500 }
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
      { limit: 500 }
    )

  ]);

  const sum = (items, status) =>
    items
      .filter(item => item.status === status)
      .reduce(
        (total, item) =>
          total + Number(item.amount || 0),
        0
      );

  return {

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
      ).length,

      approvedAmount: sum(
        deposits,
        "approved"
      )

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
      ).length,

      paidAmount: sum(
        withdrawals,
        "paid"
      )

    },

    registrationPayments: {

      total: registrationPayments.length,

      pending: registrationPayments.filter(
        item => item.status === "pending"
      ).length,

      approved: registrationPayments.filter(
        item => item.status === "approved"
      ).length,

      rejected: registrationPayments.filter(
        item => item.status === "rejected"
      ).length,

      approvedAmount: sum(
        registrationPayments,
        "approved"
      )

    }

  };

}


/* =========================================================
   END OF PART 5/7

   NEXT PART 6/7:

   REFERRAL SYSTEM
   THREE-LEVEL COMMISSIONS
   TASK SUBMISSIONS
   DAILY TASK LIMIT
   ENTERTAINMENT POINTS
   MEMBER MANAGEMENT
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 6/7

   REFERRAL SYSTEM
   THREE-LEVEL COMMISSIONS
   TASK SUBMISSIONS
   DAILY TASK LIMIT
   ENTERTAINMENT POINTS
   MEMBER MANAGEMENT
   ========================================================= */


/* =========================================================
   REFERRAL CONFIGURATION
   ========================================================= */

const REFERRAL_LEVEL_REWARDS = {
  1: 1500,
  2: 750,
  3: 300
};


/* =========================================================
   REFERRAL CODE GENERATION
   ========================================================= */

function generateReferralCode() {

  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  const bytes = new Uint8Array(12);

  crypto.getRandomValues(bytes);

  let code = "GT";

  for (const byte of bytes) {

    code += alphabet[
      byte % alphabet.length
    ];

  }

  return code;

}


/* =========================================================
   GET OR CREATE MEMBER REFERRAL CODE
   ========================================================= */

async function getOrCreateReferralCode(
  env,
  uid,
  user
) {

  const existing = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    {
      where: firestoreFieldEquals(
        "userId",
        uid
      ),
      limit: 5
    }
  );

  if (existing.length) {

    return existing[0];

  }

  let code = null;

  for (let attempt = 0; attempt < 5; attempt++) {

    const candidate = generateReferralCode();

    const matches = await dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRAL_CODES,
      {
        where: firestoreFieldEquals(
          "code",
          candidate
        ),
        limit: 1
      }
    );

    if (!matches.length) {

      code = candidate;

      break;

    }

  }

  assert(
    !!code,
    "Unable to generate a referral code. Please try again.",
    503,
    "REFERRAL_CODE_GENERATION_FAILED"
  );

  const id = generateId();

  const record = {

    id,

    userId: uid,

    code,

    memberName:
      user.fullName || user.name || "",

    createdAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    id,
    record
  );

  return record;

}


/* =========================================================
   FIND REFERRAL CODE
   ========================================================= */

async function findReferralCode(
  env,
  code
) {

  const normalized = cleanString(
    code,
    40
  ).toUpperCase();

  assert(
    normalized.length >= 4,
    "Enter a valid referral code."
  );

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRAL_CODES,
    {
      where: firestoreFieldEquals(
        "code",
        normalized
      ),
      limit: 2
    }
  );

  return records[0] || null;

}


/* =========================================================
   REFERRAL CHAIN
   ========================================================= */

async function getReferralChain(
  env,
  uid
) {

  const chain = [];

  const visited = new Set([uid]);

  let currentUid = uid;

  for (let level = 1; level <= 3; level++) {

    const user = await getMemberProfile(
      env,
      currentUid
    );

    if (!user || !user.referrerUid) {

      break;

    }

    const referrerUid = user.referrerUid;

    if (visited.has(referrerUid)) {

      break;

    }

    visited.add(referrerUid);

    const referrer = await getMemberProfile(
      env,
      referrerUid
    );

    if (!referrer) {

      break;

    }

    chain.push({

      level,

      userId: referrerUid,

      fullName:
        referrer.fullName ||
        referrer.name ||
        "",

      email: referrer.email || ""

    });

    currentUid = referrerUid;

  }

  return chain;

}


/* =========================================================
   REGISTER MEMBER REFERRAL
   ========================================================= */

async function registerMemberReferral(
  env,
  newUserUid,
  referralCode
) {

  const code = cleanString(
    referralCode,
    40
  ).toUpperCase();

  if (!code) {

    return null;

  }

  const referral = await findReferralCode(
    env,
    code
  );

  assert(
    !!referral,
    "The referral code does not exist.",
    400,
    "INVALID_REFERRAL_CODE"
  );

  assert(
    referral.userId !== newUserUid,
    "You cannot use your own referral code.",
    400,
    "SELF_REFERRAL_NOT_ALLOWED"
  );

  const existingUser = await getMemberProfile(
    env,
    newUserUid
  );

  assert(
    !existingUser.referrerUid,
    "A referral has already been assigned to this account.",
    409,
    "REFERRER_ALREADY_ASSIGNED"
  );

  const chain = await getReferralChain(
    env,
    referral.userId
  );

  assert(
    !chain.some(
      item => item.userId === newUserUid
    ),
    "This referral would create a referral cycle.",
    400,
    "REFERRAL_CYCLE"
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    newUserUid,
    {
      referrerUid: referral.userId,
      referralCodeUsed: code,
      referralAssignedAt: nowISO()
    }
  );

  const referralId = generateId();

  const referralRecord = {

    id: referralId,

    userId: newUserUid,

    referrerUid: referral.userId,

    referralCode: code,

    status: "registered",

    createdAt: nowISO()

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    referralId,
    referralRecord
  );

  return referralRecord;

}


/* =========================================================
   REFERRAL COMMISSION PROCESSING
   ========================================================= */

async function processReferralCommissions(
  env,
  activatedUserUid
) {

  const activatedUser = await getMemberProfile(
    env,
    activatedUserUid
  );

  assert(
    isRegistrationApproved(activatedUser),
    "Referral commissions require an approved registration.",
    409,
    "REGISTRATION_NOT_APPROVED"
  );

  const chain = await getReferralChain(
    env,
    activatedUserUid
  );

  const results = [];

  for (const referrer of chain) {

    const level = referrer.level;

    const amount =
      REFERRAL_LEVEL_REWARDS[level];

    if (!amount) {

      continue;

    }

    const commissionId =
      `${activatedUserUid}_L${level}`;

    /*
     * The atomic helper must:
     * - Verify that this commission does not exist.
     * - Verify the referred member is approved.
     * - Credit the referrer's referral wallet once.
     * - Create the commission record once.
     * - Create the transaction record once.
     *
     * Repeated activation calls must never duplicate
     * a commission.
     */

    const result = await runAtomicFinancialOperation(
      env,
      {

        operation: "REFERRAL_COMMISSION",

        recordId: commissionId,

        userId: referrer.userId,

        referredUserId: activatedUserUid,

        level,

        amount

      }
    );

    results.push({

      level,

      userId: referrer.userId,

      amount,

      status: result?.status || "processed"

    });

  }

  return results;

}


/* =========================================================
   MEMBER REFERRAL SUMMARY
   ========================================================= */

async function getMemberReferralSummary(
  env,
  uid
) {

  const user = await getMemberProfile(
    env,
    uid
  );

  const referralCode = await getOrCreateReferralCode(
    env,
    uid,
    user
  );

  const referrals = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRALS,
    {
      where: firestoreFieldEquals(
        "referrerUid",
        uid
      ),
      limit: 500
    }
  );

  const commissions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
    {
      where: firestoreFieldEquals(
        "userId",
        uid
      ),
      limit: 500
    }
  );

  const levels = {

    1: {
      count: 0,
      earnings: 0
    },

    2: {
      count: 0,
      earnings: 0
    },

    3: {
      count: 0,
      earnings: 0
    }

  };

  for (const commission of commissions) {

    const level = Number(commission.level);

    if (!levels[level]) {

      continue;

    }

    if (
      commission.status === "approved" ||
      commission.status === "completed"
    ) {

      levels[level].count++;

      levels[level].earnings +=
        Number(commission.amount || 0);

    }

  }

  const totalEarnings = commissions
    .filter(
      item =>
        item.status === "approved" ||
        item.status === "completed"
    )
    .reduce(
      (total, item) =>
        total + Number(item.amount || 0),
      0
    );

  return {

    referralCode: referralCode.code,

    referralCount: referrals.length,

    levels,

    totalEarnings,

    commissionRates: {
      level1: 1500,
      level2: 750,
      level3: 300
    },

    referrals: referrals.map(
      item => ({

        id: item.id,

        userId: item.userId,

        status: item.status,

        createdAt: item.createdAt

      })
    )

  };

}


/* =========================================================
   TASK DATE KEY
   ========================================================= */

function getUTCDateKey(date = new Date()) {

  return date.toISOString().slice(0, 10);

}


/* =========================================================
   DAILY TASK COUNT
   ========================================================= */

async function getDailyApprovedTaskCount(
  env,
  uid
) {

  const today = getUTCDateKey();

  const submissions = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    {
      where: firestoreFieldEquals(
        "userId",
        uid
      ),
      limit: 500
    }
  );

  return submissions.filter(
    item =>
      item.status === "approved" &&
      getUTCDateKey(
        new Date(item.reviewedAt || item.createdAt)
      ) === today
  ).length;

}


/* =========================================================
   AVAILABLE TASKS
   ========================================================= */

async function getAvailableTasks(
  env,
  uid
) {

  const tasks = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASKS,
    {
      limit: 200
    }
  );

  const dailyCount = await getDailyApprovedTaskCount(
    env,
    uid
  );

  return {

    dailyApprovedCount: dailyCount,

    dailyLimit: 3,

    remainingToday: Math.max(
      0,
      3 - dailyCount
    ),

    rewardPerTask: 50,

    tasks: tasks
      .filter(
        task => task.active === true
      )
      .map(
        task => ({

          id: task.id,

          title: task.title || "",

          description:
            task.description || "",

          category:
            task.category || "daily",

          rewardPoints: 50,

          active: true

        })
      )

  };

}


/* =========================================================
   MEMBER TASK SUBMISSION
   ========================================================= */

async function submitTask(
  env,
  member,
  data
) {

  const user = await getMemberProfile(
    env,
    member.uid
  );

  assertMemberActive(user);

  const taskId = cleanString(
    data.taskId,
    128
  );

  assert(
    taskId.length >= 3,
    "Invalid task."
  );

  const task = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASKS,
    taskId
  );

  assert(
    !!task && task.active === true,
    "This task is not available.",
    404,
    "TASK_NOT_AVAILABLE"
  );

  const dailyCount = await getDailyApprovedTaskCount(
    env,
    member.uid
  );

  assert(
    dailyCount < 3,
    "You have reached your daily limit of 3 approved tasks.",
    429,
    "DAILY_TASK_LIMIT_REACHED"
  );

  const existing = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    {
      where: firestoreAnd(
        firestoreFieldEquals(
          "userId",
          member.uid
        ),
        firestoreFieldEquals(
          "taskId",
          taskId
        )
      ),
      limit: 20
    }
  );

  const duplicate = existing.some(
    item =>
      item.status === "pending" ||
      item.status === "approved"
  );

  assert(
    !duplicate,
    "You have already submitted this task.",
    409,
    "TASK_ALREADY_SUBMITTED"
  );

  const proof = cleanString(
    data.proof || "",
    2000
  );

  const id = generateId();

  const submission = {

    id,

    userId: member.uid,

    taskId,

    taskTitle: task.title || "",

    rewardPoints: 50,

    proof,

    status: "pending",

    createdAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null,

    rejectionReason: null

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    id,
    submission
  );

  await createNotification(

    env,

    member.uid,

    "Task submitted",

    "Your task submission is awaiting review.",

    "task",

    {
      submissionId: id,
      taskId
    }

  );

  return {

    submissionId: id,

    taskId,

    status: "pending",

    rewardPoints: 50,

    message:
      "Your task submission has been received."

  };

}


/* =========================================================
   MEMBER TASK SUBMISSION HISTORY
   ========================================================= */

async function getMemberTaskSubmissions(
  env,
  uid,
  limit = 100
) {

  const records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    {
      where: firestoreFieldEquals(
        "userId",
        uid
      ),
      limit: normalizeLimit(limit, 100)
    }
  );

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN TASK SUBMISSION LIST
   ========================================================= */

async function getAdminTaskSubmissions(
  env,
  limit = 100,
  status = null
) {

  let records = await dbQuery(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    {
      limit: normalizeLimit(limit, 100)
    }
  );

  if (status) {

    records = records.filter(
      item => item.status === status
    );

  }

  return records.sort(
    (a, b) =>
      String(b.createdAt || "")
        .localeCompare(
          String(a.createdAt || "")
        )
  );

}


/* =========================================================
   ADMIN APPROVE TASK
   ========================================================= */

async function approveTaskSubmission(
  env,
  admin,
  submissionId
) {

  const submission = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId
  );

  assert(
    !!submission,
    "Task submission not found.",
    404,
    "TASK_SUBMISSION_NOT_FOUND"
  );

  assert(
    submission.status === "pending",
    "This task submission has already been reviewed.",
    409,
    "TASK_ALREADY_REVIEWED"
  );

  const user = await getMemberProfile(
    env,
    submission.userId
  );

  assertMemberNotSuspended(user);

  /*
   * Atomic helper must:
   * - Recheck the daily approved-task limit.
   * - Confirm the submission is still pending.
   * - Mark the submission approved.
   * - Add exactly 50 entertainment points.
   * - Create one points-ledger transaction.
   *
   * Entertainment points are not cash and cannot
   * be withdrawn or directly transferred.
   */

  await runAtomicFinancialOperation(
    env,
    {

      operation: "TASK_APPROVAL",

      recordId: submissionId,

      userId: submission.userId,

      amount: 50,

      points: 50,

      adminUid: admin.uid,

      adminEmail: admin.email

    }
  );

  await createNotification(

    env,

    submission.userId,

    "Task approved",

    "Your task has been approved. 50 entertainment points have been added to your account.",

    "success",

    {
      submissionId,
      points: 50
    }

  );

  await createAdminLog(
    env,
    admin,
    "TASK_APPROVED",
    {
      submissionId,
      userId: submission.userId,
      points: 50
    }
  );

  return {

    submissionId,

    status: "approved",

    pointsAwarded: 50

  };

}


/* =========================================================
   ADMIN REJECT TASK
   ========================================================= */

async function rejectTaskSubmission(
  env,
  admin,
  submissionId,
  reason
) {

  const submission = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId
  );

  assert(
    !!submission,
    "Task submission not found.",
    404,
    "TASK_SUBMISSION_NOT_FOUND"
  );

  assert(
    submission.status === "pending",
    "This task submission has already been reviewed.",
    409,
    "TASK_ALREADY_REVIEWED"
  );

  const rejectionReason = cleanString(
    reason,
    500
  );

  assert(
    rejectionReason.length >= 3,
    "A rejection reason is required."
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
    submissionId,
    {

      status: "rejected",

      reviewedAt: nowISO(),

      reviewedBy: admin.uid,

      rejectionReason

    }
  );

  await createNotification(

    env,

    submission.userId,

    "Task rejected",

    `Your task submission was rejected. Reason: ${rejectionReason}`,

    "warning",

    {
      submissionId
    }

  );

  await createAdminLog(
    env,
    admin,
    "TASK_REJECTED",
    {
      submissionId,
      userId: submission.userId,
      reason: rejectionReason
    }
  );

  return {

    submissionId,

    status: "rejected",

    rejectionReason

  };

}


/* =========================================================
   ADMIN CREATE TASK
   ========================================================= */

async function createAdminTask(
  env,
  admin,
  data
) {

  const title = cleanString(
    data.title,
    150
  );

  const description = cleanString(
    data.description,
    2000
  );

  const category = cleanString(
    data.category || "daily",
    50
  );

  assert(
    title.length >= 3,
    "Task title is required."
  );

  assert(
    description.length >= 5,
    "Task description is required."
  );

  const id = generateId();

  const task = {

    id,

    title,

    description,

    category,

    rewardPoints: 50,

    active: data.active !== false,

    createdAt: nowISO(),

    createdBy: admin.uid

  };

  await dbCreate(
    env,
    CONFIG.COLLECTIONS.TASKS,
    id,
    task
  );

  await createAdminLog(
    env,
    admin,
    "TASK_CREATED",
    {
      taskId: id,
      title
    }
  );

  return task;

}


/* =========================================================
   ADMIN UPDATE TASK STATUS
   ========================================================= */

async function updateAdminTaskStatus(
  env,
  admin,
  taskId,
  active
) {

  assert(
    typeof active === "boolean",
    "Task active status must be true or false."
  );

  const task = await dbGet(
    env,
    CONFIG.COLLECTIONS.TASKS,
    taskId
  );

  assert(
    !!task,
    "Task not found.",
    404,
    "TASK_NOT_FOUND"
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.TASKS,
    taskId,
    {

      active,

      updatedAt: nowISO(),

      updatedBy: admin.uid

    }
  );

  await createAdminLog(
    env,
    admin,
    active ? "TASK_ENABLED" : "TASK_DISABLED",
    {
      taskId
    }
  );

  return {

    taskId,

    active

  };

}


/* =========================================================
   ADMIN MEMBER LIST
   ========================================================= */

async function getAdminUsers(
  env,
  limit = 100,
  status = null
) {

  let users = await dbQuery(
    env,
    CONFIG.COLLECTIONS.USERS,
    {
      limit: normalizeLimit(limit, 100)
    }
  );

  if (status) {

    users = users.filter(
      user =>
        user.accountStatus === status ||
        user.status === status
    );

  }

  return users.map(publicMemberData);

}


/* =========================================================
   ADMIN MEMBER DETAILS
   ========================================================= */

async function getAdminUserDetails(
  env,
  uid
) {

  const user = await getMemberProfile(
    env,
    uid
  );

  assert(
    !!user,
    "Member not found.",
    404,
    "MEMBER_NOT_FOUND"
  );

  const [
    wallet,
    transactions,
    deposits,
    withdrawals,
    referrals,
    taskSubmissions,
    registrationPayments
  ] = await Promise.all([

    getWalletSummary(env, user),

    getMemberTransactions(
      env,
      uid,
      100
    ),

    getMemberDeposits(
      env,
      uid,
      100
    ),

    getMemberWithdrawals(
      env,
      uid,
      100
    ),

    dbQuery(
      env,
      CONFIG.COLLECTIONS.REFERRALS,
      {
        where: firestoreFieldEquals(
          "referrerUid",
          uid
        ),
        limit: 200
      }
    ),

    getMemberTaskSubmissions(
      env,
      uid,
      100
    ),

    getRegistrationPaymentHistory(
      env,
      uid
    )

  ]);

  return {

    user: publicMemberData(user),

    wallet,

    transactions,

    deposits,

    withdrawals,

    referrals,

    taskSubmissions,

    registrationPayments

  };

}


/* =========================================================
   ADMIN SUSPEND MEMBER
   ========================================================= */

async function suspendMember(
  env,
  admin,
  uid,
  reason
) {

  assert(
    uid !== admin.uid,
    "You cannot suspend your own administrator account.",
    403,
    "SELF_SUSPENSION_NOT_ALLOWED"
  );

  const user = await getMemberProfile(
    env,
    uid
  );

  assert(
    !!user,
    "Member not found.",
    404,
    "MEMBER_NOT_FOUND"
  );

  const suspensionReason = cleanString(
    reason,
    500
  );

  assert(
    suspensionReason.length >= 3,
    "A suspension reason is required."
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {

      accountStatus: "suspended",

      status: "suspended",

      suspensionReason,

      suspendedAt: nowISO(),

      suspendedBy: admin.uid,

      updatedAt: nowISO()

    }
  );

  await createNotification(

    env,

    uid,

    "Account suspended",

    `Your account has been suspended. Reason: ${suspensionReason}`,

    "warning",

    {}

  );

  await createAdminLog(
    env,
    admin,
    "MEMBER_SUSPENDED",
    {
      userId: uid,
      reason: suspensionReason
    }
  );

  return {

    userId: uid,

    accountStatus: "suspended"

  };

}


/* =========================================================
   ADMIN RESTORE MEMBER
   ========================================================= */

async function restoreMember(
  env,
  admin,
  uid
) {

  assert(
    uid !== admin.uid,
    "Invalid member identifier.",
    400
  );

  const user = await getMemberProfile(
    env,
    uid
  );

  assert(
    !!user,
    "Member not found.",
    404,
    "MEMBER_NOT_FOUND"
  );

  const canActivate =
    user.paymentStatus === "approved" &&
    user.registrationStatus === "approved";

  const newStatus = canActivate
    ? "active"
    : "pending";

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {

      accountStatus: newStatus,

      status: newStatus,

      suspensionReason: null,

      suspendedAt: null,

      suspendedBy: null,

      updatedAt: nowISO()

    }
  );

  await createNotification(

    env,

    uid,

    "Account status updated",

    "Your account suspension has been lifted. Your account status has been updated.",

    "success",

    {}

  );

  await createAdminLog(
    env,
    admin,
    "MEMBER_RESTORED",
    {
      userId: uid
    }
  );

  return {

    userId: uid,

    accountStatus: newStatus

  };

}


/* =========================================================
   ADMIN ACTIVATE APPROVED MEMBER
   ========================================================= */

async function activateApprovedMember(
  env,
  admin,
  uid
) {

  const user = await getMemberProfile(
    env,
    uid
  );

  assert(
    !!user,
    "Member not found.",
    404,
    "MEMBER_NOT_FOUND"
  );

  assert(
    !isMemberSuspended(user),
    "A suspended account cannot be activated.",
    403,
    "MEMBER_SUSPENDED"
  );

  assert(
    user.paymentStatus === "approved" &&
    user.registrationStatus === "approved",
    "Both registration payment and registration status must be approved.",
    409,
    "REGISTRATION_NOT_APPROVED"
  );

  await dbUpdateFields(
    env,
    CONFIG.COLLECTIONS.USERS,
    uid,
    {

      accountStatus: "active",

      status: "active",

      activatedAt: nowISO(),

      activatedBy: admin.uid,

      updatedAt: nowISO()

    }
  );

  const commissions =
    await processReferralCommissions(
      env,
      uid
    );

  await createNotification(

    env,

    uid,

    "Account activated",

    "Your GAEL TECH account is now active.",

    "success",

    {}

  );

  await createAdminLog(
    env,
    admin,
    "MEMBER_ACTIVATED",
    {
      userId: uid,
      referralCommissions: commissions.length
    }
  );

  return {

    userId: uid,

    accountStatus: "active",

    referralCommissions: commissions

  };

}


/* =========================================================
   END OF PART 6/7

   NEXT PART 7/7:

   ATOMIC FINANCIAL OPERATIONS
   WALLET CREDIT AND DEBIT
   FINAL API ROUTER
   HEALTH ENDPOINT
   CORS AND ERROR HANDLING
   EXPORT DEFAULT
   ========================================================= *//* =========================================================
   GAEL TECH WORKER v10.0
   PART 7/7

   FIRESTORE ATOMIC OPERATIONS
   WALLET MANAGEMENT
   FINAL API ROUTER
   HEALTH ENDPOINT
   CORS
   ERROR HANDLING
   EXPORT DEFAULT
   ========================================================= */


/* =========================================================
   FIRESTORE ATOMIC DOCUMENT HELPERS
   ========================================================= */

async function getAtomicDocument(
  env,
  collection,
  id
) {

  const path = firestoreDocumentURL(
    env,
    collection,
    id
  );

  try {

    const document = await firestoreRequest(
      env,
      "GET",
      path
    );

    if (!document || !document.fields) {
      return null;
    }

    return {

      name: document.name,

      updateTime: document.updateTime,

      data: {
        id,
        ...decodeFirestoreFields(
          document.fields
        )
      }

    };

  } catch (error) {

    if (
      error.status === 404 ||
      error.code === 404
    ) {

      return null;

    }

    throw error;

  }

}


/* =========================================================
   FIRESTORE ATOMIC UPDATE WRITE
   ========================================================= */

function makeAtomicUpdateWrite(
  snapshot,
  changes
) {

  const fields = encodeFirestoreFields(
    changes
  );

  return {

    update: {

      name: snapshot.name,

      fields

    },

    updateMask: {

      fieldPaths: Object.keys(changes)

    },

    currentDocument: {

      updateTime: snapshot.updateTime

    }

  };

}


/* =========================================================
   FIRESTORE ATOMIC CREATE WRITE
   ========================================================= */

function makeAtomicCreateWrite(
  collection,
  id,
  data,
  env
) {

  const name = firestoreDocumentURL(
    env,
    collection,
    id
  );

  return {

    update: {

      name,

      fields: encodeFirestoreFields(data)

    },

    currentDocument: {

      exists: false

    }

  };

}


/* =========================================================
   FIRESTORE ATOMIC COMMIT
   ========================================================= */

async function commitAtomicWrites(
  env,
  writes
) {

  assert(
    Array.isArray(writes) &&
    writes.length > 0,
    "No database operations were supplied.",
    500
  );

  const response = await firestoreRequest(
    env,
    "POST",
    `${CONFIG.FIRESTORE_BASE}:commit`,
    {
      writes
    }
  );

  return response;

}


/* =========================================================
   WALLET BALANCE HELPERS
   ========================================================= */

function getCashBalance(user) {

  return Math.max(
    0,
    Number(
      user.cashBalance ??
      user.balance ??
      user.balanceFc ??
      0
    )
  );

}


function getReferralBalance(user) {

  return Math.max(
    0,
    Number(
      user.referralBalance ??
      user.referralEarnings ??
      0
    )
  );

}


function getEntertainmentPoints(user) {

  return Math.max(
    0,
    Number(
      user.pointsBalance ??
      user.entertainmentPoints ??
      0
    )
  );

}


/* =========================================================
   ATOMIC FINANCIAL OPERATION
   ========================================================= */

async function runAtomicFinancialOperation(
  env,
  operation
) {

  const type = operation.operation;

  const recordId = cleanString(
    operation.recordId,
    160
  );

  const userId = cleanString(
    operation.userId,
    160
  );

  assert(
    recordId.length >= 3,
    "Invalid financial record identifier.",
    400
  );

  assert(
    userId.length >= 3,
    "Invalid member identifier.",
    400
  );

  const amount = Number(
    operation.amount || 0
  );

  const userSnapshot = await getAtomicDocument(
    env,
    CONFIG.COLLECTIONS.USERS,
    userId
  );

  assert(
    !!userSnapshot,
    "Member account not found.",
    404,
    "MEMBER_NOT_FOUND"
  );

  const user = userSnapshot.data;

  assert(
    !isMemberSuspended(user),
    "This account is suspended.",
    403,
    "MEMBER_SUSPENDED"
  );

  const writes = [];

  let result = {};

  const addTransaction = (
    transactionType,
    transactionAmount,
    description,
    relatedId
  ) => {

    const transactionId = generateId();

    writes.push(
      makeAtomicCreateWrite(
        CONFIG.COLLECTIONS.TRANSACTIONS,
        transactionId,
        {

          id: transactionId,

          userId,

          type: transactionType,

          amount: transactionAmount,

          currency: "FC",

          status: "completed",

          description,

          relatedId,

          createdAt: nowISO()

        },
        env
      )
    );

  };


  /* -------------------------------------------------------
     DEPOSIT APPROVAL
     ------------------------------------------------------- */

  if (type === "DEPOSIT_APPROVAL") {

    assert(
      validAmount(amount),
      "Invalid deposit amount."
    );

    const depositSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.DEPOSITS,
        recordId
      );

    assert(
      !!depositSnapshot,
      "Deposit not found.",
      404
    );

    assert(
      depositSnapshot.data.status === "pending",
      "Deposit has already been reviewed.",
      409,
      "DEPOSIT_ALREADY_REVIEWED"
    );

    const newBalance =
      getCashBalance(user) + amount;

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          cashBalance: newBalance,

          balance: newBalance,

          balanceFc: newBalance,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicUpdateWrite(
        depositSnapshot,
        {

          status: "approved",

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          updatedAt: nowISO()

        }
      )
    );

    addTransaction(
      "deposit",
      amount,
      "Approved deposit",
      recordId
    );

    result = {
      status: "approved",
      balance: newBalance
    };

  }


  /* -------------------------------------------------------
     DEPOSIT REJECTION
     ------------------------------------------------------- */

  else if (type === "DEPOSIT_REJECTION") {

    const depositSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.DEPOSITS,
        recordId
      );

    assert(
      !!depositSnapshot,
      "Deposit not found.",
      404
    );

    assert(
      depositSnapshot.data.status === "pending",
      "Deposit has already been reviewed.",
      409
    );

    writes.push(
      makeAtomicUpdateWrite(
        depositSnapshot,
        {

          status: "rejected",

          rejectionReason:
            operation.rejectionReason,

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          updatedAt: nowISO()

        }
      )
    );

    result = {
      status: "rejected"
    };

  }


  /* -------------------------------------------------------
     REGISTRATION PAYMENT APPROVAL
     ------------------------------------------------------- */

  else if (
    type === "REGISTRATION_PAYMENT_APPROVAL"
  ) {

    const paymentSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        recordId
      );

    assert(
      !!paymentSnapshot,
      "Registration payment not found.",
      404
    );

    assert(
      paymentSnapshot.data.status === "pending",
      "Registration payment has already been reviewed.",
      409
    );

    assert(
      Number(paymentSnapshot.data.amount) ===
      CONFIG.REGISTRATION_FEE,
      "Invalid registration payment amount.",
      400
    );

    writes.push(
      makeAtomicUpdateWrite(
        paymentSnapshot,
        {

          status: "approved",

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          paymentStatus: "approved",

          registrationStatus: "approved",

          updatedAt: nowISO()

        }
      )
    );

    result = {
      status: "approved",
      paymentStatus: "approved",
      registrationStatus: "approved"
    };

  }


  /* -------------------------------------------------------
     REGISTRATION PAYMENT REJECTION
     ------------------------------------------------------- */

  else if (
    type === "REGISTRATION_PAYMENT_REJECTION"
  ) {

    const paymentSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.REGISTRATION_PAYMENTS,
        recordId
      );

    assert(
      !!paymentSnapshot,
      "Registration payment not found.",
      404
    );

    assert(
      paymentSnapshot.data.status === "pending",
      "Registration payment has already been reviewed.",
      409
    );

    writes.push(
      makeAtomicUpdateWrite(
        paymentSnapshot,
        {

          status: "rejected",

          rejectionReason:
            operation.rejectionReason,

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          paymentStatus: "rejected",

          registrationStatus: "pending",

          updatedAt: nowISO()

        }
      )
    );

    result = {
      status: "rejected"
    };

  }


  /* -------------------------------------------------------
     WITHDRAWAL REQUEST
     ------------------------------------------------------- */

  else if (type === "WITHDRAWAL_REQUEST") {

    assert(
      validAmount(amount) &&
      amount >= CONFIG.MIN_WITHDRAWAL,
      "Invalid withdrawal amount.",
      400
    );

    assert(
      !isMemberSuspended(user),
      "Your account is suspended.",
      403
    );

    assert(
      isMemberActive(user) &&
      isRegistrationApproved(user),
      "Your account is not eligible for withdrawals.",
      403
    );

    const balance = getCashBalance(user);

    assert(
      balance >= amount,
      "Insufficient wallet balance.",
      400,
      "INSUFFICIENT_BALANCE"
    );

    const withdrawalSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS,
        recordId
      );

    assert(
      !withdrawalSnapshot,
      "Withdrawal request already exists.",
      409
    );

    const newBalance = balance - amount;

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          cashBalance: newBalance,

          balance: newBalance,

          balanceFc: newBalance,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicCreateWrite(
        CONFIG.COLLECTIONS.WITHDRAWALS,
        recordId,
        operation.recordData,
        env
      )
    );

    addTransaction(
      "withdrawal_reservation",
      -amount,
      "Withdrawal amount reserved",
      recordId
    );

    result = {
      status: "pending",
      balance: newBalance
    };

  }


  /* -------------------------------------------------------
     WITHDRAWAL APPROVAL
     ------------------------------------------------------- */

  else if (type === "WITHDRAWAL_APPROVAL") {

    const withdrawalSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS,
        recordId
      );

    assert(
      !!withdrawalSnapshot,
      "Withdrawal not found.",
      404
    );

    assert(
      withdrawalSnapshot.data.status === "pending",
      "Withdrawal has already been reviewed.",
      409
    );

    writes.push(
      makeAtomicUpdateWrite(
        withdrawalSnapshot,
        {

          status: "approved",

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          updatedAt: nowISO()

        }
      )
    );

    result = {
      status: "approved",
      transferStatus: "not_paid"
    };

  }


  /* -------------------------------------------------------
     WITHDRAWAL REJECTION AND REFUND
     ------------------------------------------------------- */

  else if (type === "WITHDRAWAL_REJECTION") {

    const withdrawalSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS,
        recordId
      );

    assert(
      !!withdrawalSnapshot,
      "Withdrawal not found.",
      404
    );

    const withdrawal =
      withdrawalSnapshot.data;

    assert(
      withdrawal.status === "pending" ||
      withdrawal.status === "approved",
      "Withdrawal cannot be rejected.",
      409
    );

    const refundAmount = Number(
      withdrawal.amount
    );

    assert(
      validAmount(refundAmount),
      "Invalid refund amount.",
      400
    );

    const newBalance =
      getCashBalance(user) + refundAmount;

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          cashBalance: newBalance,

          balance: newBalance,

          balanceFc: newBalance,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicUpdateWrite(
        withdrawalSnapshot,
        {

          status: "rejected",

          rejectionReason:
            operation.rejectionReason,

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          refundedAt: nowISO(),

          updatedAt: nowISO()

        }
      )
    );

    addTransaction(
      "withdrawal_refund",
      refundAmount,
      "Rejected withdrawal refund",
      recordId
    );

    result = {
      status: "rejected",
      refundedAmount: refundAmount,
      balance: newBalance
    };

  }


  /* -------------------------------------------------------
     WITHDRAWAL MARK PAID
     ------------------------------------------------------- */

  else if (type === "WITHDRAWAL_MARK_PAID") {

    const withdrawalSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.WITHDRAWALS,
        recordId
      );

    assert(
      !!withdrawalSnapshot,
      "Withdrawal not found.",
      404
    );

    assert(
      withdrawalSnapshot.data.status === "approved",
      "Only approved withdrawals can be marked paid.",
      409
    );

    const reference = cleanString(
      operation.transferReference,
      120
    );

    assert(
      reference.length >= 3,
      "Transfer reference is required."
    );

    writes.push(
      makeAtomicUpdateWrite(
        withdrawalSnapshot,
        {

          status: "paid",

          paidAt: nowISO(),

          paidBy: operation.adminUid || null,

          transferReference: reference,

          updatedAt: nowISO()

        }
      )
    );

    addTransaction(
      "withdrawal_paid",
      -Number(withdrawalSnapshot.data.amount),
      "Withdrawal transfer confirmed",
      recordId
    );

    result = {
      status: "paid",
      transferReference: reference
    };

  }


  /* -------------------------------------------------------
     REFERRAL COMMISSION
     ------------------------------------------------------- */

  else if (type === "REFERRAL_COMMISSION") {

    const level = Number(operation.level);

    const expectedAmount =
      REFERRAL_LEVEL_REWARDS[level];

    assert(
      expectedAmount &&
      Number(amount) === expectedAmount,
      "Invalid referral commission.",
      400
    );

    const commissionSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        recordId
      );

    if (commissionSnapshot) {

      return {
        status: "already_processed",
        amount: 0
      };

    }

    const referredUserId = cleanString(
      operation.referredUserId,
      160
    );

    const referredUser = await getMemberProfile(
      env,
      referredUserId
    );

    assert(
      !!referredUser &&
      isRegistrationApproved(referredUser),
      "Referred account is not approved.",
      409
    );

    const referralBalance =
      getReferralBalance(user) + amount;

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          referralBalance,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicCreateWrite(
        CONFIG.COLLECTIONS.REFERRAL_COMMISSIONS,
        recordId,
        {

          id: recordId,

          userId,

          referredUserId,

          level,

          amount,

          status: "approved",

          createdAt: nowISO()

        },
        env
      )
    );

    addTransaction(
      "referral_commission",
      amount,
      `Level ${level} referral commission`,
      recordId
    );

    result = {
      status: "processed",
      amount,
      referralBalance
    };

  }


  /* -------------------------------------------------------
     TASK APPROVAL
     ------------------------------------------------------- */

  else if (type === "TASK_APPROVAL") {

    const submissionSnapshot =
      await getAtomicDocument(
        env,
        CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
        recordId
      );

    assert(
      !!submissionSnapshot,
      "Task submission not found.",
      404
    );

    assert(
      submissionSnapshot.data.status === "pending",
      "Task submission has already been reviewed.",
      409
    );

    const points = Number(
      operation.points || 50
    );

    assert(
      points === 50,
      "Invalid task reward.",
      400
    );

    const today = getUTCDateKey();

    const submissions = await dbQuery(
      env,
      CONFIG.COLLECTIONS.TASK_SUBMISSIONS,
      {
        where: firestoreFieldEquals(
          "userId",
          userId
        ),
        limit: 500
      }
    );

    const approvedToday = submissions.filter(
      item =>
        item.status === "approved" &&
        getUTCDateKey(
          new Date(
            item.reviewedAt || item.createdAt
          )
        ) === today
    ).length;

    assert(
      approvedToday < 3,
      "The member has reached the daily task limit.",
      429,
      "DAILY_TASK_LIMIT_REACHED"
    );

    const newPoints =
      getEntertainmentPoints(user) + points;

    writes.push(
      makeAtomicUpdateWrite(
        userSnapshot,
        {

          pointsBalance: newPoints,

          entertainmentPoints: newPoints,

          updatedAt: nowISO()

        }
      )
    );

    writes.push(
      makeAtomicUpdateWrite(
        submissionSnapshot,
        {

          status: "approved",

          reviewedAt: nowISO(),

          reviewedBy: operation.adminUid || null,

          pointsAwarded: points

        }
      )
    );

    addTransaction(
      "task_points",
      points,
      "Approved task entertainment points",
      recordId
    );

    result = {
      status: "approved",
      pointsAwarded: points,
      pointsBalance: newPoints
    };

  }


  /* -------------------------------------------------------
     UNKNOWN OPERATION
     ------------------------------------------------------- */

  else {

    throw new APIError(
      "Unsupported financial operation.",
      400,
      "UNKNOWN_FINANCIAL_OPERATION"
    );

  }


  /* -------------------------------------------------------
     COMMIT ALL WRITES TOGETHER
     ------------------------------------------------------- */

  await commitAtomicWrites(
    env,
    writes
  );

  return result;

}


/* -----------------------------------------------------
       ADMIN OVERVIEW
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/overview"
    ) {

      return successResponse(
        await getAdminOverview(env)
      );

    }


    /* -----------------------------------------------------
       ADMIN USERS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/users"
    ) {

      const users = await getAdminUsers(
        env,
        getQueryParameter(
          request,
          "limit",
          "100"
        ),
        getQueryParameter(
          request,
          "status"
        )
      );

      return successResponse({
        users
      });

    }


    if (
      method === "GET" &&
      path.startsWith("/admin/users/")
    ) {

      const uid = path.split("/")[3];

      assert(
        !!uid,
        "Member ID is required."
      );

      const details =
        await getAdminUserDetails(
          env,
          uid
        );

      return successResponse(details);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/users/") &&
      path.endsWith("/status")
    ) {

      const uid = path.split("/")[3];

      const result =
        await updateAdminUserStatus(
          env,
          admin,
          uid,
          body
        );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN REGISTRATION PAYMENTS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/registration-payments"
    ) {

      const payments =
        await getAdminRegistrationPayments(
          env,
          getQueryParameter(
            request,
            "limit",
            "100"
          ),
          getQueryParameter(
            request,
            "status"
          )
        );

      return successResponse({
        payments
      });

    }


    if (
      method === "POST" &&
      path.startsWith(
        "/admin/registration-payments/"
      ) &&
      path.endsWith("/approve")
    ) {

      const paymentId = path.split("/")[3];

      const result =
        await approveRegistrationPayment(
          env,
          admin,
          paymentId
        );

      return successResponse(result);

    }


    if (
      method === "POST" &&
      path.startsWith(
        "/admin/registration-payments/"
      ) &&
      path.endsWith("/reject")
    ) {

      const paymentId = path.split("/")[3];

      const result =
        await rejectRegistrationPayment(
          env,
          admin,
          paymentId,
          body.reason
        );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN DEPOSITS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/deposits"
    ) {

      const deposits = await getAdminDeposits(
        env,
        getQueryParameter(
          request,
          "limit",
          "100"
        ),
        getQueryParameter(
          request,
          "status"
        )
      );

      return successResponse({
        deposits
      });

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/deposits/") &&
      path.endsWith("/approve")
    ) {

      const depositId = path.split("/")[3];

      const result = await approveDeposit(
        env,
        admin,
        depositId
      );

      return successResponse(result);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/deposits/") &&
      path.endsWith("/reject")
    ) {

      const depositId = path.split("/")[3];

      const result = await rejectDeposit(
        env,
        admin,
        depositId,
        body.reason
      );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN WITHDRAWALS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/withdrawals"
    ) {

      const withdrawals =
        await getAdminWithdrawals(
          env,
          getQueryParameter(
            request,
            "limit",
            "100"
          ),
          getQueryParameter(
            request,
            "status"
          )
        );

      return successResponse({
        withdrawals
      });

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/withdrawals/") &&
      path.endsWith("/approve")
    ) {

      const withdrawalId = path.split("/")[3];

      const result = await approveWithdrawal(
        env,
        admin,
        withdrawalId
      );

      return successResponse(result);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/withdrawals/") &&
      path.endsWith("/reject")
    ) {

      const withdrawalId = path.split("/")[3];

      const result = await rejectWithdrawal(
        env,
        admin,
        withdrawalId,
        body.reason
      );

      return successResponse(result);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/withdrawals/") &&
      path.endsWith("/paid")
    ) {

      const withdrawalId = path.split("/")[3];

      const result = await markWithdrawalPaid(
        env,
        admin,
        withdrawalId,
        body.transferReference
      );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN REFERRALS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/referrals"
    ) {

      const referrals = await getAdminReferrals(
        env,
        getQueryParameter(
          request,
          "limit",
          "200"
        )
      );

      return successResponse({
        referrals
      });

    }


    /* -----------------------------------------------------
       ADMIN TASKS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/tasks/submissions"
    ) {

      const submissions =
        await getAdminTaskSubmissions(
          env,
          getQueryParameter(
            request,
            "limit",
            "100"
          ),
          getQueryParameter(
            request,
            "status"
          )
        );

      return successResponse({
        submissions
      });

    }


    if (
      method === "POST" &&
      path === "/admin/tasks"
    ) {

      const task = await createAdminTask(
        env,
        admin,
        body
      );

      return successResponse(task);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/tasks/submissions/") &&
      path.endsWith("/approve")
    ) {

      const submissionId = path.split("/")[4];

      const result =
        await approveTaskSubmission(
          env,
          admin,
          submissionId
        );

      return successResponse(result);

    }


    if (
      method === "POST" &&
      path.startsWith("/admin/tasks/submissions/") &&
      path.endsWith("/reject")
    ) {

      const submissionId = path.split("/")[4];

      const result =
        await rejectTaskSubmission(
          env,
          admin,
          submissionId,
          body.reason
        );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN NOTIFICATIONS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/notifications"
    ) {

      const notifications =
        await getAdminNotifications(
          env,
          getQueryParameter(
            request,
            "limit",
            "100"
          )
        );

      return successResponse({
        notifications
      });

    }


    if (
      method === "POST" &&
      path === "/admin/notifications/broadcast"
    ) {

      const result =
        await createAdminBroadcast(
          env,
          admin,
          body
        );

      return successResponse(result);

    }


    /* -----------------------------------------------------
       ADMIN ACTIVITY LOGS
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/activity-logs"
    ) {

      const logs = await getAdminActivityLogs(
        env,
        getQueryParameter(
          request,
          "limit",
          "100"
        )
      );

      return successResponse({
        logs
      });

    }


    /* -----------------------------------------------------
       ADMIN FINANCIAL SUMMARY
       ----------------------------------------------------- */

    if (
      method === "GET" &&
      path === "/admin/financial-summary"
    ) {

      return successResponse(
        await getAdminFinancialSummary(env)
      );

    }

  }


  /* -------------------------------------------------------
     ROUTE NOT FOUND
     ------------------------------------------------------- */

  throw new APIError(
    "The requested API endpoint does not exist.",
    404,
    "ROUTE_NOT_FOUND"
  );

}


/* =========================================================
   CORS RESPONSE WRAPPER
   ========================================================= */

function applyResponseCors(
  response,
  request
) {

  const headers = new Headers(
    response.headers
  );

  const origin = request.headers.get(
    "Origin"
  );

  if (
    origin &&
    CONFIG.ALLOWED_ORIGINS.includes(origin)
  ) {

    headers.set(
      "Access-Control-Allow-Origin",
      origin
    );

    headers.set(
      "Access-Control-Allow-Credentials",
      "true"
    );

    headers.set(
      "Vary",
      "Origin"
    );

  }

  headers.set(
    "Access-Control-Allow-Methods",
    "GET, POST, PATCH, PUT, DELETE, OPTIONS"
  );

  headers.set(
    "Access-Control-Allow-Headers",
    "Authorization, Content-Type"
  );

  headers.set(
    "Access-Control-Max-Age",
    "86400"
  );

  return new Response(
    response.body,
    {
      status: response.status,
      statusText: response.statusText,
      headers
    }
  );

}


/* =========================================================
   FINAL WORKER ENTRY POINT
   ========================================================= */

const worker_default = {

  async fetch(
    request,
    env,
    ctx
  ) {

    const origin = request.headers.get(
      "Origin"
    );

    if (
      origin &&
      !CONFIG.ALLOWED_ORIGINS.includes(origin)
    ) {

      return errorResponse(
        new APIError(
          "Origin is not allowed.",
          403,
          "CORS_ORIGIN_DENIED"
        )
      );

    }

    if (request.method === "OPTIONS") {

      const response = handleOptions(
        request
      );

      return applyResponseCors(
        response,
        request
      );

    }

    try {

      const response = await handleRequest(
        request,
        env
      );

      return applyResponseCors(
        response,
        request
      );

    } catch (error) {

      console.error(
        "GAEL TECH API ERROR:",
        error
      );

      const response = errorResponse(
        error
      );

      return applyResponseCors(
        response,
        request
      );

    }

  }

};


export default worker_default;


/* =========================================================
   END OF GAEL TECH WORKER v10.0
   ALL 7 PARTS
   ========================================================= */
