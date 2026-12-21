// ======================================================
// GAEL TECH API
// VERSION 6.0
// PART 1 OF 3
// SECURITY + FIREBASE + FIRESTORE
// ======================================================


// ======================================================
// 1. PROJECT CONFIGURATION
// ======================================================

const PROJECT_ID = "gael-tech";

const ADMIN_EMAIL = "gaelmpango080@gmail.com";

const ALLOWED_ORIGIN = "https://gaelpro1.github.io";

const FIREBASE_ISSUER =
  `https://securetoken.google.com/${PROJECT_ID}`;

const FIREBASE_KEYS =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const GOOGLE_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

const FIRESTORE_URL =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

const API_VERSION = "6.0";


// ======================================================
// 2. TOKEN CACHES
// ======================================================

let googleTokenCache = null;
let firebaseKeysCache = null;


// ======================================================
// 3. GENERAL RESPONSE
// ======================================================

function json(data, status = 200, origin = ALLOWED_ORIGIN) {

  return new Response(JSON.stringify(data), {
    status,

    headers: {
      "Content-Type": "application/json",

      "Access-Control-Allow-Origin": origin,

      "Access-Control-Allow-Methods":
        "GET, POST, PATCH, OPTIONS",

      "Access-Control-Allow-Headers":
        "Authorization, Content-Type",

      "Access-Control-Max-Age": "86400",

      "Cache-Control": "no-store"
    }
  });

}


// ======================================================
// 4. BASE64URL UTILITIES
// ======================================================

function base64url(input) {

  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : new Uint8Array(input);

  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

}


function decodeBase64Url(value) {

  let text = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  while (text.length % 4) {
    text += "=";
  }

  const binary = atob(text);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );

}


function decodePem(pem) {

  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );

}


// ======================================================
// 5. FIREBASE PUBLIC KEY CACHE
// ======================================================

async function getFirebaseKeys() {

  if (
    firebaseKeysCache &&
    firebaseKeysCache.expiresAt > Date.now()
  ) {
    return firebaseKeysCache.keys;
  }

  const response = await fetch(FIREBASE_KEYS);

  if (!response.ok) {
    throw new Error(
      "Unable to retrieve Firebase security keys."
    );
  }

  const data = await response.json();

  firebaseKeysCache = {
    keys: data.keys || [],
    expiresAt: Date.now() + 3600000
  };

  return firebaseKeysCache.keys;

}


// ======================================================
// 6. VERIFY FIREBASE AUTHENTICATION TOKEN
// ======================================================

async function verifyFirebaseToken(token) {

  if (!token || typeof token !== "string") {
    throw new Error("Authentication token is missing.");
  }

  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid Firebase token.");
  }

  let header;
  let claims;

  try {

    header = JSON.parse(
      new TextDecoder().decode(
        decodeBase64Url(parts[0])
      )
    );

    claims = JSON.parse(
      new TextDecoder().decode(
        decodeBase64Url(parts[1])
      )
    );

  } catch {

    throw new Error("Invalid token format.");

  }

  if (
    header.alg !== "RS256" ||
    !header.kid
  ) {
    throw new Error("Invalid token signature algorithm.");
  }

  const keys = await getFirebaseKeys();

  const jwk = keys.find(
    key => key.kid === header.kid
  );

  if (!jwk) {
    throw new Error("Firebase signing key not found.");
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

  const validSignature = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    decodeBase64Url(parts[2]),
    new TextEncoder().encode(
      `${parts[0]}.${parts[1]}`
    )
  );

  if (!validSignature) {
    throw new Error("Firebase token verification failed.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    claims.iss !== FIREBASE_ISSUER ||
    claims.aud !== PROJECT_ID ||
    !claims.sub ||
    claims.sub.length > 128 ||
    !claims.exp ||
    claims.exp <= now ||
    !claims.iat ||
    claims.iat > now ||
    !claims.auth_time ||
    claims.auth_time > now
  ) {
    throw new Error("Invalid or expired authentication token.");
  }

  return claims;

}


// ======================================================
// 7. AUTHENTICATION MIDDLEWARE
// ======================================================

async function requireUser(request) {

  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {

    throw new Error("Authentication required.");

  }

  const token = authorization.slice(7);

  return await verifyFirebaseToken(token);

}


function requireAdmin(claims) {

  if (
    !claims ||
    claims.email !== ADMIN_EMAIL ||
    claims.email_verified !== true
  ) {

    throw new Error("Administrator access denied.");

  }

  return true;

}


// ======================================================
// 8. FIRESTORE VALUE DECODER
// ======================================================

function decodeFirestoreValue(value) {

  if (!value) return null;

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

  if ("timestampValue" in value) {
    return value.timestampValue;
  }

  if ("nullValue" in value) {
    return null;
  }

  if ("arrayValue" in value) {

    return (value.arrayValue.values || [])
      .map(decodeFirestoreValue);

  }

  if ("mapValue" in value) {

    return decodeFields(
      value.mapValue.fields || {}
    );

  }

  return null;

}


function decodeFields(fields = {}) {

  const result = {};

  for (const [key, value] of Object.entries(fields)) {

    result[key] = decodeFirestoreValue(value);

  }

  return result;

}


// ======================================================
// 9. FIRESTORE VALUE ENCODER
// ======================================================

function encodeFirestoreValue(value) {

  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {

    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };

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
        fields: encodeFields(value)
      }
    };

  }

  return { nullValue: null };

}


function encodeFields(data = {}) {

  const fields = {};

  for (const [key, value] of Object.entries(data)) {

    fields[key] = encodeFirestoreValue(value);

  }

  return fields;

}


// ======================================================
// 10. GOOGLE SERVICE ACCOUNT AUTHENTICATION
// ======================================================

async function getGoogleAccessToken(env) {

  if (
    googleTokenCache &&
    googleTokenCache.expiresAt > Date.now() + 60000
  ) {

    return googleTokenCache.token;

  }

  if (!env.FIREBASE_SERVICE_ACCOUNT) {

    throw new Error(
      "Missing FIREBASE_SERVICE_ACCOUNT secret."
    );

  }

  let serviceAccount;

  try {

    serviceAccount = JSON.parse(
      env.FIREBASE_SERVICE_ACCOUNT
    );

  } catch {

    throw new Error(
      "Invalid Firebase service account configuration."
    );

  }

  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: serviceAccount.client_email,

    scope:
      "https://www.googleapis.com/auth/datastore",

    aud: GOOGLE_TOKEN_URL,

    iat: now,

    exp: now + 3600
  };

  const unsignedToken =
    `${base64url(JSON.stringify(header))}.` +
    `${base64url(JSON.stringify(payload))}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    decodePem(serviceAccount.private_key),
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

  const assertion =
    `${unsignedToken}.${base64url(signature)}`;

  const response = await fetch(GOOGLE_TOKEN_URL, {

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

  });

  const result = await response.json();

  if (
    !response.ok ||
    !result.access_token
  ) {

    throw new Error(
      "Google service account authentication failed."
    );

  }

  googleTokenCache = {

    token: result.access_token,

    expiresAt:
      Date.now() + result.expires_in * 1000

  };

  return result.access_token;

}


// ======================================================
// 11. FIRESTORE REQUEST ENGINE
// ======================================================

async function firestoreRequest(
  env,
  path,
  options = {}
) {

  const accessToken =
    await getGoogleAccessToken(env);

  const response = await fetch(
    `${FIRESTORE_URL}${path}`,
    {

      ...options,

      headers: {

        Authorization:
          `Bearer ${accessToken}`,

        "Content-Type":
          "application/json",

        ...(options.headers || {})

      }

    }
  );

  const raw = await response.text();

  let result;

  try {

    result = raw
      ? JSON.parse(raw)
      : {};

  } catch {

    throw new Error(
      "Invalid Firestore response."
    );

  }

  if (!response.ok) {

    throw new Error(
      result.error?.message ||
      "Firestore request failed."
    );

  }

  return result;

}


// ======================================================
// 12. GET FIRESTORE DOCUMENT
// ======================================================

async function getDocument(
  env,
  collection,
  documentId
) {

  try {

    return await firestoreRequest(
      env,
      `/${collection}/${encodeURIComponent(documentId)}`
    );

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


// ======================================================
// 13. GET DOCUMENT DATA
// ======================================================

async function getDocumentData(
  env,
  collection,
  documentId
) {

  const document = await getDocument(
    env,
    collection,
    documentId
  );

  if (!document) return null;

  return {

    id: document.name.split("/").pop(),

    ...decodeFields(document.fields || {})

  };

}


// ======================================================
// 14. GET FIRESTORE COLLECTION
// ======================================================

async function getCollection(
  env,
  collection
) {

  const documents = [];

  let pageToken = "";

  do {

    let path =
      `/${collection}?pageSize=100`;

    if (pageToken) {

      path +=
        `&pageToken=${encodeURIComponent(pageToken)}`;

    }

    const result = await firestoreRequest(
      env,
      path
    );

    for (const document of result.documents || []) {

      documents.push({

        id: document.name.split("/").pop(),

        ...decodeFields(document.fields || {})

      });

    }

    pageToken =
      result.nextPageToken || "";

  } while (pageToken);

  return documents;

}


// ======================================================
// 15. CREATE FIRESTORE DOCUMENT
// ======================================================

async function createDocument(
  env,
  collection,
  documentId,
  data
) {

  const path =
    `/${collection}?documentId=${encodeURIComponent(documentId)}`;

  return await firestoreRequest(
    env,
    path,
    {

      method: "POST",

      body: JSON.stringify({

        fields: encodeFields(data)

      })

    }
  );

}


// ======================================================
// 16. UPDATE FIRESTORE DOCUMENT
// ======================================================

async function updateDocument(
  env,
  collection,
  documentId,
  data
) {

  const updateMask = Object.keys(data)
    .map(key =>
      `updateMask.fieldPaths=${encodeURIComponent(key)}`
    )
    .join("&");

  const path =
    `/${collection}/${encodeURIComponent(documentId)}?${updateMask}`;

  return await firestoreRequest(
    env,
    path,
    {

      method: "PATCH",

      body: JSON.stringify({

        fields: encodeFields(data)

      })

    }
  );

}


// ======================================================
// 17. DELETE FIRESTORE DOCUMENT
// ======================================================

async function deleteDocument(
  env,
  collection,
  documentId
) {

  return await firestoreRequest(
    env,
    `/${collection}/${encodeURIComponent(documentId)}`,
    {
      method: "DELETE"
    }
  );

}


// ======================================================
// 18. SHARED UTILITIES
// ======================================================

function makeId() {

  return crypto.randomUUID();

}


function nowISO() {

  return new Date().toISOString();

}


function numberValue(value) {

  const number = Number(value);

  return Number.isFinite(number)
    ? number
    : 0;

}


function normalizeStatus(value) {

  return String(value || "")
    .trim()
    .toLowerCase();

}


function isApproved(value) {

  return [
    "approved",
    "active",
    "completed",
    "success",
    "paid"
  ].includes(normalizeStatus(value));

}


function cleanText(value, maxLength = 2000) {

  return String(value || "")
    .trim()
    .slice(0, maxLength);

}


// ======================================================
// END OF PART 1
// WAIT FOR PART 2
// ======================================================// ======================================================
// GAEL TECH API
// VERSION 6.0
// PART 2 OF 3
// MEMBER + TASKS + REFERRALS
// ======================================================


// ======================================================
// 19. MEMBER PROFILE
// ======================================================

async function getMemberProfile(env, uid) {

  const profile = await getDocumentData(
    env,
    "users",
    uid
  );

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  return profile;
}


// ======================================================
// 20. MEMBER ACCOUNT SECURITY
// ======================================================

function validateMemberAccount(profile) {

  const status = normalizeStatus(profile.status);

  if (
    status === "suspended" ||
    status === "blocked"
  ) {
    throw new Error("Your account has been suspended.");
  }

  if (
    normalizeStatus(profile.paymentStatus) !== "approved" ||
    normalizeStatus(profile.registrationStatus) !== "approved" ||
    status !== "active"
  ) {
    throw new Error("Your account is awaiting activation.");
  }

}


// ======================================================
// 21. MEMBER COLLECTION DATA
// ======================================================

async function getMemberCollections(env, uid) {

  const [
    referrals,
    referralCommissions,
    withdrawals,
    transactions,
    ledger,
    taskSubmissions,
    registrationPayments
  ] = await Promise.all([

    getCollection(env, "referrals"),

    getCollection(env, "referralCommissions"),

    getCollection(env, "withdrawals"),

    getCollection(env, "transactions"),

    getCollection(env, "pointsLedger"),

    getCollection(env, "taskSubmissions"),

    getCollection(env, "registrationPayments")

  ]);

  const own = item =>
    item.uid === uid ||
    item.userId === uid ||
    item.memberId === uid;

  return {

    referrals: referrals.filter(item =>
      item.sponsorUid === uid ||
      item.referrerUid === uid ||
      item.parentUid === uid ||
      item.uid === uid
    ),

    referralCommissions:
      referralCommissions.filter(own),

    withdrawals:
      withdrawals.filter(own),

    transactions:
      transactions.filter(own),

    ledger:
      ledger.filter(own),

    taskSubmissions:
      taskSubmissions.filter(own),

    registrationPayment:
      registrationPayments.find(own) || null

  };

}


// ======================================================
// 22. MEMBER BALANCES
// ======================================================

function calculateMemberBalances(profile, data) {

  const cashBalance = numberValue(
    profile.cashBalance ??
    profile.balanceFc ??
    profile.walletBalance ??
    0
  );

  const pointsBalance = numberValue(
    profile.pointsBalance ??
    profile.entertainmentPoints ??
    profile.points ??
    0
  );

  const referralBalance = numberValue(
    profile.referralBalance ??
    profile.referralEarnings ??
    0
  );

  return {

    cashBalance,

    pointsBalance,

    referralBalance,

    currency: "FC",

    pointsAreCash: false

  };

}


// ======================================================
// 23. MEMBER DASHBOARD ENDPOINT
// GET /member
// ======================================================

async function handleGetMember(env, claims) {

  const uid = claims.sub;

  const profile = await getMemberProfile(
    env,
    uid
  );

  validateMemberAccount(profile);

  const data = await getMemberCollections(
    env,
    uid
  );

  const balances = calculateMemberBalances(
    profile,
    data
  );

  return {

    success: true,

    profile: {

      uid,

      name: profile.name || profile.fullName || "",

      fullName: profile.fullName || profile.name || "",

      email: claims.email || profile.email || "",

      phone: profile.phone || "",

      referralCode: profile.referralCode || "",

      status: profile.status || "",

      paymentStatus: profile.paymentStatus || "",

      registrationStatus:
        profile.registrationStatus || "",

      createdAt: profile.createdAt || null,

      photoURL: profile.photoURL || ""

    },

    balances,

    referrals: data.referrals,

    referralCommissions:
      data.referralCommissions,

    withdrawals: data.withdrawals,

    transactions: data.transactions,

    ledger: data.ledger,

    taskSubmissions:
      data.taskSubmissions,

    registrationPayment:
      data.registrationPayment

  };

}


// ======================================================
// 24. TASK CAMPAIGN COLLECTION
// ======================================================

async function getAvailableCampaigns(env) {

  const campaigns = await getCollection(
    env,
    "campaigns"
  );

  return campaigns.filter(campaign => {

    const status = normalizeStatus(
      campaign.status || "active"
    );

    return (
      campaign.active !== false &&
      campaign.enabled !== false &&
      ["active", "published", ""].includes(status)
    );

  });

}


// ======================================================
// 25. COUNT APPROVED TASKS TODAY
// ======================================================

function isToday(dateValue) {

  if (!dateValue) return false;

  const date = new Date(dateValue);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  const now = new Date();

  return (
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate()
  );

}


async function getApprovedTasksToday(env, uid) {

  const submissions = await getCollection(
    env,
    "taskSubmissions"
  );

  return submissions.filter(item => {

    const owner =
      item.uid ||
      item.userId ||
      item.memberId;

    const status = normalizeStatus(item.status);

    const date =
      item.reviewedAt ||
      item.approvedAt ||
      item.createdAt;

    return (
      owner === uid &&
      status === "approved" &&
      isToday(date)
    );

  }).length;

}


// ======================================================
// 26. TASKS ENDPOINT
// GET /tasks
// ======================================================

async function handleGetTasks(env, claims) {

  const uid = claims.sub;

  const profile = await getMemberProfile(
    env,
    uid
  );

  validateMemberAccount(profile);

  const [
    campaigns,
    submissions,
    approvedToday
  ] = await Promise.all([

    getAvailableCampaigns(env),

    getCollection(env, "taskSubmissions"),

    getApprovedTasksToday(env, uid)

  ]);

  const memberSubmissions = submissions.filter(item =>
    item.uid === uid ||
    item.userId === uid ||
    item.memberId === uid
  );

  return {

    success: true,

    campaigns: campaigns.map(campaign => ({

      id: campaign.id,

      title: campaign.title || campaign.name || "Task",

      description: campaign.description || "",

      instructions: campaign.instructions || "",

      type: campaign.type || campaign.category || "daily",

      status: campaign.status || "active",

      rewardPoints: 50

    })),

    limits: {

      maximumDaily: 3,

      approvedToday,

      remainingToday: Math.max(
        0,
        3 - approvedToday
      )

    },

    approvedToday,

    taskSubmissions: memberSubmissions

  };

}


// ======================================================
// 27. TASK SUBMISSION VALIDATION
// ======================================================

function validateTaskProof(proof) {

  if (typeof proof !== "string") {
    throw new Error("Task proof is required.");
  }

  const cleanProof = proof.trim();

  if (cleanProof.length < 3) {
    throw new Error("Please provide a valid task proof.");
  }

  if (cleanProof.length > 3000) {
    throw new Error("Task proof is too long.");
  }

  return cleanProof;

}


// ======================================================
// 28. TASK SUBMISSION ENDPOINT
// POST /tasks/submit
// ======================================================

async function handleSubmitTask(request, env, claims) {

  const uid = claims.sub;

  const profile = await getMemberProfile(
    env,
    uid
  );

  validateMemberAccount(profile);

  let body;

  try {

    body = await request.json();

  } catch {

    throw new Error("Invalid JSON request.");

  }

  const campaignId = cleanText(
    body.campaignId,
    150
  );

  const proof = validateTaskProof(body.proof);

  if (!campaignId) {
    throw new Error("Campaign ID is required.");
  }

  // Confirm that the campaign exists and is active.

  const campaign = await getDocumentData(
    env,
    "campaigns",
    campaignId
  );

  if (!campaign) {
    throw new Error("This task does not exist.");
  }

  const campaignStatus = normalizeStatus(
    campaign.status || "active"
  );

  if (
    campaign.active === false ||
    campaign.enabled === false ||
    !["active", "published", ""].includes(campaignStatus)
  ) {
    throw new Error("This task is no longer available.");
  }

  // Check the daily approval limit.

  const approvedToday = await getApprovedTasksToday(
    env,
    uid
  );

  if (approvedToday >= 3) {
    throw new Error(
      "You have reached the maximum of 3 approved tasks today."
    );
  }

  // Prevent duplicate submissions for the same campaign.

  const submissions = await getCollection(
    env,
    "taskSubmissions"
  );

  const existing = submissions.find(item => {

    const owner =
      item.uid ||
      item.userId ||
      item.memberId;

    return (
      owner === uid &&
      item.campaignId === campaignId &&
      ["pending", "approved"].includes(
        normalizeStatus(item.status)
      )
    );

  });

  if (existing) {
    throw new Error(
      "You have already submitted this task."
    );
  }

  const submissionId = makeId();

  const submission = {

    uid,

    userId: uid,

    campaignId,

    title: campaign.title || campaign.name || "Task",

    proof,

    status: "pending",

    rewardPoints: 50,

    createdAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null,

    adminNote: ""

  };

  await createDocument(
    env,
    "taskSubmissions",
    submissionId,
    submission
  );

  return {

    success: true,

    message:
      "Task submitted successfully. Waiting for administrator approval.",

    submission: {

      id: submissionId,

      campaignId,

      status: "pending",

      rewardPoints: 50

    }

  };

}


// ======================================================
// 29. REFERRAL COMMISSION CONFIGURATION
// ======================================================

const REFERRAL_COMMISSIONS = {

  1: 1500,

  2: 750,

  3: 300

};


// ======================================================
// 30. REFERRAL SUMMARY
// ======================================================

async function getReferralSummary(env, uid) {

  const [
    referrals,
    commissions
  ] = await Promise.all([

    getCollection(env, "referrals"),

    getCollection(env, "referralCommissions")

  ]);

  const memberReferrals = referrals.filter(item => {

    return (
      item.sponsorUid === uid ||
      item.referrerUid === uid ||
      item.parentUid === uid ||
      item.uid === uid
    );

  });

  const memberCommissions = commissions.filter(item => {

    return (
      item.uid === uid ||
      item.userId === uid ||
      item.memberId === uid
    );

  });

  const earned = memberCommissions
    .filter(item => isApproved(item.status))
    .reduce((total, item) => {

      return total + numberValue(
        item.amountFc ??
        item.amount ??
        0
      );

    }, 0);

  return {

    referrals: memberReferrals,

    referralCommissions: memberCommissions,

    referralBalance: earned

  };

}


// ======================================================
// 31. END OF PART 2
// WAIT FOR PART 3
// ======================================================// ======================================================
// GAEL TECH API
// VERSION 6.0
// PART 3 OF 3
// WITHDRAWALS + PAYMENTS + ADMIN + API ROUTER
// ======================================================


// ======================================================
// 32. FIRESTORE ATOMIC COMMIT
// ======================================================

async function firestoreCommit(env, writes) {

  const accessToken = await getGoogleAccessToken(env);

  const response = await fetch(
    `${FIRESTORE_URL}:commit`,
    {
      method: "POST",

      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },

      body: JSON.stringify({
        writes
      })
    }
  );

  const raw = await response.text();

  let result;

  try {
    result = raw ? JSON.parse(raw) : {};
  } catch {
    throw new Error("Invalid Firestore commit response.");
  }

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Firestore transaction failed."
    );
  }

  return result;
}


// ======================================================
// 33. FIRESTORE DOCUMENT PATH
// ======================================================

function firestoreDocumentPath(collection, id) {

  return `${FIRESTORE_URL}/${collection}/${encodeURIComponent(id)}`;

}


// ======================================================
// 34. MEMBER WITHDRAWAL REQUEST
// POST /withdrawals
// ======================================================

async function handleWithdrawalRequest(
  request,
  env,
  claims
) {

  const uid = claims.sub;

  const profileDocument = await getDocument(
    env,
    "users",
    uid
  );

  if (!profileDocument) {
    throw new Error("Member profile not found.");
  }

  const profile = decodeFields(
    profileDocument.fields || {}
  );

  validateMemberAccount(profile);

  let body;

  try {
    body = await request.json();
  } catch {
    throw new Error("Invalid JSON request.");
  }

  const amountFc = numberValue(body.amountFc);

  const paymentMethod = cleanText(
    body.paymentMethod,
    50
  );

  const phone = cleanText(body.phone, 40);

  const accountName = cleanText(
    body.accountName,
    150
  );

  if (
    !Number.isFinite(amountFc) ||
    amountFc < 10000
  ) {
    throw new Error(
      "Minimum withdrawal amount is 10,000 FC."
    );
  }

  if (
    !["Airtel Money", "M-Pesa", "Orange Money", "Afrimoney"]
      .includes(paymentMethod)
  ) {
    throw new Error("Invalid payment method.");
  }

  if (!phone || !accountName) {
    throw new Error(
      "Phone number and account name are required."
    );
  }

  const cashBalance = numberValue(
    profile.cashBalance ??
    profile.balanceFc ??
    profile.walletBalance ??
    0
  );

  if (amountFc > cashBalance) {
    throw new Error("Insufficient available balance.");
  }

  const newBalance = cashBalance - amountFc;

  const withdrawalId = makeId();

  const withdrawal = {

    uid,

    userId: uid,

    amountFc,

    paymentMethod,

    phone,

    accountName,

    status: "pending",

    createdAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null

  };

  // The user balance update and withdrawal creation
  // are committed together.
  // Firestore updateTime prevents overwriting a
  // profile changed since it was read.

  const balanceField =
    profile.cashBalance !== undefined
      ? "cashBalance"
      : profile.balanceFc !== undefined
        ? "balanceFc"
        : "walletBalance";

  const writes = [

    {
      update: {
        name: firestoreDocumentPath(
          "users",
          uid
        ),

        fields: encodeFields({
          [balanceField]: newBalance,
          updatedAt: nowISO()
        })
      },

      updateMask: {
        fieldPaths: [
          balanceField,
          "updatedAt"
        ]
      },

      currentDocument: {
        updateTime: profileDocument.updateTime
      }
    },

    {
      update: {
        name: firestoreDocumentPath(
          "withdrawals",
          withdrawalId
        ),

        fields: encodeFields(withdrawal)
      },

      currentDocument: {
        exists: false
      }
    }

  ];

  await firestoreCommit(env, writes);

  return {
    success: true,
    message: "Withdrawal request submitted successfully.",
    withdrawal: {
      id: withdrawalId,
      amountFc,
      status: "pending"
    }
  };

}


// ======================================================
// 35. ADMIN ACTIVITY LOG
// ======================================================

async function writeAdminLog(
  env,
  action,
  targetId,
  adminEmail
) {

  const logId = makeId();

  await createDocument(
    env,
    "adminLogs",
    logId,
    {
      action,
      targetId: targetId || "",
      adminEmail,
      createdAt: nowISO()
    }
  );

}


// ======================================================
// 36. ADMIN USER STATUS MANAGEMENT
// ======================================================

async function updateUserStatus(
  env,
  uid,
  status,
  adminEmail
) {

  if (!uid) {
    throw new Error("User ID is required.");
  }

  if (!["active", "suspended"].includes(status)) {
    throw new Error("Invalid user status.");
  }

  const document = await getDocument(
    env,
    "users",
    uid
  );

  if (!document) {
    throw new Error("User not found.");
  }

  const profile = decodeFields(
    document.fields || {}
  );

  if (
    status === "active" &&
    (
      normalizeStatus(profile.paymentStatus) !== "approved" ||
      normalizeStatus(profile.registrationStatus) !== "approved"
    )
  ) {
    throw new Error(
      "User cannot be activated before registration payment approval."
    );
  }

  await firestoreRequest(
    env,
    `/users/${encodeURIComponent(uid)}` +
    `?updateMask.fieldPaths=status` +
    `&updateMask.fieldPaths=updatedAt`,
    {
      method: "PATCH",

      body: JSON.stringify({
        fields: encodeFields({
          status,
          updatedAt: nowISO()
        }),

        currentDocument: {
          updateTime: document.updateTime
        }
      })
    }
  );

  await writeAdminLog(
    env,
    status === "suspended"
      ? "suspendUser"
      : "activateUser",
    uid,
    adminEmail
  );

  return {
    success: true,
    message: `User ${status} successfully.`
  };

}


// ======================================================
// 37. ADMIN WITHDRAWAL REVIEW
// ======================================================

async function reviewWithdrawal(
  env,
  withdrawalId,
  status,
  adminEmail
) {

  if (!withdrawalId) {
    throw new Error("Withdrawal ID is required.");
  }

  if (!["approved", "rejected"].includes(status)) {
    throw new Error("Invalid withdrawal status.");
  }

  const withdrawalDocument = await getDocument(
    env,
    "withdrawals",
    withdrawalId
  );

  if (!withdrawalDocument) {
    throw new Error("Withdrawal not found.");
  }

  const withdrawal = decodeFields(
    withdrawalDocument.fields || {}
  );

  if (normalizeStatus(withdrawal.status) !== "pending") {
    throw new Error(
      "This withdrawal has already been reviewed."
    );
  }

  const uid = withdrawal.uid || withdrawal.userId;

  if (!uid) {
    throw new Error("Withdrawal member ID is missing.");
  }

  const writes = [];

  if (status === "rejected") {

    const profileDocument = await getDocument(
      env,
      "users",
      uid
    );

    if (!profileDocument) {
      throw new Error("Member profile not found.");
    }

    const profile = decodeFields(
      profileDocument.fields || {}
    );

    const balanceField =
      profile.cashBalance !== undefined
        ? "cashBalance"
        : profile.balanceFc !== undefined
          ? "balanceFc"
          : "walletBalance";

    const currentBalance = numberValue(
      profile[balanceField]
    );

    const refundAmount = numberValue(
      withdrawal.amountFc
    );

    writes.push({

      update: {

        name: firestoreDocumentPath(
          "users",
          uid
        ),

        fields: encodeFields({
          [balanceField]: currentBalance + refundAmount,
          updatedAt: nowISO()
        })

      },

      updateMask: {
        fieldPaths: [
          balanceField,
          "updatedAt"
        ]
      },

      currentDocument: {
        updateTime: profileDocument.updateTime
      }

    });

  }

  writes.push({

    update: {

      name: firestoreDocumentPath(
        "withdrawals",
        withdrawalId
      ),

      fields: encodeFields({
        status,
        reviewedAt: nowISO(),
        reviewedBy: adminEmail
      })

    },

    updateMask: {
      fieldPaths: [
        "status",
        "reviewedAt",
        "reviewedBy"
      ]
    },

    currentDocument: {
      updateTime: withdrawalDocument.updateTime
    }

  });

  await firestoreCommit(env, writes);

  await writeAdminLog(
    env,
    status === "approved"
      ? "approveWithdrawal"
      : "rejectWithdrawal",
    withdrawalId,
    adminEmail
  );

  return {
    success: true,
    message: `Withdrawal ${status} successfully.`
  };

}


// ======================================================
// 38. REGISTRATION PAYMENT SUBMISSION
// POST /registration-payment
// ======================================================

async function handleRegistrationPayment(
  request,
  env,
  claims
) {

  const uid = claims.sub;

  const profile = await getMemberProfile(
    env,
    uid
  );

  if (normalizeStatus(profile.paymentStatus) === "approved") {
    throw new Error(
      "Your registration payment is already approved."
    );
  }

  let body;

  try {
    body = await request.json();
  } catch {
    throw new Error("Invalid JSON request.");
  }

  const paymentMethod = cleanText(
    body.paymentMethod,
    50
  );

  const phone = cleanText(body.phone, 40);

  const accountName = cleanText(
    body.accountName,
    150
  );

  const transactionReference = cleanText(
    body.transactionReference,
    150
  );

  const allowedMethods = [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ];

  if (!allowedMethods.includes(paymentMethod)) {
    throw new Error("Invalid payment method.");
  }

  if (!phone || !accountName || !transactionReference) {
    throw new Error(
      "Payment method, phone, account name and transaction reference are required."
    );
  }

  const existingPayments = await getCollection(
    env,
    "registrationPayments"
  );

  const existing = existingPayments.find(item =>
    (
      item.uid === uid ||
      item.userId === uid
    ) &&
    ["pending", "approved"].includes(
      normalizeStatus(item.status)
    )
  );

  if (existing) {
    throw new Error(
      "A registration payment is already being processed."
    );
  }

  const paymentId = makeId();

  const payment = {

    uid,

    userId: uid,

    amountFc: 5000,

    paymentMethod,

    phone,

    accountName,

    transactionReference,

    status: "pending",

    createdAt: nowISO(),

    reviewedAt: null,

    reviewedBy: null

  };

  await createDocument(
    env,
    "registrationPayments",
    paymentId,
    payment
  );

  return {
    success: true,
    message: "Registration payment submitted for review.",
    payment: {
      id: paymentId,
      amountFc: 5000,
      status: "pending"
    }
  };

}


// ======================================================
// 39. ADMIN REGISTRATION PAYMENT REVIEW
// ======================================================

async function reviewRegistrationPayment(
  env,
  paymentId,
  status,
  adminEmail
) {

  if (!["approved", "rejected"].includes(status)) {
    throw new Error("Invalid payment status.");
  }

  const paymentDocument = await getDocument(
    env,
    "registrationPayments",
    paymentId
  );

  if (!paymentDocument) {
    throw new Error("Registration payment not found.");
  }

  const payment = decodeFields(
    paymentDocument.fields || {}
  );

  if (normalizeStatus(payment.status) !== "pending") {
    throw new Error("This payment has already been reviewed.");
  }

  const uid = payment.uid || payment.userId;

  if (!uid) {
    throw new Error("Payment member ID is missing.");
  }

  const profileDocument = await getDocument(
    env,
    "users",
    uid
  );

  if (!profileDocument) {
    throw new Error("Member profile not found.");
  }

  const profile = decodeFields(
    profileDocument.fields || {}
  );

  const writes = [

    {

      update: {

        name: firestoreDocumentPath(
          "registrationPayments",
          paymentId
        ),

        fields: encodeFields({
          status,
          reviewedAt: nowISO(),
          reviewedBy: adminEmail
        })

      },

      updateMask: {
        fieldPaths: [
          "status",
          "reviewedAt",
          "reviewedBy"
        ]
      },

      currentDocument: {
        updateTime: paymentDocument.updateTime
      }

    },

    {

      update: {

        name: firestoreDocumentPath(
          "users",
          uid
        ),

        fields: encodeFields({

          paymentStatus: status,

          registrationStatus:
            status === "approved"
              ? "approved"
              : "pending",

          status:
            status === "approved"
              ? "active"
              : "pending",

          updatedAt: nowISO()

        })

      },

      updateMask: {
        fieldPaths: [
          "paymentStatus",
          "registrationStatus",
          "status",
          "updatedAt"
        ]
      },

      currentDocument: {
        updateTime: profileDocument.updateTime
      }

    }

  ];

  await firestoreCommit(env, writes);

  await writeAdminLog(
    env,
    status === "approved"
      ? "approveRegistrationPayment"
      : "rejectRegistrationPayment",
    paymentId,
    adminEmail
  );

  return {
    success: true,
    message: `Registration payment ${status}.`
  };

}


// ======================================================
// 40. ADMIN TASK REVIEW
// ======================================================

async function reviewTaskSubmission(
  env,
  submissionId,
  status,
  adminEmail,
  adminNote = ""
) {

  if (!["approved", "rejected"].includes(status)) {
    throw new Error("Invalid task review status.");
  }

  const submissionDocument = await getDocument(
    env,
    "taskSubmissions",
    submissionId
  );

  if (!submissionDocument) {
    throw new Error("Task submission not found.");
  }

  const submission = decodeFields(
    submissionDocument.fields || {}
  );

  if (normalizeStatus(submission.status) !== "pending") {
    throw new Error("This task has already been reviewed.");
  }

  const uid = submission.uid || submission.userId;

  if (!uid) {
    throw new Error("Task member ID is missing.");
  }

  const profileDocument = await getDocument(
    env,
    "users",
    uid
  );

  if (!profileDocument) {
    throw new Error("Member profile not found.");
  }

  const profile = decodeFields(
    profileDocument.fields || {}
  );

  const reward = 50;

  const pointsField =
    profile.pointsBalance !== undefined
      ? "pointsBalance"
      : profile.entertainmentPoints !== undefined
        ? "entertainmentPoints"
        : "points";

  const currentPoints = numberValue(
    profile[pointsField]
  );

  const writes = [

    {

      update: {

        name: firestoreDocumentPath(
          "taskSubmissions",
          submissionId
        ),

        fields: encodeFields({

          status,

          reviewedAt: nowISO(),

          reviewedBy: adminEmail,

          adminNote: cleanText(adminNote, 1000)

        })

      },

      updateMask: {
        fieldPaths: [
          "status",
          "reviewedAt",
          "reviewedBy",
          "adminNote"
        ]
      },

      currentDocument: {
        updateTime: submissionDocument.updateTime
      }

    }

  ];

  if (status === "approved") {

    const ledgerId = makeId();

    writes.push({

      update: {

        name: firestoreDocumentPath(
          "users",
          uid
        ),

        fields: encodeFields({

          [pointsField]: currentPoints + reward,

          updatedAt: nowISO()

        })

      },

      updateMask: {
        fieldPaths: [
          pointsField,
          "updatedAt"
        ]
      },

      currentDocument: {
        updateTime: profileDocument.updateTime
      }

    });

    writes.push({

      update: {

        name: firestoreDocumentPath(
          "pointsLedger",
          ledgerId
        ),

        fields: encodeFields({

          uid,

          userId: uid,

          submissionId,

          type: "task_reward",

          points: reward,

          status: "approved",

          createdAt: nowISO(),

          description: "Approved task reward"

        })

      },

      currentDocument: {
        exists: false
      }

    });

  }

  await firestoreCommit(env, writes);

  await writeAdminLog(
    env,
    status === "approved"
      ? "approveTask"
      : "rejectTask",
    submissionId,
    adminEmail
  );

  return {
    success: true,
    message: status === "approved"
      ? "Task approved. 50 points credited."
      : "Task rejected."
  };

}


// ======================================================
// 41. ADMIN DASHBOARD DATA
// GET /admin
// ======================================================

async function handleAdminGet(env, claims) {

  requireAdmin(claims);

  const [
    users,
    referrals,
    withdrawals,
    adminLogs,
    registrationPayments,
    taskSubmissions,
    transactions,
    referralCommissions
  ] = await Promise.all([

    getCollection(env, "users"),

    getCollection(env, "referrals"),

    getCollection(env, "withdrawals"),

    getCollection(env, "adminLogs"),

    getCollection(env, "registrationPayments"),

    getCollection(env, "taskSubmissions"),

    getCollection(env, "transactions"),

    getCollection(env, "referralCommissions")

  ]);

  return {

    success: true,

    users,

    referrals,

    withdrawals,

    adminLogs,

    registrationPayments,

    taskSubmissions,

    transactions,

    referralCommissions

  };

}


// ======================================================
// 42. ADMIN ACTION ROUTER
// POST /admin
// ======================================================

async function handleAdminPost(
  request,
  env,
  claims
) {

  requireAdmin(claims);

  let body;

  try {
    body = await request.json();
  } catch {
    throw new Error("Invalid JSON request.");
  }

  let result;

  switch (body.action) {

    case "suspend":

      result = await updateUserStatus(
        env,
        body.uid,
        "suspended",
        claims.email
      );

      break;


    case "activate":

      result = await updateUserStatus(
        env,
        body.uid,
        "active",
        claims.email
      );

      break;


    case "approveWithdrawal":

      result = await reviewWithdrawal(
        env,
        body.withdrawalId,
        "approved",
        claims.email
      );

      break;


    case "rejectWithdrawal":

      result = await reviewWithdrawal(
        env,
        body.withdrawalId,
        "rejected",
        claims.email
      );

      break;


    case "approveRegistrationPayment":

      result = await reviewRegistrationPayment(
        env,
        body.paymentId,
        "approved",
        claims.email
      );

      break;


    case "rejectRegistrationPayment":

      result = await reviewRegistrationPayment(
        env,
        body.paymentId,
        "rejected",
        claims.email
      );

      break;


    case "approveTask":

      result = await reviewTaskSubmission(
        env,
        body.submissionId,
        "approved",
        claims.email,
        body.adminNote
      );

      break;


    case "rejectTask":

      result = await reviewTaskSubmission(
        env,
        body.submissionId,
        "rejected",
        claims.email,
        body.adminNote      );

      break;


    case "rejectTask":

      result = await reviewTaskSubmission(
        env,
        body.submissionId,
        "rejected",
        claims.email,
        body.adminNote
      );

      break;


    default:

      throw new Error("Unknown administrator action.");

  }

  return result;

}


// ======================================================
// 43. MAIN API ROUTER
// ======================================================

async function handleApiRequest(
  request,
  env,
  pathname
) {

  const method = request.method;

  if (pathname === "/health" && method === "GET") {

    return json({

      success: true,

      service: "GAEL TECH API",

      version: API_VERSION,

      features: [

        "firebase-authentication",
        "admin-management",
        "member-profile",
        "member-wallet",
        "member-task-submissions",
        "daily-task-limits",
        "atomic-task-rewards",
        "points-ledger",
        "campaign-management",
        "registration-payment-submission",
        "registration-payment-review",
        "withdrawal-requests",
        "withdrawal-reservations",
        "withdrawal-refunds",
        "manual-withdrawal-payment-recording",
        "transaction-history"

      ]

    });

  }

  let claims;

  try {

    claims = await requireUser(request);

  } catch (error) {

    return json({

      success: false,

      error: error.message

    }, 401);

  }


  try {

    if (pathname === "/member" && method === "GET") {

      return json(
        await handleGetMember(env, claims)
      );

    }


    if (pathname === "/tasks" && method === "GET") {

      return json(
        await handleGetTasks(env, claims)
      );

    }


    if (
      pathname === "/tasks/submit" &&
      method === "POST"
    ) {

      return json(
        await handleSubmitTask(
          request,
          env,
          claims
        )
      );

    }


    if (
      pathname === "/withdrawals" &&
      method === "POST"
    ) {

      return json(
        await handleWithdrawalRequest(
          request,
          env,
          claims
        )
      );

    }


    if (
      pathname === "/registration-payment" &&
      method === "POST"
    ) {

      return json(
        await handleRegistrationPayment(
          request,
          env,
          claims
        )
      );

    }


    if (
      pathname === "/admin" &&
      method === "GET"
    ) {

      return json(
        await handleAdminGet(env, claims)
      );

    }


    if (
      pathname === "/admin" &&
      method === "POST"
    ) {

      return json(
        await handleAdminPost(
          request,
          env,
          claims
        )
      );

    }


    return json({

      success: false,

      error: "Endpoint not found."

    }, 404);

  } catch (error) {

    console.error(
      "GAEL TECH API error:",
      error.message
    );

    return json({

      success: false,

      error: error.message || "Internal server error."

    }, 400);

  }

}


// ======================================================
// 44. CLOUDFLARE WORKER ENTRY POINT
// ======================================================

export default {

  async fetch(request, env) {

    const origin =
      request.headers.get("Origin") || "";

    const allowedOrigin =
      origin === ALLOWED_ORIGIN
        ? origin
        : ALLOWED_ORIGIN;

    if (request.method === "OPTIONS") {

      return new Response(null, {

        status: 204,

        headers: {

          "Access-Control-Allow-Origin":
            allowedOrigin,

          "Access-Control-Allow-Methods":
            "GET, POST, PATCH, OPTIONS",

          "Access-Control-Allow-Headers":
            "Authorization, Content-Type",

          "Access-Control-Max-Age": "86400"

        }

      });

    }

    const url = new URL(request.url);

    const response = await handleApiRequest(
      request,
      env,
      url.pathname
    );

    const headers = new Headers(
      response.headers
    );

    headers.set(
      "Access-Control-Allow-Origin",
      allowedOrigin
    );

    return new Response(
      response.body,
      {
        status: response.status,
        headers
      }
    );

  }

};


// ======================================================
// END OF GAEL TECH WORKER v6.0
// ======================================================
    
