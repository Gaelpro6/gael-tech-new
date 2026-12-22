// ============================================================
// GAEL TECH — COMPLETE CLOUDFLARE WORKER
// Version 13.0
// Firebase Authentication + Firestore REST API
// ============================================================

const CONFIG = {
  VERSION: "13.0",
  PROJECT_ID: "gael-tech",
  ADMIN_EMAIL: "gaelmpango080@gmail.com",
  ALLOWED_ORIGIN: "https://gaelpro1.github.io",

  REGISTRATION_FEE: 5000,
  MIN_WITHDRAWAL: 10000,

  TASK_REWARD: 50,
  DAILY_TASK_LIMIT: 3,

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

const FIRESTORE =
  `https://firestore.googleapis.com/v1/projects/${CONFIG.PROJECT_ID}/databases/(default)/documents`;

const TOKEN_URL = "https://oauth2.googleapis.com/token";

const FIREBASE_KEYS =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const ISSUER =
  `https://securetoken.google.com/${CONFIG.PROJECT_ID}`;

let googleTokenCache = null;
let firebaseKeysCache = null;

// ============================================================
// RESPONSE AND GENERAL UTILITIES
// ============================================================

function response(data, status = 200, request = null) {
  const origin = request?.headers.get("Origin") || "";

  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Vary": "Origin",
    "Access-Control-Allow-Origin":
      !origin || origin === CONFIG.ALLOWED_ORIGIN
        ? CONFIG.ALLOWED_ORIGIN
        : "null",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400"
  };

  return new Response(JSON.stringify(data), {
    status,
    headers
  });
}

function success(data = {}) {
  return { success: true, ...data };
}

function failure(message) {
  const error = new Error(message);
  return error;
}

function clean(value, max = 200) {
  return String(value ?? "").trim().slice(0, max);
}

function normalizeEmail(value) {
  return clean(value, 254).toLowerCase();
}

function normalizePhone(value) {
  return String(value ?? "").replace(/[^\d+]/g, "").slice(0, 20);
}

function money(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) {
    throw failure("Invalid amount.");
  }
  return Math.round(n);
}

function makeId() {
  return crypto.randomUUID();
}

function makeReferralCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(10));

  return "GT" + Array.from(bytes)
    .map(x => chars[x % chars.length])
    .join("");
}

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

function nowISO() {
  return new Date().toISOString();
}

async function readJSON(request, max = 20000) {
  const raw = await request.text();

  if (raw.length > max) {
    throw failure("Request is too large.");
  }

  try {
    return JSON.parse(raw || "{}");
  } catch {
    throw failure("Invalid JSON request.");
  }
}

function safeCollection(name) {
  if (!/^[A-Za-z][A-Za-z0-9_]{0,60}$/.test(name)) {
    throw failure("Invalid collection.");
  }
  return name;
}

function safeId(id) {
  const value = clean(id, 128);
  if (!value || value.includes("/")) {
    throw failure("Invalid document ID.");
  }
  return value;
}

// ============================================================
// BASE64 / CRYPTOGRAPHY
// ============================================================

function base64url(value) {
  const bytes = typeof value === "string"
    ? new TextEncoder().encode(value)
    : new Uint8Array(value);

  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64url(value) {
  let text = value.replace(/-/g, "+").replace(/_/g, "/");

  while (text.length % 4) text += "=";

  const binary = atob(text);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );
}

function decodePEM(value) {
  const cleanPEM = value
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(cleanPEM);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );
}

// ============================================================
// FIREBASE ID TOKEN VERIFICATION
// No email verification requirement.
// No phone verification requirement.
// ============================================================

async function loadFirebaseKeys() {
  if (
    firebaseKeysCache &&
    firebaseKeysCache.expiresAt > Date.now()
  ) {
    return firebaseKeysCache.keys;
  }

  const result = await fetch(FIREBASE_KEYS);

  if (!result.ok) {
    throw failure("Unable to retrieve Firebase security keys.");
  }

  const data = await result.json();

  firebaseKeysCache = {
    keys: data.keys || [],
    expiresAt: Date.now() + 3600000
  };

  return firebaseKeysCache.keys;
}

async function verifyFirebaseToken(token) {
  const parts = String(token).split(".");

  if (parts.length !== 3) {
    throw failure("Invalid authentication token.");
  }

  let header;
  let claims;

  try {
    header = JSON.parse(
      new TextDecoder().decode(decodeBase64url(parts[0]))
    );

    claims = JSON.parse(
      new TextDecoder().decode(decodeBase64url(parts[1]))
    );
  } catch {
    throw failure("Invalid authentication token.");
  }

  if (header.alg !== "RS256" || !header.kid) {
    throw failure("Invalid token algorithm.");
  }

  const keys = await loadFirebaseKeys();
  const jwk = keys.find(key => key.kid === header.kid);

  if (!jwk) {
    firebaseKeysCache = null;
    throw failure("Firebase signing key not found.");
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
    decodeBase64url(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!valid) {
    throw failure("Invalid authentication signature.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    claims.iss !== ISSUER ||
    claims.aud !== CONFIG.PROJECT_ID ||
    !claims.sub ||
    claims.sub.length > 128 ||
    !claims.exp ||
    claims.exp <= now ||
    !claims.iat ||
    claims.iat > now ||
    !claims.auth_time ||
    claims.auth_time > now
  ) {
    throw failure("Authentication session expired or invalid.");
  }

  return claims;
}

async function authenticate(request) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    throw failure("Authentication required.");
  }

  return verifyFirebaseToken(authorization.slice(7));
}

function isAdmin(claims) {
  return normalizeEmail(claims.email) === CONFIG.ADMIN_EMAIL;
}

function requireAdmin(claims) {
  if (!isAdmin(claims)) {
    throw failure("Administrator access denied.");
  }
}

// ============================================================
// FIRESTORE ENCODING AND DECODING
// ============================================================

function decodeValue(value) {
  if (!value) return null;

  if ("stringValue" in value) return value.stringValue;
  if ("integerValue" in value) return Number(value.integerValue);
  if ("doubleValue" in value) return value.doubleValue;
  if ("booleanValue" in value) return value.booleanValue;
  if ("timestampValue" in value) return value.timestampValue;
  if ("nullValue" in value) return null;

  if ("arrayValue" in value) {
    return (value.arrayValue.values || []).map(decodeValue);
  }

  if ("mapValue" in value) {
    return decodeFields(value.mapValue.fields || {});
  }

  return null;
}

function decodeFields(fields = {}) {
  const result = {};

  for (const [key, value] of Object.entries(fields)) {
    result[key] = decodeValue(value);
  }

  return result;
}

function encodeValue(value) {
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

  return { nullValue: null };
}

function encodeFields(data) {
  const result = {};

  for (const [key, value] of Object.entries(data)) {
    result[key] = encodeValue(value);
  }

  return result;
}

// ============================================================
// GOOGLE SERVICE ACCOUNT AUTHENTICATION
// Cloudflare secret: FIREBASE_SERVICE_ACCOUNT
// ============================================================

async function googleAccessToken(env) {
  if (
    googleTokenCache &&
    googleTokenCache.expiresAt > Date.now() + 60000
  ) {
    return googleTokenCache.token;
  }

  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw failure("Missing FIREBASE_SERVICE_ACCOUNT secret.");
  }

  let account;

  try {
    account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  } catch {
    throw failure("Invalid Firebase service account secret.");
  }

  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsigned =
    `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    decodePEM(account.private_key),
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
    new TextEncoder().encode(unsigned)
  );

  const assertion = `${unsigned}.${base64url(signature)}`;

  const result = await fetch(TOKEN_URL, {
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

  const data = await result.json();

  if (!result.ok || !data.access_token) {
    throw failure("Google service account authentication failed.");
  }

  googleTokenCache = {
    token: data.access_token,
    expiresAt: Date.now() + data.expires_in * 1000
  };

  return googleTokenCache.token;
}

// ============================================================
// FIRESTORE REST API
// ============================================================

async function firestore(env, path, options = {}) {
  const token = await googleAccessToken(env);

  const result = await fetch(`${FIRESTORE}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const raw = await result.text();

  let data = {};

  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    throw failure("Invalid Firestore response.");
  }

  if (!result.ok) {
    const error = failure(
      data.error?.message || "Firestore operation failed."
    );

    error.status = result.status;
    throw error;
  }

  return data;
}

async function getDoc(env, collection, id) {
  return firestore(
    env,
    `/${safeCollection(collection)}/${encodeURIComponent(safeId(id))}`
  );
}

async function getDocOrNull(env, collection, id) {
  try {
    return await getDoc(env, collection, id);
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

async function getAll(env, collection, limit = 500) {
  const result = [];
  let pageToken = "";

  do {
    let path =
      `/${safeCollection(collection)}?pageSize=${Math.min(limit, 100)}`;

    if (pageToken) {
      path += `&pageToken=${encodeURIComponent(pageToken)}`;
    }

    const data = await firestore(env, path);

    for (const document of data.documents || []) {
      result.push({
        id: document.name.split("/").pop(),
        ...decodeFields(document.fields || {})
      });

      if (result.length >= limit) break;
    }

    pageToken = result.length >= limit
      ? ""
      : data.nextPageToken || "";

  } while (pageToken);

  return result;
}

async function createDoc(env, collection, id, data) {
  return firestore(
    env,
    `/${safeCollection(collection)}?documentId=${encodeURIComponent(safeId(id))}`,
    {
      method: "POST",
      body: JSON.stringify({
        fields: encodeFields(data)
      })
    }
  );
}

async function patchDoc(env, collection, id, data, updateTime) {
  const fields = Object.keys(data);

  const query = fields
    .map(key => `updateMask.fieldPaths=${encodeURIComponent(key)}`)
    .join("&");

  const body = {
    fields: encodeFields(data)
  };

  if (updateTime) {
    body.currentDocument = { updateTime };
  }

  return firestore(
    env,
    `/${safeCollection(collection)}/${encodeURIComponent(safeId(id))}?${query}`,
    {
      method: "PATCH",
      body: JSON.stringify(body)
    }
  );
}

function docName(collection, id) {
  return `${FIRESTORE}/${safeCollection(collection)}/${encodeURIComponent(safeId(id))}`;
}

function updateWrite(collection, id, data, updateTime) {
  if (!updateTime) {
    throw failure(`Missing update time for ${collection}/${id}.`);
  }

  return {
    update: {
      name: docName(collection, id),
      fields: encodeFields(data)
    },
    updateMask: {
      fieldPaths: Object.keys(data)
    },
    currentDocument: { updateTime }
  };
}

function createWrite(collection, id, data) {
  return {
    update: {
      name: docName(collection, id),
      fields: encodeFields(data)
    },
    currentDocument: { exists: false }
  };
}

async function commit(env, writes) {
  if (!Array.isArray(writes) || !writes.length) {
    throw failure("No database changes to commit.");
  }

  if (writes.length > 450) {
    throw failure("Too many database changes.");
  }

  return firestore(env, ":commit", {
    method: "POST",
    body: JSON.stringify({ writes })
  });
}

function adminLog(action, targetId, email) {
  return createWrite("adminLogs", makeId(), {
    action,
    targetId: targetId || "",
    adminEmail: email,
    createdAt: nowISO()
  });
}

async function logAdmin(env, action, targetId, email) {
  await commit(env, [adminLog(action, targetId, email)]);
}

// ============================================================
// USER PROFILE AND ACCOUNT REGISTRATION
// ============================================================

async function registerMember(request, env, claims) {
  const body = await readJSON(request);

  const uid = safeId(claims.sub);
  const email = normalizeEmail(claims.email || body.email);
  const fullName = clean(body.fullName || body.name, 100);
  const phone = normalizePhone(body.phone);
  const sponsorCode = clean(
    body.sponsorCode || body.referralCode,
    40
  ).toUpperCase();

  if (!email || !email.includes("@")) {
    throw failure("A valid email address is required.");
  }

  if (fullName.length < 2) {
    throw failure("Enter your full name.");
  }

  if (phone.length < 8) {
    throw failure("Enter a valid phone number.");
  }

  if (normalizeEmail(claims.email) !== email) {
    throw failure("Authenticated email does not match registration.");
  }

  if (isAdmin(claims)) {
    throw failure("Administrator accounts cannot register as members.");
  }

  const existing = await getDocOrNull(env, "users", uid);

  if (existing) {
    throw failure("This account is already registered.");
  }

  let sponsorUid = "";

  if (sponsorCode) {
    const codeDoc = await getDocOrNull(
      env,
      "referralCodes",
      sponsorCode
    );

    if (!codeDoc) {
      throw failure("Invalid sponsor referral code.");
    }

    const code = decodeFields(codeDoc.fields || {});

    sponsorUid = clean(code.uid, 128);

    if (!code.active || !sponsorUid || sponsorUid === uid) {
      throw failure("Sponsor referral code is not valid.");
    }

    const sponsorDoc = await getDocOrNull(
      env,
      "users",
      sponsorUid
    );

    if (!sponsorDoc) {
      throw failure("Sponsor account not found.");
    }

    const sponsor = decodeFields(sponsorDoc.fields || {});

    if (
      sponsor.status !== "active" ||
      sponsor.paymentStatus !== "approved"
    ) {
      throw failure("Sponsor account is not active.");
    }
  }

  const referralCode = makeReferralCode();
  const now = nowISO();

  const user = {
    uid,
    email,
    fullName,
    name: fullName,
    phone,
    role: "member",

    status: "pending",
    registrationStatus: "pending",
    paymentStatus: "unpaid",

    balanceFc: 0,
    cashBalance: 0,
    referralEarnings: 0,

    pointsBalance: 0,
    entertainmentPoints: 0,

    tasksToday: 0,
    myReferralCode: referralCode,
    referralCode,

    sponsorCode,
    sponsorUid,

    createdAt: now,
    updatedAt: now
  };

  const writes = [
    createWrite("users", uid, user),
    createWrite("referralCodes", referralCode, {
      uid,
      active: true,
      createdAt: now
    })
  ];

  if (sponsorUid) {
    writes.push(
      createWrite("referrals", uid, {
        uid: sponsorUid,
        sponsorUid,
        referredUid: uid,
        sponsorCode,
        referralCode,
        fullName,
        email,
        status: "pending",
        createdAt: now
      })
    );
  }

  await commit(env, writes);

  return success({
    user,
    referralCode,
    status: "pending",
    paymentStatus: "unpaid",
    message: "Registration completed. Submit your registration payment."
  });
}

// ============================================================
// MEMBER ACCESS
// ============================================================

async function memberProfile(env, claims) {
  const uid = safeId(claims.sub);

  const document = await getDoc(env, "users", uid);
  const user = decodeFields(document.fields || {});

  if (user.status === "suspended") {
    throw failure("Your account has been suspended.");
  }

  return { document, user };
}

function requireActive(user) {
  if (
    user.status !== "active" ||
    user.paymentStatus !== "approved" ||
    user.registrationStatus !== "approved"
  ) {
    throw failure("Your account is pending registration payment approval.");
  }
}

async function getMemberDashboard(env, claims) {
  const { user } = await memberProfile(env, claims);

  const uid = claims.sub;

  const [transactions, referrals, commissions, submissions, notifications] =
    await Promise.all([
      getAll(env, "transactions"),
      getAll(env, "referrals"),
      getAll(env, "referralCommissions"),
      getAll(env, "taskSubmissions"),
      getAll(env, "notifications")
    ]);

  const myTransactions = transactions.filter(x => x.uid === uid);
  const myReferrals = referrals.filter(x => x.sponsorUid === uid);
  const myCommissions = commissions.filter(x => x.uid === uid);
  const mySubmissions = submissions.filter(x => x.uid === uid);
  const myNotifications = notifications.filter(
    x => !x.uid || x.uid === uid
  );

  const today = todayKey();

  const tasksToday = mySubmissions.filter(x =>
    String(x.createdAt || "").startsWith(today) &&
    ["pending", "approved"].includes(x.status)
  ).length;

  return success({
    user,
    profile: user,

    balanceFc: Number(user.balanceFc || 0),
    cashBalance: Number(user.balanceFc || 0),

    pointsBalance: Number(user.pointsBalance || 0),
    entertainmentPoints: Number(user.pointsBalance || 0),

    referralBalance: Number(user.referralEarnings || 0),
    referralEarnings: Number(user.referralEarnings || 0),

    tasksToday,
    referrals: myReferrals,
    referralCommissions: myCommissions,
    transactions: myTransactions,
    activities: myTransactions,
    taskSubmissions: mySubmissions,
    notifications: myNotifications
  });
}

// ============================================================
// MEMBER PROFILE UPDATE
// ============================================================

async function updateMemberProfile(request, env, claims) {
  const { document, user } = await memberProfile(env, claims);
  requireActive(user);

  const body = await readJSON(request);

  const fullName = clean(body.fullName || body.name, 100);

  if (fullName.length < 2) {
    throw failure("Enter a valid full name.");
  }

  const updated = {
    fullName,
    name: fullName,
    updatedAt: nowISO()
  };

  await patchDoc(
    env,
    "users",
    claims.sub,
    updated,
    document.updateTime
  );

  return success({
    message: "Profile updated.",
    profile: { ...user, ...updated }
  });
}

// ============================================================
// REGISTRATION PAYMENT SUBMISSION
// ============================================================

async function submitRegistrationPayment(request, env, claims) {
  const { user } = await memberProfile(env, claims);

  if (
    user.status !== "pending" ||
    !["unpaid", "rejected"].includes(user.paymentStatus)
  ) {
    throw failure("This account is not eligible for registration payment.");
  }

  const body = await readJSON(request);

  const paymentMethod = clean(body.paymentMethod, 40);
  const payerName = clean(body.payerName, 100);
  const payerPhone = normalizePhone(body.payerPhone || user.phone);
  const reference = clean(
    body.transactionReference || body.reference,
    120
  );

  if (!CONFIG.PAYMENT_METHODS.includes(paymentMethod)) {
    throw failure("Select a valid payment method.");
  }

  if (payerName.length < 2 || payerPhone.length < 8 || reference.length < 3) {
    throw failure("Complete all payment information.");
  }

  const uid = claims.sub;
  const existing = await getDocOrNull(
    env,
    "registrationPayments",
    uid
  );

  if (existing) {
    const previous = decodeFields(existing.fields || {});

    if (["pending", "approved"].includes(previous.status)) {
      throw failure("A registration payment has already been submitted.");
    }
  }

  const now = nowISO();

  const data = {
    uid,
    email: claims.email,
    fullName: user.fullName || user.name || "",
    amount: CONFIG.REGISTRATION_FEE,
    currency: "FC",
    paymentMethod,
    payerName,
    payerPhone,
    transactionReference: reference,
    status: "pending",
    submittedAt: now
  };

  if (existing) {
    await patchDoc(
      env,
      "registrationPayments",
      uid,
      data,
      existing.updateTime
    );
  } else {
    await createDoc(env, "registrationPayments", uid, data);
  }

  return success({
    status: "pending",
    amount: CONFIG.REGISTRATION_FEE,
    message: "Registration payment submitted for manual approval."
  });
}

// ============================================================
// TASK CATALOG
// ============================================================

async function getAvailableTasks(env, claims) {
  const { user } = await memberProfile(env, claims);
  requireActive(user);

  const tasks = await getAll(env, "tasks");

  const available = tasks.filter(task =>
    task.active !== false &&
    task.status !== "disabled"
  );

  return success({
    tasks: available,
    availableTasks: available.length,
    rewardPerTask: CONFIG.TASK_REWARD,
    dailyLimit: CONFIG.DAILY_TASK_LIMIT
  });
}

// ============================================================
// TASK SUBMISSION
// ============================================================

async function submitTask(request, env, claims) {
  const { user } = await memberProfile(env, claims);
  requireActive(user);

  const body = await readJSON(request);

  const taskId = safeId(body.taskId);
  const taskDocument = await getDocOrNull(env, "tasks", taskId);

  if (!taskDocument) {
    throw failure("Task not found.");
  }

  const task = decodeFields(taskDocument.fields || {});

  if (task.active === false || task.status === "disabled") {
    throw failure("This task is unavailable.");
  }

  const uid = claims.sub;
  const day = todayKey();
  const counterId = `${uid}_${day}`;

  const counterDocument = await getDocOrNull(
    env,
    "dailyTaskCounters",
    counterId
  );

  const counter = counterDocument
    ? decodeFields(counterDocument.fields || {})
    : { count: 0 };

  if (Number(counter.count || 0) >= CONFIG.DAILY_TASK_LIMIT) {
    throw failure("You have reached your daily task limit.");
  }

  const submissions = await getAll(env, "taskSubmissions");

  const duplicate = submissions.some(item =>
    item.uid === uid &&
    item.taskId === taskId &&
    String(item.createdAt || "").startsWith(day) &&
    ["pending", "approved"].includes(item.status)
  );

  if (duplicate) {
    throw failure("You have already submitted this task today.");
  }

  const now = nowISO();
  const submissionId = makeId();

  const submission = {
    uid,
    taskId,
    taskTitle: clean(task.title || task.name, 150),
    reward: CONFIG.TASK_REWARD,
    status: "pending",
    createdAt: now
  };

  const writes = [
    createWrite("taskSubmissions", submissionId, submission)
  ];

  const newCounter = {
    uid,
    date: day,
    count: Number(counter.count || 0) + 1,
    updatedAt: now
  };

  if (counterDocument) {
    writes.push(
      updateWrite(
        "dailyTaskCounters",
        counterId,
        newCounter,
        counterDocument.updateTime
      )
    );
  } else {
    writes.push(
      createWrite("dailyTaskCounters", counterId, newCounter)
    );
  }

  await commit(env, writes);

  return success({
    submissionId,
    status: "pending",
    reward: CONFIG.TASK_REWARD,
    message: "Task submitted for administrator review."
  });
}

// ============================================================
// ADMIN TASK REVIEW
// ============================================================

async function reviewTask(env, submissionId, decision, adminEmail) {
  if (!["approved", "rejected"].includes(decision)) {
    throw failure("Invalid task decision.");
  }

  const document = await getDoc(
    env,
    "taskSubmissions",
    submissionId
  );

  const submission = decodeFields(document.fields || {});

  if (submission.status !== "pending") {
    throw failure("This task has already been reviewed.");
  }

  const userDocument = await getDoc(env, "users", submission.uid);
  const user = decodeFields(userDocument.fields || {});

  const now = nowISO();

  const writes = [
    updateWrite("taskSubmissions", submissionId, {
      status: decision,
      reviewedAt: now,
      reviewedBy: adminEmail
    }, document.updateTime),
    adminLog(
      decision === "approved" ? "approveTask" : "rejectTask",
      submissionId,
      adminEmail
    )
  ];

  if (decision === "approved") {
    const points = Number(user.pointsBalance || 0);
    const newPoints = points + CONFIG.TASK_REWARD;

    writes.push(
      updateWrite("users", submission.uid, {
        pointsBalance: newPoints,
        entertainmentPoints: newPoints,
        updatedAt: now
      }, userDocument.updateTime),
      createWrite("pointsLedger", submissionId, {
        uid: submission.uid,
        type: "credit",
        amount: CONFIG.TASK_REWARD,
        source: "approved_task",
        taskId: submission.taskId,
        balanceAfter: newPoints,
        createdAt: now
      })
    );
  }

  await commit(env, writes);

  return success({
    message: `Task ${decision}.`,
    pointsAwarded: decision === "approved"
      ? CONFIG.TASK_REWARD
      : 0
  });
}

// ============================================================
// DEPOSIT REQUEST
// ============================================================

async function submitDeposit(request, env, claims) {
  const { user } = await memberProfile(env, claims);
  requireActive(user);

  const body = await readJSON(request);

  const amount = money(body.amount);
  const method = clean(body.paymentMethod || body.method, 40);
  const reference = clean(body.transactionReference || body.reference, 120);
  const payerPhone = normalizePhone(body.payerPhone || user.phone);

  if (amount <= 0) throw failure("Enter a valid deposit amount.");

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Invalid deposit payment method.");
  }

  if (reference.length < 3 || payerPhone.length < 8) {
    throw failure("Complete the deposit information.");
  }

  const id = makeId();
  const now = nowISO();

  await createDoc(env, "deposits", id, {
    uid: claims.sub,
    email: claims.email,
    amount,
    currency: "FC",
    paymentMethod: method,
    payerPhone,
    transactionReference: reference,
    status: "pending",
    createdAt: now
  });

  return success({
    depositId: id,
    status: "pending",
    message: "Deposit submitted for administrator review."
  });
}

// ============================================================
// WITHDRAWAL REQUEST
// ============================================================

async function submitWithdrawal(request, env, claims) {
  const { document, user } = await memberProfile(env, claims);
  requireActive(user);

  const body = await readJSON(request);

  const amount = money(body.amount);
  const method = clean(body.paymentMethod || body.method, 40);
  const phone = normalizePhone(body.phone || body.phoneNumber);
  const accountName = clean(body.accountName || user.fullName, 100);

  if (amount < CONFIG.MIN_WITHDRAWAL) {
    throw failure(
      `Minimum withdrawal is ${CONFIG.MIN_WITHDRAWAL} FC.`
    );
  }

  if (amount > Number(user.balanceFc || 0)) {
    throw failure("Insufficient wallet balance.");
  }

  if (!CONFIG.PAYMENT_METHODS.includes(method)) {
    throw failure("Invalid withdrawal method.");
  }

  if (phone.length < 8 || accountName.length < 2) {
    throw failure("Complete your withdrawal details.");
  }

  const id = makeId();
  const now = nowISO();

  const newBalance = Number(user.balanceFc || 0) - amount;

  await commit(env, [
    updateWrite("users", claims.sub, {
      balanceFc: newBalance,
      cashBalance: newBalance,
      updatedAt: now
    }, document.updateTime),

    createWrite("withdrawals", id, {
      uid: claims.sub,
      email: claims.email,
      amount,
      currency: "FC",
      paymentMethod: method,
      phone,
      accountName,
      status: "pending",
      createdAt: now
    }),

    createWrite("transactions", id, {
      uid: claims.sub,
      type: "withdrawal",
      amount,
      currency: "FC",
      status: "pending",
      description: "Withdrawal request",
      createdAt: now
    })
  ]);

  return success({
    withdrawalId: id,
    status: "pending",
    balanceFc: newBalance,
    message: "Withdrawal request submitted."
  });
}

// ============================================================
// ADMIN: REVIEW WITHDRAWAL
// ============================================================

async function reviewWithdrawal(env, id, decision, adminEmail, body = {}) {
  if (!["approved", "rejected"].includes(decision)) {
    throw failure("Invalid withdrawal decision.");
  }

  const document = await getDoc(env, "withdrawals", id);
  const withdrawal = decodeFields(document.fields || {});

  if (withdrawal.status !== "pending") {
    throw failure("Withdrawal has already been reviewed.");
  }

  const userDocument = await getDoc(env, "users", withdrawal.uid);
  const user = decodeFields(userDocument.fields || {});

  const now = nowISO();
  const writes = [];

  if (decision === "rejected") {
    const restored = Number(user.balanceFc || 0) +
      Number(withdrawal.amount || 0);

    writes.push(
      updateWrite("users", withdrawal.uid, {
        balanceFc: restored,
        cashBalance: restored,
        updatedAt: now
      }, userDocument.updateTime)
    );
  }

  writes.push(
    updateWrite("withdrawals", id, {
      status: decision,
      reviewedAt: now,
      reviewedBy: adminEmail,
      transferReference: decision === "approved"
        ? clean(body.transferReference, 120)
        : "",
      transferCompleted: decision === "approved"
        ? body.transferCompleted === true
        : false
    }, document.updateTime),

    adminLog(
      decision === "approved" ? "approveWithdrawal" : "rejectWithdrawal",
      id,
      adminEmail
    )
  );

  await commit(env, writes);

  return success({
    message: decision === "approved"
      ? "Withdrawal approved. This does not itself transfer money."
      : "Withdrawal rejected and amount returned to the member."
  });
}

// ============================================================
// ADMIN: REVIEW DEPOSIT
// ============================================================

async function reviewDeposit(env, id, decision, adminEmail) {
  if (!["approved", "rejected"].includes(decision)) {
    throw failure("Invalid deposit decision.");
  }

  const document = await getDoc(env, "deposits", id);
  const deposit = decodeFields(document.fields || {});

  if (deposit.status !== "pending") {
    throw failure("Deposit has already been reviewed.");
  }

  const userDocument = await getDoc(env, "users", deposit.uid);
  const user = decodeFields(userDocument.fields || {});

  const now = nowISO();

  const writes = [
    updateWrite("deposits", id, {
      status: decision,
      reviewedAt: now,
      reviewedBy: adminEmail
    }, document.updateTime),
    adminLog(
      decision === "approved" ? "approveDeposit" : "rejectDeposit",
      id,
      adminEmail
    )
  ];

  if (decision === "approved") {
    const amount = Number(deposit.amount || 0);
    const balance = Number(user.balanceFc || 0) + amount;

    writes.push(
      updateWrite("users", deposit.uid, {
        balanceFc: balance,
        cashBalance: balance,
        updatedAt: now
      }, userDocument.updateTime),

      createWrite("transactions", `deposit_${id}`, {
        uid: deposit.uid,
        type: "deposit",
        amount,
        currency: "FC",
        status: "completed",
        description: "Approved deposit",
        createdAt: now
      })
    );
  }

  await commit(env, writes);

  return success({
    message: `Deposit ${decision}.`
  });
}

// ============================================================
// ADMIN: REGISTRATION PAYMENT REVIEW
// ============================================================

async function reviewRegistration(env, uid, decision, adminEmail) {
  if (!["approved", "rejected"].includes(decision)) {
    throw failure("Invalid registration payment decision.");
  }

  const paymentDocument = await getDoc(
    env,
    "registrationPayments",
    uid
  );

  const payment = decodeFields(paymentDocument.fields || {});

  if (payment.status !== "pending") {
    throw failure("Registration payment has already been reviewed.");
  }

  if (
    Number(payment.amount) !== CONFIG.REGISTRATION_FEE ||
    payment.currency !== "FC" ||
    !payment.transactionReference
  ) {
    throw failure("Registration payment information is invalid.");
  }

  const userDocument = await getDoc(env, "users", uid);
  const user = decodeFields(userDocument.fields || {});

  if (
    user.status !== "pending" ||
    user.paymentStatus === "approved"
  ) {
    throw failure("Member is not eligible for registration approval.");
  }

  const now = nowISO();

  if (decision === "rejected") {
    await commit(env, [
      updateWrite("registrationPayments", uid, {
        status: "rejected",
        reviewedAt: now,
        reviewedBy: adminEmail
      }, paymentDocument.updateTime),

      updateWrite("users", uid, {
        status: "pending",
        paymentStatus: "rejected",
        registrationStatus: "pending",
        updatedAt: now
      }, userDocument.updateTime),

      adminLog("rejectRegistrationPayment", uid, adminEmail)
    ]);

    return success({
      message: "Registration payment rejected. Account remains pending."
    });
  }

  const writes = [
    updateWrite("registrationPayments", uid, {
      status: "approved",
      reviewedAt: now,
      reviewedBy: adminEmail
    }, paymentDocument.updateTime),

    updateWrite("users", uid, {
      status: "active",
      paymentStatus: "approved",
      registrationStatus: "approved",
      activatedAt: now,
      updatedAt: now
    }, userDocument.updateTime)
  ];

  // ----------------------------------------------------------
  // Referral commission processing
  // ----------------------------------------------------------

  const referralDocument = await getDocOrNull(
    env,
    "referrals",
    uid
  );

  const directSponsor = clean(user.sponsorUid, 128);

  if (directSponsor && !referralDocument) {
    throw failure("Referral relationship missing. Approval cancelled.");
  }

  if (referralDocument) {
    const referral = decodeFields(referralDocument.fields || {});

    if (
      referral.referredUid !== uid ||
      referral.sponsorUid !== directSponsor
    ) {
      throw failure("Referral relationship is inconsistent.");
    }

    writes.push(
      updateWrite("referrals", uid, {
        status: "approved",
        paymentApprovedAt: now,
        commissionsProcessed: true
      }, referralDocument.updateTime)
    );
  }

  let ancestorUid = directSponsor;
  const visited = new Set([uid]);
  const credited = [];

  for (let level = 1; level <= 3; level++) {
    if (!ancestorUid) break;

    if (visited.has(ancestorUid)) {
      throw failure("Circular referral relationship detected.");
    }

    visited.add(ancestorUid);

    const ancestorDocument = await getDocOrNull(
      env,
      "users",
      ancestorUid
    );

    if (!ancestorDocument) {
      throw failure("Referral sponsor not found.");
    }

    const ancestor = decodeFields(ancestorDocument.fields || {});
    const nextUid = clean(ancestor.sponsorUid, 128);

    const commissionId = `reg_${uid}_L${level}`;

    const existing = await getDocOrNull(
      env,
      "referralCommissions",
      commissionId
    );

    if (existing) {
      throw failure("Duplicate referral commission detected.");
    }

    if (
      ancestor.status === "active" &&
      ancestor.paymentStatus === "approved"
    ) {
      const amount = CONFIG.REFERRAL_COMMISSIONS[level];
      const oldBalance = Number(ancestor.balanceFc || 0);
      const oldReferral = Number(ancestor.referralEarnings || 0);

      const newBalance = oldBalance + amount;
      const newReferral = oldReferral + amount;

      writes.push(
        updateWrite("users", ancestorUid, {
          balanceFc: newBalance,
          cashBalance: newBalance,
          referralEarnings: newReferral,
          updatedAt: now
        }, ancestorDocument.updateTime),

        createWrite("referralCommissions", commissionId, {
          uid: ancestorUid,
          referredUid: uid,
          level,
          amount,
          currency: "FC",
          status: "credited",
          createdAt: now
        }),

        createWrite("transactions", commissionId, {
          uid: ancestorUid,
          type: "referral_commission",
          amount,
          currency: "FC",
          level,
          sourceUid: uid,
          status: "completed",
          description: `Level ${level} referral commission`,
          createdAt: now
        }),

        createWrite("ledger", commissionId, {
          uid: ancestorUid,
          type: "credit",
          category: "referral_commission",
          amount,
          currency: "FC",
          balanceBefore: oldBalance,
          balanceAfter: newBalance,
          referenceId: commissionId,
          createdAt: now
        })
      );

      credited.push({ uid: ancestorUid, level, amount });
    }

    ancestorUid = nextUid;
  }

  writes.push(adminLog("approveRegistrationPayment", uid, adminEmail));

  await commit(env, writes);

  return success({
    message: "Payment approved and member activated.",
    commissions: credited
  });
}

// ============================================================
// ADMIN USER MANAGEMENT
// ============================================================

async function suspendUser(env, uid, adminEmail) {
  const document = await getDoc(env, "users", uid);
  const user = decodeFields(document.fields || {});

  if (user.status === "suspended") {
    throw failure("User is already suspended.");
  }

  await commit(env, [
    updateWrite("users", uid, {
      status: "suspended",
      updatedAt: nowISO()
    }, document.updateTime),

    adminLog("suspendUser", uid, adminEmail)
  ]);

  return success({ message: "User suspended." });
}

async function restoreUser(env, uid, adminEmail) {
  const document = await getDoc(env, "users", uid);
  const user = decodeFields(document.fields || {});

  if (user.paymentStatus !== "approved") {
    throw failure("Cannot restore an account without approved registration payment.");
  }

  await commit(env, [
    updateWrite("users", uid, {
      status: "active",
      updatedAt: nowISO()
    }, document.updateTime),

    adminLog("restoreUser", uid, adminEmail)
  ]);

  return success({ message: "User restored." });
}

// ============================================================
// ADMIN NOTIFICATIONS
// ============================================================

async function createNotification(request, env, adminEmail) {
  const body = await readJSON(request);

  const title = clean(body.title, 150);
  const message = clean(body.message, 2000);
  const targetUid = clean(body.uid, 128);

  if (!title || !message) {
    throw failure("Notification title and message are required.");
  }

  const id = makeId();
  const now = nowISO();

  await commit(env, [
    createWrite("notifications", id, {
      title,
      message,
      uid: targetUid || "",
      audience: targetUid ? "user" : "all",
      createdBy: adminEmail,
      createdAt: now,
      read: false
    }),

    adminLog("createNotification", id, adminEmail)
  ]);

  return success({ notificationId: id });
}

// ============================================================
// MEMBER NOTIFICATION READ
// ============================================================

async function markNotificationRead(env, claims, id) {
  const document = await getDoc(env, "notifications", id);
  const notification = decodeFields(document.fields || {});

  if (notification.uid && notification.uid !== claims.sub) {
    throw failure("Notification access denied.");
  }

  await patchDoc(
    env,
    "notifications",
    id,
    {
      read: true,
      readAt: nowISO()
    },
    document.updateTime
  );

  return success({ message: "Notification marked as read." });
}

// ============================================================
// ADMIN OVERVIEW AND DATA
// ============================================================

async function adminOverview(env) {
  const [
    users,
    registrationPayments,
    deposits,
    withdrawals,
    referrals,
    commissions,
    tasks,
    submissions,
    notifications,
    adminLogs
  ] = await Promise.all([
    getAll(env, "users"),
    getAll(env, "registrationPayments"),
    getAll(env, "deposits"),
    getAll(env, "withdrawals"),
    getAll(env, "referrals"),
    getAll(env, "referralCommissions"),
    getAll(env, "tasks"),
    getAll(env, "taskSubmissions"),
    getAll(env, "notifications"),
    getAll(env, "adminLogs")
  ]);

  const activeUsers = users.filter(x => x.status === "active");
  const suspendedUsers = users.filter(x => x.status === "suspended");

  const totalBalance = users.reduce(
    (sum, user) => sum + Number(user.balanceFc || 0),
    0
  );

  const totalReferralEarnings = commissions
    .filter(x => x.status === "credited")
    .reduce((sum, x) => sum + Number(x.amount || 0), 0);

  return success({
    role: "admin",

    overview: {
      totalUsers: users.length,
      activeUsers: activeUsers.length,
      pendingUsers: users.filter(x => x.status === "pending").length,
      suspendedUsers: suspendedUsers.length,

      totalReferrals: referrals.length,

      pendingRegistrationPayments:
        registrationPayments.filter(x => x.status === "pending").length,

      pendingDeposits:
        deposits.filter(x => x.status === "pending").length,

      pendingWithdrawals:
        withdrawals.filter(x => x.status === "pending").length,

      totalBalance,
      totalReferralEarnings
    },

    users,
    registrationPayments,
    deposits,
    withdrawals,
    referrals,
    referralCommissions: commissions,
    tasks,
    taskSubmissions: submissions,
    notifications,
    adminLogs
  });
}

// ============================================================
// ADMIN TASK MANAGEMENT
// ============================================================

async function saveTask(request, env, adminEmail) {
  const body = await readJSON(request);

  const id = body.id ? safeId(body.id) : makeId();

  const title = clean(body.title || body.name, 150);
  const description = clean(body.description, 1000);

  if (!title) {
    throw failure("Task title is required.");
  }

  const existing = await getDocOrNull(env, "tasks", id);

  const data = {
    title,
    name: title,
    description,
    category: clean(body.category, 50),
    reward: CONFIG.TASK_REWARD,
    active: body.active !== false,
    status: body.active === false ? "disabled" : "active",
    updatedAt: nowISO()
  };

  if (existing) {
    await commit(env, [
      updateWrite("tasks", id, data, existing.updateTime),
      adminLog("updateTask", id, adminEmail)
    ]);
  } else {
    data.createdAt = nowISO();

    await commit(env, [
      createWrite("tasks", id, data),
      adminLog("createTask", id, adminEmail)
    ]);
  }

  return success({ taskId: id });
}

// ============================================================
// ADMIN ROUTER
// ============================================================

async function adminRouter(request, env, claims, path) {
  requireAdmin(claims);

  const email = normalizeEmail(claims.email);

  if (request.method === "GET") {
    if (path === "/admin" || path === "/admin/overview") {
      return adminOverview(env);
    }

    if (path.startsWith("/admin/")) {
      const collection = path.split("/")[2];

      const allowed = [
        "users",
        "registrationPayments",
        "deposits",
        "withdrawals",
        "referrals",
        "referralCommissions",
        "tasks",
        "taskSubmissions",
        "notifications",
        "adminLogs"
      ];

      if (!allowed.includes(collection)) {
        throw failure("Unknown admin collection.");
      }

      return success({
        [collection]: await getAll(env, collection)
      });
    }
  }

  if (request.method === "POST") {
    const body = await readJSON(request);

    const action = clean(body.action, 80);
    const uid = clean(body.uid || body.userId, 128);

    switch (action) {
      case "approveRegistrationPayment":
        return reviewRegistration(
          env,
          safeId(uid || body.paymentId),
          "approved",
          email
        );

      case "rejectRegistrationPayment":
        return reviewRegistration(
          env,
          safeId(uid || body.paymentId),
          "rejected",
          email
        );

      case "approveDeposit":
        return reviewDeposit(
          env,
          safeId(body.depositId),
          "approved",
          email
        );

      case "rejectDeposit":
        return reviewDeposit(
          env,
          safeId(body.depositId),
          "rejected",
          email
        );

      case "approveWithdrawal":
        return reviewWithdrawal(
          env,
          safeId(body.withdrawalId),
          "approved",
          email,
          body
        );

      case "rejectWithdrawal":
        return reviewWithdrawal(
          env,
          safeId(body.withdrawalId),
          "rejected",
          email,
          body
        );

      case "suspend":
      case "suspendUser":
        return suspendUser(env, safeId(uid), email);

      case "restore":
      case "restoreUser":
        return restoreUser(env, safeId(uid), email);

      case "approveTask":
        return reviewTask(
          env,
          safeId(body.submissionId || body.taskSubmissionId),
          "approved",
          email
        );

      case "rejectTask":
        return reviewTask(
          env,
          safeId(body.submissionId || body.taskSubmissionId),
          "rejected",
          email
        );

      case "saveTask":
      case "createTask":
      case "updateTask":
        return saveTask(request, env, email);

      case "createNotification":
        return createNotification(request, env, email);

      default:
        throw failure("Unknown administrator action.");
    }
  }

  throw failure("Method not allowed.");
}

// ============================================================
// MAIN ROUTER
// ============================================================

const worker = {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";

    if (origin && origin !== CONFIG.ALLOWED_ORIGIN) {
      return response({
        success: false,
        error: "Origin not allowed."
      }, 403, request);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": CONFIG.ALLOWED_ORIGIN,
          "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "86400",
          "Cache-Control": "no-store"
        }
      });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/health" && request.method === "GET") {
      return response({
        success: true,
        service: "GAEL TECH API",
        version: CONFIG.VERSION,
        status: "online",
        verificationRequired: false,
        features: [
          "firebase-authentication",
          "no-email-verification",
          "no-phone-verification",
          "member-registration",
          "member-profile",
          "member-dashboard",
          "registration-payments",
          "manual-registration-approval",
          "referral-commissions",
          "task-submissions",
          "daily-task-limit",
          "points-ledger",
          "deposit-requests",
          "withdrawal-requests",
          "admin-overview",
          "admin-user-management",
          "admin-task-management",
          "admin-notifications",
          "admin-activity-logs"
        ]
      }, 200, request);
    }

    try {
      if (path === "/" && request.method === "GET") {
        return response({
          success: true,
          service: "GAEL TECH API",
          version: CONFIG.VERSION
        }, 200, request);
      }

      // Every route below this point requires a valid Firebase ID token.
      const claims = await authenticate(request);

      // ------------------------------------------------------
      // ADMIN
      // ------------------------------------------------------

      if (path === "/admin" || path.startsWith("/admin/")) {
        const result = await adminRouter(
          request,
          env,
          claims,
          path
        );

        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // REGISTRATION
      // ------------------------------------------------------

      if (
        path === "/register" ||
        path === "/member/register"
      ) {
        if (request.method !== "POST") {
          throw failure("Method not allowed.");
        }

        const result = await registerMember(
          request,
          env,
          claims
        );

        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // MEMBER DASHBOARD
      // ------------------------------------------------------

      if (
        path === "/member" ||
        path === "/member/dashboard"
      ) {
        if (request.method !== "GET") {
          throw failure("Method not allowed.");
        }

        const result = await getMemberDashboard(
          env,
          claims
        );

        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // MEMBER PROFILE
      // ------------------------------------------------------

      if (path === "/member/profile") {
        if (request.method === "GET") {
          const { user } = await memberProfile(env, claims);

          return response(success({ profile: user, user }), 200, request);
        }

        if (request.method === "POST" || request.method === "PATCH") {
          const result = await updateMemberProfile(
            request,
            env,
            claims
          );

          return response(result, 200, request);
        }
      }

      // ------------------------------------------------------
      // REGISTRATION PAYMENT
      // ------------------------------------------------------

      if (
        path === "/registration-payment/submit" ||
        path === "/registration-payments/submit"
      ) {
        const result = await submitRegistrationPayment(
          request,
          env,
          claims
        );

        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // TASKS
      // ------------------------------------------------------

      if (path === "/tasks" || path === "/member/tasks") {
        if (request.method === "GET") {
          const result = await getAvailableTasks(env, claims);
          return response(result, 200, request);
        }

        if (request.method === "POST") {
          const result = await submitTask(request, env, claims);
          return response(result, 200, request);
        }
      }

      if (
        path === "/tasks/submit" ||
        path === "/task-submissions"
      ) {
        const result = await submitTask(request, env, claims);
        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // REFERRALS
      // ------------------------------------------------------

      if (path === "/referrals" && request.method === "GET") {
        const uid = claims.sub;

        const [referrals, commissions] = await Promise.all([
          getAll(env, "referrals"),
          getAll(env, "referralCommissions")
        ]);

        return response(success({
          referrals: referrals.filter(x => x.sponsorUid === uid),
          commissions: commissions.filter(x => x.uid === uid)
        }), 200, request);
      }

      // ------------------------------------------------------
      // TRANSACTIONS / ACTIVITY
      // ------------------------------------------------------

      if (
        path === "/transactions" ||
        path === "/activities"
      ) {
        const transactions = await getAll(env, "transactions");

        return response(success({
          transactions: transactions.filter(
            x => x.uid === claims.sub
          )
        }), 200, request);
      }

      // ------------------------------------------------------
      // DEPOSITS
      // ------------------------------------------------------

      if (path === "/deposits" && request.method === "POST") {
        const result = await submitDeposit(request, env, claims);
        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // WITHDRAWALS
      // ------------------------------------------------------

      if (
        path === "/withdrawals" &&
        request.method === "POST"
      ) {
        const result = await submitWithdrawal(
          request,
          env,
          claims
        );

        return response(result, 200, request);
      }

      // ------------------------------------------------------
      // NOTIFICATIONS
      // ------------------------------------------------------

      if (path === "/notifications" && request.method === "GET") {
        const notifications = await getAll(env, "notifications");

        return response(success({
          notifications: notifications.filter(
            x => !x.uid || x.uid === claims.sub
          )
        }), 200, request);
      }

      if (
        path.startsWith("/notifications/") &&
        path.endsWith("/read") &&
        request.method === "POST"
      ) {
        const id = path.split("/")[2];

        const result = await markNotificationRead(
          env,
          claims,
          safeId(id)
        );

        return response(result, 200, request);
      }

      return response({
        success: false,
        error: "Endpoint not found.",
        path
      }, 404, request);

    } catch (error) {
      const message = error?.message || "Internal server error.";

      const status =
        error.status ||
        (
          message.includes("Authentication") ||
          message.includes("token") ||
          message.includes("Administrator access")
            ? 401
            : message.includes("not found")
              ? 404
              : 400
        );

      return response({
        success: false,
        error: message
      }, status, request);
    }
  }
};

export default worker;
