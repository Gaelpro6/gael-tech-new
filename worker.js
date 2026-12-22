/* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 1/7 — CORE SYSTEM
   ========================================================= */

const VERSION = "13.0";

const APP_NAME = "GAEL TECH";

const ALLOWED_ORIGIN =
    "https://gaelpro1.github.io";

const ADMIN_EMAIL =
    "gaelmpango080@gmail.com";

const FIREBASE_PROJECT_ID =
    "gael-tech";

const FIREBASE_API_KEY =
    "AIzaSyCgNAYXZJ0tlQtpvEQpvoY6t-UytmFP-mI";

/* =========================================================
   CORS CONFIGURATION
   ========================================================= */

function corsHeaders(origin) {

    return {
        "Access-Control-Allow-Origin":
            origin === ALLOWED_ORIGIN
                ? ALLOWED_ORIGIN
                : ALLOWED_ORIGIN,

        "Access-Control-Allow-Methods":
            "GET, POST, PATCH, PUT, DELETE, OPTIONS",

        "Access-Control-Allow-Headers":
            "Content-Type, Authorization",

        "Access-Control-Max-Age": "86400",

        "Vary": "Origin"
    };

}

/* =========================================================
   JSON RESPONSE
   ========================================================= */

function jsonResponse(data, status = 200, request = null) {

    const origin = request
        ? request.headers.get("Origin")
        : ALLOWED_ORIGIN;

    return new Response(
        JSON.stringify(data),
        {
            status,

            headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Cache-Control": "no-store",
                ...corsHeaders(origin)
            }
        }
    );

}

/* =========================================================
   ERROR RESPONSE
   ========================================================= */

function errorResponse(message, status = 400, request = null) {

    return jsonResponse(
        {
            success: false,
            error: message,
            version: VERSION
        },
        status,
        request
    );

}

/* =========================================================
   CORS PREFLIGHT
   ========================================================= */

function handleOptions(request) {

    return new Response(null, {
        status: 204,

        headers: corsHeaders(
            request.headers.get("Origin")
        )
    });

}

/* =========================================================
   REQUEST BODY
   ========================================================= */

async function readJSON(request) {

    try {

        return await request.json();

    } catch {

        throw new Error("Invalid JSON request body.");

    }

}

/* =========================================================
   FIREBASE CONFIGURATION
   ========================================================= */

function firebaseConfig() {

    return {

        projectId: FIREBASE_PROJECT_ID,

        apiKey: FIREBASE_API_KEY,

        authDomain:
            "gael-tech.firebaseapp.com",

        databaseURL:
            "https://gael-tech-default-rtdb.europe-west1.firebasedatabase.app",

        storageBucket:
            "gael-tech.firebasestorage.app"

    };

}

/* =========================================================
   FIREBASE ADMIN SERVICE ACCOUNT
   ========================================================= */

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
            "Invalid Firebase service account JSON."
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

    if (account.project_id !== FIREBASE_PROJECT_ID) {

        throw new Error(
            "Firebase project ID mismatch."
        );

    }

    return account;

}

/* =========================================================
   BASE64 URL ENCODING
   ========================================================= */

function base64UrlEncode(value) {

    const bytes = new TextEncoder().encode(value);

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
   FIREBASE PRIVATE KEY IMPORT
   ========================================================= */

async function importPrivateKey(privateKey) {

    const cleaned = privateKey
        .replace(/-----BEGIN PRIVATE KEY-----/g, "")
        .replace(/-----END PRIVATE KEY-----/g, "")
        .replace(/\s/g, "");

    const binary = atob(cleaned);

    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {

        bytes[i] = binary.charCodeAt(i);

    }

    return crypto.subtle.importKey(
        "pkcs8",
        bytes,
        {
            name: "RSASSA-PKCS1-v1_5",
            hash: "SHA-256"
        },
        false,
        ["sign"]
    );

}

/* =========================================================
   GOOGLE SERVICE ACCOUNT ACCESS TOKEN
   ========================================================= */

async function getGoogleAccessToken(env) {

    const account = getServiceAccount(env);

    const now = Math.floor(Date.now() / 1000);

    const header = {
        alg: "RS256",
        typ: "JWT"
    };

    const payload = {

        iss: account.client_email,

        scope:
            "https://www.googleapis.com/auth/datastore",

        aud:
            "https://oauth2.googleapis.com/token",

        iat: now,

        exp: now + 3600

    };

    const unsignedJWT =
        base64UrlEncode(JSON.stringify(header)) +
        "." +
        base64UrlEncode(JSON.stringify(payload));

    const privateKey =
        await importPrivateKey(account.private_key);

    const signature = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        privateKey,
        new TextEncoder().encode(unsignedJWT)
    );

    const signatureBytes = new Uint8Array(signature);

    let binary = "";

    for (const byte of signatureBytes) {

        binary += String.fromCharCode(byte);

    }

    const signedJWT =
        unsignedJWT +
        "." +
        btoa(binary)
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/g, "");

    const response = await fetch(
        "https://oauth2.googleapis.com/token",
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

    if (!response.ok || !result.access_token) {

        throw new Error(
            result.error_description ||
            result.error ||
            "Google access token request failed."
        );

    }

    return result.access_token;

}

/* =========================================================
   FIRESTORE BASE URL
   ========================================================= */

function firestoreBaseURL() {

    return (
        "https://firestore.googleapis.com/v1/projects/" +
        FIREBASE_PROJECT_ID +
        "/databases/(default)/documents"
    );

}

/* =========================================================
   FIRESTORE REQUEST
   ========================================================= */

async function firestoreRequest(
    env,
    path,
    options = {}
) {

    const accessToken =
        await getGoogleAccessToken(env);

    const response = await fetch(
        firestoreBaseURL() + path,
        {
            method: options.method || "GET",

            headers: {

                "Authorization":
                    "Bearer " + accessToken,

                "Content-Type":
                    "application/json"

            },

            body: options.body
                ? JSON.stringify(options.body)
                : undefined
        }
    );

    const text = await response.text();

    let result = {};

    try {

        result = text ? JSON.parse(text) : {};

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

/* =========================================================
   END PART 1/7
   NEXT: FIREBASE TOKEN VERIFICATION,
   USER AUTHORIZATION AND ADMIN SECURITY.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 2/7 — AUTHENTICATION & ADMIN SECURITY
   ========================================================= */

/* =========================================================
   FIREBASE ID TOKEN VERIFICATION
   ========================================================= */

async function verifyFirebaseToken(idToken) {

    if (!idToken || typeof idToken !== "string") {
        throw new Error("Authentication token is required.");
    }

    const response = await fetch(
        "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" +
        encodeURIComponent(FIREBASE_API_KEY),
        {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                idToken
            })
        }
    );

    const result = await response.json();

    if (!response.ok || !result.users?.length) {
        throw new Error("Invalid or expired Firebase session.");
    }

    const user = result.users[0];

    if (user.disabled) {
        throw new Error("This account has been disabled.");
    }

    return {
        uid: user.localId,
        email: (user.email || "").toLowerCase(),
        emailVerified: user.emailVerified === true,
        displayName: user.displayName || "",
        phoneNumber: user.phoneNumber || "",
        disabled: user.disabled === true
    };
}

/* =========================================================
   EXTRACT BEARER TOKEN
   ========================================================= */

function extractBearerToken(request) {

    const authorization =
        request.headers.get("Authorization") || "";

    if (!authorization.startsWith("Bearer ")) {
        throw new Error("Authorization token is missing.");
    }

    return authorization.substring(7).trim();
}

/* =========================================================
   AUTHENTICATE REQUEST
   ========================================================= */

async function authenticateRequest(request) {

    const idToken = extractBearerToken(request);

    const user = await verifyFirebaseToken(idToken);

    return {
        uid: user.uid,
        email: user.email,
        emailVerified: user.emailVerified,
        displayName: user.displayName,
        phoneNumber: user.phoneNumber
    };
}

/* =========================================================
   FIRESTORE VALUE DECODER
   ========================================================= */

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
        return (value.arrayValue.values || [])
            .map(decodeFirestoreValue);
    }

    if ("mapValue" in value) {
        return decodeFirestoreFields(
            value.mapValue.fields || {}
        );
    }

    if ("referenceValue" in value) {
        return value.referenceValue;
    }

    return null;
}

/* =========================================================
   DECODE FIRESTORE DOCUMENT
   ========================================================= */

function decodeFirestoreFields(fields = {}) {

    const output = {};

    for (const [key, value] of Object.entries(fields)) {
        output[key] = decodeFirestoreValue(value);
    }

    return output;
}

/* =========================================================
   GET FIRESTORE DOCUMENT
   ========================================================= */

async function getFirestoreDocument(
    env,
    collection,
    documentId
) {

    const safeCollection = encodeURIComponent(collection);
    const safeId = encodeURIComponent(documentId);

    try {

        const result = await firestoreRequest(
            env,
            "/" + safeCollection + "/" + safeId
        );

        return {
            exists: true,
            id: documentId,
            data: decodeFirestoreFields(
                result.fields || {}
            )
        };

    } catch (error) {

        if (
            error.message &&
            error.message.toLowerCase().includes("not found")
        ) {
            return {
                exists: false,
                id: documentId,
                data: null
            };
        }

        throw error;
    }
}

/* =========================================================
   ADMIN AUTHORIZATION
   ========================================================= */

async function requireAdmin(request, env) {

    const user = await authenticateRequest(request);

    if (!user.emailVerified) {
        throw new Error(
            "Administrator email must be verified."
        );
    }

    const adminEmail = ADMIN_EMAIL.toLowerCase();

    const isAuthorizedEmail =
        user.email === adminEmail;

    const profile = await getFirestoreDocument(
        env,
        "users",
        user.uid
    );

    const profileRole = profile.exists
        ? String(profile.data.role || "").toLowerCase()
        : "";

    const isAuthorizedRole =
        profileRole === "admin";

    if (!isAuthorizedEmail && !isAuthorizedRole) {
        throw new Error("Administrator access denied.");
    }

    if (
        profile.exists &&
        (
            profile.data.status === "suspended" ||
            profile.data.status === "blocked"
        )
    ) {
        throw new Error(
            "Administrator account is suspended."
        );
    }

    return {
        uid: user.uid,
        email: user.email,
        displayName:
            profile.data?.fullName ||
            user.displayName ||
            "GAEL TECH Administrator",
        role: "admin"
    };
}

/* =========================================================
   OPTIONAL MEMBER AUTHORIZATION
   ========================================================= */

async function requireMember(request) {

    const user = await authenticateRequest(request);

    return user;
}

/* =========================================================
   ADMIN ACTION LOG DATA
   ========================================================= */

function createAdminLogData(admin, action, targetId, details = {}) {

    return {
        adminId: admin.uid,
        adminEmail: admin.email,
        action: String(action),
        targetId: String(targetId || ""),
        details,
        createdAt: new Date().toISOString()
    };
}

/* =========================================================
   FIRESTORE STRING ENCODER
   ========================================================= */

function firestoreString(value) {

    return {
        stringValue: String(value ?? "")
    };
}

/* =========================================================
   FIRESTORE NUMBER ENCODER
   ========================================================= */

function firestoreNumber(value) {

    const number = Number(value);

    if (!Number.isFinite(number)) {
        throw new Error("Invalid numeric Firestore value.");
    }

    return {
        integerValue: String(Math.trunc(number))
    };
}

/* =========================================================
   FIRESTORE BOOLEAN ENCODER
   ========================================================= */

function firestoreBoolean(value) {

    return {
        booleanValue: Boolean(value)
    };
}

/* =========================================================
   FIRESTORE TIMESTAMP ENCODER
   ========================================================= */

function firestoreTimestamp(value = new Date()) {

    const date = value instanceof Date
        ? value
        : new Date(value);

    if (Number.isNaN(date.getTime())) {
        throw new Error("Invalid timestamp.");
    }

    return {
        timestampValue: date.toISOString()
    };
}

/* =========================================================
   END PART 2/7
   NEXT: FIRESTORE COLLECTIONS, DATABASE
   HELPERS AND MEMBER PROFILE MANAGEMENT.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 3/7 — DATABASE & MEMBER MANAGEMENT
   ========================================================= */

/* =========================================================
   FIRESTORE VALUE ENCODER
   ========================================================= */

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

        if (!Number.isFinite(value)) {
            throw new Error("Invalid Firestore number.");
        }

        if (Number.isInteger(value)) {
            return { integerValue: String(value) };
        }

        return { doubleValue: value };
    }

    if (value instanceof Date) {
        return { timestampValue: value.toISOString() };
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

    throw new Error("Unsupported Firestore value.");
}

/* =========================================================
   FIRESTORE FIELDS ENCODER
   ========================================================= */

function encodeFirestoreFields(data = {}) {

    const fields = {};

    for (const [key, value] of Object.entries(data)) {

        if (value === undefined) continue;

        fields[key] = encodeFirestoreValue(value);
    }

    return fields;
}

/* =========================================================
   CREATE FIRESTORE DOCUMENT
   ========================================================= */

async function createFirestoreDocument(
    env,
    collection,
    documentId,
    data
) {

    const path =
        "/" +
        encodeURIComponent(collection) +
        "?documentId=" +
        encodeURIComponent(documentId);

    return firestoreRequest(env, path, {
        method: "POST",
        body: {
            fields: encodeFirestoreFields(data)
        }
    });
}

/* =========================================================
   UPDATE FIRESTORE DOCUMENT
   ========================================================= */

async function updateFirestoreDocument(
    env,
    collection,
    documentId,
    data
) {

    const fields = encodeFirestoreFields(data);

    const updateMasks = Object.keys(fields)
        .map(key => "updateMask.fieldPaths=" + encodeURIComponent(key))
        .join("&");

    const path =
        "/" +
        encodeURIComponent(collection) +
        "/" +
        encodeURIComponent(documentId) +
        "?" +
        updateMasks;

    return firestoreRequest(env, path, {
        method: "PATCH",
        body: {
            fields
        }
    });
}

/* =========================================================
   DELETE FIRESTORE DOCUMENT
   ========================================================= */

async function deleteFirestoreDocument(
    env,
    collection,
    documentId
) {

    const path =
        "/" +
        encodeURIComponent(collection) +
        "/" +
        encodeURIComponent(documentId);

    return firestoreRequest(env, path, {
        method: "DELETE"
    });
}

/* =========================================================
   LIST FIRESTORE COLLECTION
   ========================================================= */

async function listFirestoreCollection(
    env,
    collection,
    pageSize = 100
) {

    const safePageSize = Math.min(
        Math.max(Number(pageSize) || 100, 1),
        500
    );

    const path =
        "/" +
        encodeURIComponent(collection) +
        "?pageSize=" +
        safePageSize;

    const result = await firestoreRequest(env, path);

    return (result.documents || []).map(document => {

        const parts = document.name.split("/");

        return {
            id: parts[parts.length - 1],
            data: decodeFirestoreFields(
                document.fields || {}
            )
        };

    });
}

/* =========================================================
   MEMBER PROFILE
   ========================================================= */

async function getMemberProfile(env, uid) {

    const result = await getFirestoreDocument(
        env,
        "users",
        uid
    );

    if (!result.exists) {
        throw new Error("Member profile not found.");
    }

    return {
        uid,
        ...result.data
    };
}

/* =========================================================
   GET MEMBER DASHBOARD DATA
   ========================================================= */

async function getMemberDashboard(env, uid) {

    const profile = await getMemberProfile(env, uid);

    return {

        profile: {
            uid,
            fullName: profile.fullName || "",
            email: profile.email || "",
            phone: profile.phone || "",
            referralCode: profile.referralCode || "",
            status: profile.status || "pending",
            registrationStatus:
                profile.registrationStatus || "pending",
            paymentStatus:
                profile.paymentStatus || "pending"
        },

        wallet: {
            balanceFc: Number(profile.balanceFc || 0),
            pointsBalance: Number(profile.pointsBalance || 0),
            referralBalance: Number(
                profile.referralBalance || 0
            )
        }

    };
}

/* =========================================================
   MEMBER ACCOUNT STATUS
   ========================================================= */

function getMemberAccountStatus(profile) {

    if (
        profile.status === "suspended" ||
        profile.status === "blocked"
    ) {
        return "suspended";
    }

    if (
        profile.paymentStatus !== "approved" ||
        profile.registrationStatus !== "approved"
    ) {
        return "pending";
    }

    return "active";
}

/* =========================================================
   CHECK ACTIVE MEMBER
   ========================================================= */

async function requireActiveMember(env, uid) {

    const profile = await getMemberProfile(env, uid);

    const status = getMemberAccountStatus(profile);

    if (status !== "active") {

        throw new Error(
            status === "suspended"
                ? "Your account is suspended."
                : "Your registration is awaiting approval."
        );

    }

    return profile;
}

/* =========================================================
   ADMIN USER LIST
   ========================================================= */

async function getAdminUsers(env) {

    const users = await listFirestoreCollection(
        env,
        "users",
        500
    );

    return users.map(user => ({

        uid: user.id,

        fullName: user.data.fullName || "",

        email: user.data.email || "",

        phone: user.data.phone || "",

        status: getMemberAccountStatus(user.data),

        paymentStatus:
            user.data.paymentStatus || "pending",

        registrationStatus:
            user.data.registrationStatus || "pending",

        referralCode:
            user.data.referralCode || "",

        balanceFc:
            Number(user.data.balanceFc || 0),

        pointsBalance:
            Number(user.data.pointsBalance || 0),

        createdAt:
            user.data.createdAt || null

    }));

}

/* =========================================================
   ADMIN USER DETAILS
   ========================================================= */

async function getAdminUserDetails(env, uid) {

    const profile = await getMemberProfile(env, uid);

    return {

        uid,

        ...profile,

        accountStatus:
            getMemberAccountStatus(profile)

    };

}

/* =========================================================
   SUSPEND MEMBER
   ========================================================= */

async function suspendMember(
    env,
    uid,
    reason = "Suspended by administrator"
) {

    if (!uid) {
        throw new Error("Member ID is required.");
    }

    const profile = await getMemberProfile(env, uid);

    if (profile.role === "admin") {
        throw new Error("Administrator accounts cannot be suspended here.");
    }

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            status: "suspended",
            suspensionReason: reason,
            suspendedAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        message: "Member suspended successfully."
    };

}

/* =========================================================
   REACTIVATE MEMBER
   ========================================================= */

async function reactivateMember(env, uid) {

    if (!uid) {
        throw new Error("Member ID is required.");
    }

    const profile = await getMemberProfile(env, uid);

    if (profile.role === "admin") {
        throw new Error("Administrator account cannot be changed here.");
    }

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            status: "active",
            suspensionReason: "",
            suspendedAt: null,
            updatedAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        message: "Member reactivated successfully."
    };

}

/* =========================================================
   END PART 3/7
   NEXT: REGISTRATION PAYMENTS, DEPOSITS,
   WITHDRAWALS AND FINANCIAL VALIDATION.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 4/7 — FINANCIAL MANAGEMENT
   ========================================================= */

/* =========================================================
   FINANCIAL CONFIGURATION
   ========================================================= */

const REGISTRATION_FEE = 5000;
const MINIMUM_WITHDRAWAL = 10000;

const PAYMENT_METHODS = [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
];

/* =========================================================
   FINANCIAL VALIDATION
   ========================================================= */

function validateAmount(value, minimum = 1) {

    const amount = Number(value);

    if (
        !Number.isSafeInteger(amount) ||
        amount < minimum
    ) {
        throw new Error("Invalid transaction amount.");
    }

    return amount;
}

function validatePaymentMethod(method) {

    if (!PAYMENT_METHODS.includes(method)) {
        throw new Error("Unsupported payment method.");
    }

    return method;
}

/* =========================================================
   GENERATE TRANSACTION ID
   ========================================================= */

function generateTransactionId(prefix) {

    return (
        prefix +
        "_" +
        crypto.randomUUID().replace(/-/g, "")
    );

}

/* =========================================================
   CREATE ADMIN LOG
   ========================================================= */

async function writeAdminLog(
    env,
    admin,
    action,
    targetId,
    details = {}
) {

    const id = generateTransactionId("LOG");

    await createFirestoreDocument(
        env,
        "adminLogs",
        id,
        createAdminLogData(
            admin,
            action,
            targetId,
            details
        )
    );

}

/* =========================================================
   SUBMIT REGISTRATION PAYMENT
   ========================================================= */

async function submitRegistrationPayment(
    env,
    uid,
    data
) {

    const amount = validateAmount(data.amount);

    if (amount !== REGISTRATION_FEE) {
        throw new Error(
            "Registration fee must be exactly 5,000 FC."
        );
    }

    const method = validatePaymentMethod(
        data.method
    );

    const profile = await getMemberProfile(env, uid);

    if (
        profile.paymentStatus === "approved" ||
        profile.registrationStatus === "approved"
    ) {
        throw new Error(
            "Registration payment is already approved."
        );
    }

    const paymentId =
        generateTransactionId("REG");

    const payment = {

        userId: uid,

        amount,

        method,

        transactionReference:
            String(data.transactionReference || "").trim(),

        status: "pending",

        createdAt: new Date().toISOString()

    };

    await createFirestoreDocument(
        env,
        "registrationPayments",
        paymentId,
        payment
    );

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            paymentStatus: "pending",
            registrationStatus: "pending",
            registrationPaymentId: paymentId,
            updatedAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        paymentId,
        message: "Registration payment submitted."
    };

}

/* =========================================================
   ADMIN REGISTRATION PAYMENT LIST
   ========================================================= */

async function listRegistrationPayments(env) {

    return listFirestoreCollection(
        env,
        "registrationPayments",
        500
    );

}

/* =========================================================
   APPROVE REGISTRATION PAYMENT
   ========================================================= */

async function approveRegistrationPayment(
    env,
    admin,
    paymentId
) {

    const payment = await getFirestoreDocument(
        env,
        "registrationPayments",
        paymentId
    );

    if (!payment.exists) {
        throw new Error("Registration payment not found.");
    }

    if (payment.data.status !== "pending") {
        throw new Error("Payment has already been reviewed.");
    }

    if (Number(payment.data.amount) !== REGISTRATION_FEE) {
        throw new Error("Invalid registration fee amount.");
    }

    const uid = payment.data.userId;

    const profile = await getMemberProfile(env, uid);

    if (profile.paymentStatus === "approved") {
        throw new Error("Registration is already approved.");
    }

    await updateFirestoreDocument(
        env,
        "registrationPayments",
        paymentId,
        {
            status: "approved",
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            paymentStatus: "approved",
            registrationStatus: "approved",
            status: "active",
            activatedAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "REGISTRATION_PAYMENT_APPROVED",
        paymentId,
        { userId: uid, amount: REGISTRATION_FEE }
    );

    return {
        success: true,
        message: "Registration payment approved."
    };

}

/* =========================================================
   REJECT REGISTRATION PAYMENT
   ========================================================= */

async function rejectRegistrationPayment(
    env,
    admin,
    paymentId,
    reason = ""
) {

    const payment = await getFirestoreDocument(
        env,
        "registrationPayments",
        paymentId
    );

    if (!payment.exists) {
        throw new Error("Registration payment not found.");
    }

    if (payment.data.status !== "pending") {
        throw new Error("Payment has already been reviewed.");
    }

    await updateFirestoreDocument(
        env,
        "registrationPayments",
        paymentId,
        {
            status: "rejected",
            rejectionReason: reason,
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "users",
        payment.data.userId,
        {
            paymentStatus: "rejected",
            registrationStatus: "pending",
            updatedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "REGISTRATION_PAYMENT_REJECTED",
        paymentId,
        { reason }
    );

    return {
        success: true,
        message: "Registration payment rejected."
    };

}

/* =========================================================
   SUBMIT DEPOSIT
   ========================================================= */

async function submitDeposit(env, uid, data) {

    const amount = validateAmount(data.amount);

    const method = validatePaymentMethod(
        data.method
    );

    await requireActiveMember(env, uid);

    const depositId =
        generateTransactionId("DEP");

    await createFirestoreDocument(
        env,
        "payments",
        depositId,
        {
            userId: uid,
            amount,
            method,
            transactionReference:
                String(data.transactionReference || "").trim(),
            status: "pending",
            createdAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        depositId,
        message: "Deposit submitted for review."
    };

}

/* =========================================================
   ADMIN DEPOSIT LIST
   ========================================================= */

async function listDeposits(env) {

    return listFirestoreCollection(
        env,
        "payments",
        500
    );

}

/* =========================================================
   APPROVE DEPOSIT
   ========================================================= */

async function approveDeposit(
    env,
    admin,
    depositId
) {

    const deposit = await getFirestoreDocument(
        env,
        "payments",
        depositId
    );

    if (!deposit.exists) {
        throw new Error("Deposit not found.");
    }

    if (deposit.data.status !== "pending") {
        throw new Error("Deposit has already been reviewed.");
    }

    const amount = validateAmount(deposit.data.amount);

    const uid = deposit.data.userId;

    await requireActiveMember(env, uid);

    const profile = await getMemberProfile(env, uid);

    const newBalance =
        Number(profile.balanceFc || 0) + amount;

    await updateFirestoreDocument(
        env,
        "payments",
        depositId,
        {
            status: "approved",
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            balanceFc: newBalance,
            updatedAt: new Date().toISOString()
        }
    );

    await createFirestoreDocument(
        env,
        "transactions",
        generateTransactionId("TX"),
        {
            userId: uid,
            type: "deposit",
            amount,
            status: "approved",
            referenceId: depositId,
            createdAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "DEPOSIT_APPROVED",
        depositId,
        { userId: uid, amount }
    );

    return {
        success: true,
        message: "Deposit approved."
    };

}

/* =========================================================
   REJECT DEPOSIT
   ========================================================= */

async function rejectDeposit(
    env,
    admin,
    depositId,
    reason = ""
) {

    const deposit = await getFirestoreDocument(
        env,
        "payments",
        depositId
    );

    if (!deposit.exists) {
        throw new Error("Deposit not found.");
    }

    if (deposit.data.status !== "pending") {
        throw new Error("Deposit has already been reviewed.");
    }

    await updateFirestoreDocument(
        env,
        "payments",
        depositId,
        {
            status: "rejected",
            rejectionReason: reason,
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "DEPOSIT_REJECTED",
        depositId,
        { reason }
    );

    return {
        success: true,
        message: "Deposit rejected."
    };

}

/* =========================================================
   SUBMIT WITHDRAWAL
   ========================================================= */

async function submitWithdrawal(
    env,
    uid,
    data
) {

    const amount = validateAmount(
        data.amount,
        MINIMUM_WITHDRAWAL
    );

    const method = validatePaymentMethod(
        data.method
    );

    const accountNumber =
        String(data.accountNumber || "").trim();

    if (!accountNumber) {
        throw new Error("Withdrawal account is required.");
    }

    await requireActiveMember(env, uid);

    const profile = await getMemberProfile(env, uid);

    if (Number(profile.balanceFc || 0) < amount) {
        throw new Error("Insufficient wallet balance.");
    }

    const withdrawalId =
        generateTransactionId("WD");

    await createFirestoreDocument(
        env,
        "withdrawals",
        withdrawalId,
        {
            userId: uid,
            amount,
            method,
            accountNumber,
            status: "pending",
            createdAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        withdrawalId,
        message: "Withdrawal request submitted."
    };

}

/* =========================================================
   ADMIN WITHDRAWAL LIST
   ========================================================= */

async function listWithdrawals(env) {

    return listFirestoreCollection(
        env,
        "withdrawals",
        500
    );

}

/* =========================================================
   APPROVE WITHDRAWAL
   ========================================================= */

async function approveWithdrawal(
    env,
    admin,
    withdrawalId
) {

    const withdrawal = await getFirestoreDocument(
        env,
        "withdrawals",
        withdrawalId
    );

    if (!withdrawal.exists) {
        throw new Error("Withdrawal not found.");
    }

    if (withdrawal.data.status !== "pending") {
        throw new Error("Withdrawal has already been reviewed.");
    }

    const amount = validateAmount(
        withdrawal.data.amount,
        MINIMUM_WITHDRAWAL
    );

    const uid = withdrawal.data.userId;

    const profile = await requireActiveMember(env, uid);

    if (Number(profile.balanceFc || 0) < amount) {
        throw new Error("Insufficient wallet balance.");
    }

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            balanceFc:
                Number(profile.balanceFc || 0) - amount,
            updatedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "withdrawals",
        withdrawalId,
        {
            status: "approved",
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "WITHDRAWAL_APPROVED",
        withdrawalId,
        { userId: uid, amount }
    );

    return {
        success: true,
        message:
            "Withdrawal approved. Complete the mobile-money transfer manually."
    };

}

/* =========================================================
   REJECT WITHDRAWAL
   ========================================================= */

async function rejectWithdrawal(
    env,
    admin,
    withdrawalId,
    reason = ""
) {

    const withdrawal = await getFirestoreDocument(
        env,
        "withdrawals",
        withdrawalId
    );

    if (!withdrawal.exists) {
        throw new Error("Withdrawal not found.");
    }

    if (withdrawal.data.status !== "pending") {
        throw new Error("Withdrawal has already been reviewed.");
    }

    await updateFirestoreDocument(
        env,
        "withdrawals",
        withdrawalId,
        {
            status: "rejected",
            rejectionReason: reason,
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "WITHDRAWAL_REJECTED",
        withdrawalId,
        { reason }
    );

    return {
        success: true,
        message: "Withdrawal rejected."
    };

}

/* =========================================================
   END PART 4/7
   NEXT: REFERRALS, COMMISSIONS, TASKS,
   POINTS AND MEMBER REWARDS.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 5/7 — REFERRAL & REWARD SYSTEM
   ========================================================= */

/* =========================================================
   REFERRAL CONFIGURATION
   ========================================================= */

const REFERRAL_COMMISSIONS = {
    level1: 1500,
    level2: 750,
    level3: 300
};

const TASK_REWARD_POINTS = 50;
const MAX_DAILY_TASKS = 3;

/* =========================================================
   GENERATE REFERRAL CODE
   ========================================================= */

function generateReferralCode() {

    const characters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    const random = new Uint8Array(10);

    crypto.getRandomValues(random);

    let code = "GT";

    for (const byte of random) {
        code += characters[byte % characters.length];
    }

    return code;

}

/* =========================================================
   FIND USER BY REFERRAL CODE
   ========================================================= */

async function findUserByReferralCode(env, code) {

    const users = await listFirestoreCollection(
        env,
        "users",
        500
    );

    return users.find(user =>
        String(user.data.referralCode || "").toUpperCase() ===
        String(code || "").trim().toUpperCase()
    ) || null;

}

/* =========================================================
   CREATE REFERRAL RELATIONSHIP
   ========================================================= */

async function createReferralRelationship(
    env,
    newUserId,
    referralCode
) {

    if (!referralCode) {
        throw new Error("Referral code is required.");
    }

    const sponsor = await findUserByReferralCode(
        env,
        referralCode
    );

    if (!sponsor) {
        throw new Error("Invalid referral code.");
    }

    if (sponsor.id === newUserId) {
        throw new Error("You cannot refer yourself.");
    }

    const existing = await getFirestoreDocument(
        env,
        "referrals",
        newUserId
    );

    if (existing.exists) {
        throw new Error("Referral relationship already exists.");
    }

    await createFirestoreDocument(
        env,
        "referrals",
        newUserId,
        {
            userId: newUserId,
            sponsorId: sponsor.id,
            sponsorReferralCode:
                sponsor.data.referralCode,
            status: "pending",
            createdAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        sponsorId: sponsor.id
    };

}

/* =========================================================
   GET REFERRAL RELATIONSHIPS
   ========================================================= */

async function listReferrals(env) {

    return listFirestoreCollection(
        env,
        "referrals",
        500
    );

}

/* =========================================================
   GET REFERRAL COMMISSIONS
   ========================================================= */

async function listReferralCommissions(env) {

    return listFirestoreCollection(
        env,
        "referralCommissions",
        500
    );

}

/* =========================================================
   PROCESS REFERRAL COMMISSIONS
   ========================================================= */

async function processReferralCommissions(
    env,
    activatedUserId
) {

    const relationship = await getFirestoreDocument(
        env,
        "referrals",
        activatedUserId
    );

    if (!relationship.exists) {
        return {
            success: true,
            commissionsCreated: 0
        };
    }

    if (relationship.data.status === "completed") {
        return {
            success: true,
            commissionsCreated: 0,
            message: "Referral commissions already processed."
        };
    }

    const commissions = [];

    let currentSponsorId =
        relationship.data.sponsorId;

    const levels = [
        REFERRAL_COMMISSIONS.level1,
        REFERRAL_COMMISSIONS.level2,
        REFERRAL_COMMISSIONS.level3
    ];

    for (let index = 0; index < levels.length; index++) {

        if (!currentSponsorId) break;

        const sponsor = await getMemberProfile(
            env,
            currentSponsorId
        );

        const amount = levels[index];

        const commissionId =
            "REF_" +
            activatedUserId +
            "_L" +
            (index + 1);

        const existingCommission =
            await getFirestoreDocument(
                env,
                "referralCommissions",
                commissionId
            );

        if (!existingCommission.exists) {

            const updatedBalance =
                Number(sponsor.referralBalance || 0) +
                amount;

            await updateFirestoreDocument(
                env,
                "users",
                currentSponsorId,
                {
                    referralBalance: updatedBalance,
                    updatedAt: new Date().toISOString()
                }
            );

            await createFirestoreDocument(
                env,
                "referralCommissions",
                commissionId,
                {
                    userId: activatedUserId,
                    sponsorId: currentSponsorId,
                    level: index + 1,
                    amount,
                    status: "approved",
                    createdAt: new Date().toISOString()
                }
            );

            commissions.push({
                sponsorId: currentSponsorId,
                level: index + 1,
                amount
            });

        }

        const parentRelationship =
            await getFirestoreDocument(
                env,
                "referrals",
                currentSponsorId
            );

        currentSponsorId =
            parentRelationship.exists
                ? parentRelationship.data.sponsorId
                : null;

    }

    await updateFirestoreDocument(
        env,
        "referrals",
        activatedUserId,
        {
            status: "completed",
            commissionsProcessedAt:
                new Date().toISOString()
        }
    );

    return {
        success: true,
        commissionsCreated: commissions.length,
        commissions
    };

}

/* =========================================================
   TASK COLLECTION
   ========================================================= */

async function listTasks(env) {

    return listFirestoreCollection(
        env,
        "tasks",
        500
    );

}

/* =========================================================
   SUBMIT TASK
   ========================================================= */

async function submitTask(env, uid, data) {

    await requireActiveMember(env, uid);

    const taskId = String(data.taskId || "").trim();

    if (!taskId) {
        throw new Error("Task ID is required.");
    }

    const task = await getFirestoreDocument(
        env,
        "tasks",
        taskId
    );

    if (!task.exists || task.data.active !== true) {
        throw new Error("Task is unavailable.");
    }

    const submissionId =
        generateTransactionId("TASK");

    await createFirestoreDocument(
        env,
        "taskSubmissions",
        submissionId,
        {
            userId: uid,
            taskId,
            proof: String(data.proof || "").trim(),
            status: "pending",
            createdAt: new Date().toISOString()
        }
    );

    return {
        success: true,
        submissionId,
        message: "Task submitted for review."
    };

}

/* =========================================================
   LIST TASK SUBMISSIONS
   ========================================================= */

async function listTaskSubmissions(env) {

    return listFirestoreCollection(
        env,
        "taskSubmissions",
        500
    );

}

/* =========================================================
   APPROVE TASK SUBMISSION
   ========================================================= */

async function approveTaskSubmission(
    env,
    admin,
    submissionId
) {

    const submission = await getFirestoreDocument(
        env,
        "taskSubmissions",
        submissionId
    );

    if (!submission.exists) {
        throw new Error("Task submission not found.");
    }

    if (submission.data.status !== "pending") {
        throw new Error("Task submission already reviewed.");
    }

    const uid = submission.data.userId;

    const profile = await requireActiveMember(env, uid);

    const today = new Date().toISOString().slice(0, 10);

    const dailyRecordId = uid + "_" + today;

    const dailyRecord = await getFirestoreDocument(
        env,
        "dailyTaskLimits",
        dailyRecordId
    );

    const currentCount = dailyRecord.exists
        ? Number(dailyRecord.data.count || 0)
        : 0;

    if (currentCount >= MAX_DAILY_TASKS) {
        throw new Error("Daily task limit reached.");
    }

    const newPoints =
        Number(profile.pointsBalance || 0) +
        TASK_REWARD_POINTS;

    await updateFirestoreDocument(
        env,
        "users",
        uid,
        {
            pointsBalance: newPoints,
            updatedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "taskSubmissions",
        submissionId,
        {
            status: "approved",
            rewardPoints: TASK_REWARD_POINTS,
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await updateFirestoreDocument(
        env,
        "dailyTaskLimits",
        dailyRecordId,
        {
            userId: uid,
            date: today,
            count: currentCount + 1
        }
    );

    await createFirestoreDocument(
        env,
        "pointsLedger",
        generateTransactionId("PTS"),
        {
            userId: uid,
            type: "task_reward",
            points: TASK_REWARD_POINTS,
            referenceId: submissionId,
            createdAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "TASK_APPROVED",
        submissionId,
        {
            userId: uid,
            points: TASK_REWARD_POINTS
        }
    );

    return {
        success: true,
        pointsAwarded: TASK_REWARD_POINTS
    };

}

/* =========================================================
   REJECT TASK SUBMISSION
   ========================================================= */

async function rejectTaskSubmission(
    env,
    admin,
    submissionId,
    reason = ""
) {

    const submission = await getFirestoreDocument(
        env,
        "taskSubmissions",
        submissionId
    );

    if (!submission.exists) {
        throw new Error("Task submission not found.");
    }

    if (submission.data.status !== "pending") {
        throw new Error("Task submission already reviewed.");
    }

    await updateFirestoreDocument(
        env,
        "taskSubmissions",
        submissionId,
        {
            status: "rejected",
            rejectionReason: reason,
            reviewedBy: admin.uid,
            reviewedAt: new Date().toISOString()
        }
    );

    await writeAdminLog(
        env,
        admin,
        "TASK_REJECTED",
        submissionId,
        { reason }
    );

    return {
        success: true,
        message: "Task submission rejected."
    };

}

/* =========================================================
   END PART 5/7
   NEXT: ADMIN OVERVIEW, NOTIFICATIONS,
   ACTIVITY LOGS AND ADMIN ROUTER.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 6/7 — ADMIN DASHBOARD & NOTIFICATIONS
   ========================================================= */

/* =========================================================
   ADMIN OVERVIEW
   ========================================================= */

async function getAdminOverview(env) {

    const [
        users,
        registrationPayments,
        deposits,
        withdrawals,
        referrals,
        taskSubmissions
    ] = await Promise.all([

        listFirestoreCollection(env, "users", 500),

        listFirestoreCollection(
            env,
            "registrationPayments",
            500
        ),

        listFirestoreCollection(env, "payments", 500),

        listFirestoreCollection(env, "withdrawals", 500),

        listFirestoreCollection(env, "referrals", 500),

        listFirestoreCollection(
            env,
            "taskSubmissions",
            500
        )

    ]);

    const activeUsers = users.filter(user =>
        getMemberAccountStatus(user.data) === "active"
    ).length;

    const suspendedUsers = users.filter(user =>
        user.data.status === "suspended" ||
        user.data.status === "blocked"
    ).length;

    const pendingRegistrationPayments =
        registrationPayments.filter(item =>
            item.data.status === "pending"
        ).length;

    const pendingDeposits = deposits.filter(item =>
        item.data.status === "pending"
    ).length;

    const pendingWithdrawals = withdrawals.filter(item =>
        item.data.status === "pending"
    ).length;

    const pendingTasks = taskSubmissions.filter(item =>
        item.data.status === "pending"
    ).length;

    const approvedDeposits = deposits
        .filter(item => item.data.status === "approved")
        .reduce(
            (total, item) =>
                total + Number(item.data.amount || 0),
            0
        );

    const approvedWithdrawals = withdrawals
        .filter(item => item.data.status === "approved")
        .reduce(
            (total, item) =>
                total + Number(item.data.amount || 0),
            0
        );

    return {

        totalUsers: users.length,

        activeUsers,

        suspendedUsers,

        totalReferrals: referrals.length,

        pendingRegistrationPayments,

        pendingDeposits,

        pendingWithdrawals,

        pendingTasks,

        approvedDeposits,

        approvedWithdrawals,

        generatedAt: new Date().toISOString()

    };

}

/* =========================================================
   ADMIN NOTIFICATIONS
   ========================================================= */

async function listNotifications(env) {

    return listFirestoreCollection(
        env,
        "notifications",
        500
    );

}

/* =========================================================
   CREATE ADMIN NOTIFICATION
   ========================================================= */

async function createAdminNotification(
    env,
    admin,
    data
) {

    const title = String(data.title || "").trim();

    const message = String(data.message || "").trim();

    const target = String(data.target || "all").trim();

    if (!title || !message) {
        throw new Error(
            "Notification title and message are required."
        );
    }

    if (
        title.length > 150 ||
        message.length > 5000
    ) {
        throw new Error(
            "Notification content is too long."
        );
    }

    if (
        target !== "all" &&
        target !== "active" &&
        target !== "pending"
    ) {
        throw new Error(
            "Invalid notification audience."
        );
    }

    const notificationId =
        generateTransactionId("NOT");

    await createFirestoreDocument(
        env,
        "notifications",
        notificationId,
        {

            title,

            message,

            target,

            type: String(data.type || "general"),

            createdBy: admin.uid,

            createdByEmail: admin.email,

            createdAt: new Date().toISOString(),

            status: "published"

        }
    );

    await writeAdminLog(
        env,
        admin,
        "NOTIFICATION_CREATED",
        notificationId,
        {
            title,
            target
        }
    );

    return {
        success: true,
        notificationId,
        message: "Notification published."
    };

}

/* =========================================================
   GET MEMBER NOTIFICATIONS
   ========================================================= */

async function getMemberNotifications(env, uid) {

    const notifications = await listNotifications(env);

    const profile = await getMemberProfile(env, uid);

    const status = getMemberAccountStatus(profile);

    return notifications.filter(item => {

        const target = item.data.target || "all";

        if (target === "all") return true;

        if (target === "active") {
            return status === "active";
        }

        if (target === "pending") {
            return status === "pending";
        }

        return false;

    }).map(item => ({

        id: item.id,

        ...item.data

    }));

}

/* =========================================================
   ADMIN ACTIVITY LOGS
   ========================================================= */

async function listAdminLogs(env) {

    return listFirestoreCollection(
        env,
        "adminLogs",
        500
    );

}

/* =========================================================
   MEMBER TRANSACTION HISTORY
   ========================================================= */

async function getMemberTransactions(env, uid) {

    const transactions = await listFirestoreCollection(
        env,
        "transactions",
        500
    );

    return transactions
        .filter(item => item.data.userId === uid)
        .map(item => ({
            id: item.id,
            ...item.data
        }));

}

/* =========================================================
   MEMBER POINTS HISTORY
   ========================================================= */

async function getMemberPointsHistory(env, uid) {

    const records = await listFirestoreCollection(
        env,
        "pointsLedger",
        500
    );

    return records
        .filter(item => item.data.userId === uid)
        .map(item => ({
            id: item.id,
            ...item.data
        }));

}

/* =========================================================
   ADMIN REFERRAL OVERVIEW
   ========================================================= */

async function getAdminReferralOverview(env) {

    const [
        referrals,
        commissions
    ] = await Promise.all([

        listReferrals(env),

        listReferralCommissions(env)

    ]);

    const totalCommissions = commissions.reduce(
        (total, item) =>
            total + Number(item.data.amount || 0),
        0
    );

    return {

        totalReferrals: referrals.length,

        totalCommissions,

        level1: commissions
            .filter(item => Number(item.data.level) === 1)
            .length,

        level2: commissions
            .filter(item => Number(item.data.level) === 2)
            .length,

        level3: commissions
            .filter(item => Number(item.data.level) === 3)
            .length

    };

}

/* =========================================================
   ADMIN USER NOTIFICATION
   ========================================================= */

async function notifyMember(
    env,
    uid,
    title,
    message
) {

    const profile = await getMemberProfile(env, uid);

    const notificationId =
        generateTransactionId("USERNOT");

    await createFirestoreDocument(
        env,
        "notifications",
        notificationId,
        {

            title: String(title),

            message: String(message),

            target: "user",

            userId: uid,

            createdAt: new Date().toISOString(),

            status: "published"

        }
    );

    return {
        success: true,
        notificationId,
        user: profile.email || uid
    };

}

/* =========================================================
   END PART 6/7
   NEXT: MAIN API ROUTER, HEALTH CHECK,
   CORS RESPONSE HANDLING AND ERROR HANDLING.
   ========================================================= *//* =========================================================
   GAEL TECH API
   VERSION 13.0
   PART 7/7 — MAIN ROUTER AND FINAL EXPORT
   ========================================================= */

/* =========================================================
   CORS CONFIGURATION
   ========================================================= */

function corsHeaders(request) {

    const origin = request?.headers?.get("Origin");

    const headers = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Methods":
            "GET, POST, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers":
            "Content-Type, Authorization",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin"
    };

    if (!origin || origin === ALLOWED_ORIGIN) {
        headers["Access-Control-Allow-Origin"] =
            ALLOWED_ORIGIN;
    }

    return headers;
}

/* =========================================================
   STANDARD JSON RESPONSE
   ========================================================= */

function jsonResponse(data, status = 200, request = null) {

    return new Response(
        JSON.stringify(data),
        {
            status,
            headers: corsHeaders(request)
        }
    );

}

/* =========================================================
   STANDARD ERROR RESPONSE
   ========================================================= */

function errorResponse(
    message,
    status = 400,
    request = null
) {

    return jsonResponse(
        {
            success: false,
            error: String(message || "Request failed.")
        },
        status,
        request
    );

}

/* =========================================================
   OPTIONS / PREFLIGHT REQUEST
   ========================================================= */

function handleOptions(request) {

    const origin = request.headers.get("Origin");

    if (origin && origin !== ALLOWED_ORIGIN) {
        return new Response(null, {
            status: 403
        });
    }

    return new Response(null, {
        status: 204,
        headers: corsHeaders(request)
    });

}

/* =========================================================
   REQUEST BODY
   ========================================================= */

async function readRequestBody(request) {

    try {

        const data = await request.json();

        if (
            !data ||
            typeof data !== "object" ||
            Array.isArray(data)
        ) {
            throw new Error("Invalid request body.");
        }

        return data;

    } catch (error) {

        throw new Error("Invalid JSON request body.");

    }

}

/* =========================================================
   HTTP ERROR STATUS
   ========================================================= */

function getErrorStatus(error) {

    const message = String(error?.message || "")
        .toLowerCase();

    if (
        message.includes("unauthorized") ||
        message.includes("authentication") ||
        message.includes("invalid token") ||
        message.includes("token expired") ||
        message.includes("sign in")
    ) {
        return 401;
    }

    if (
        message.includes("administrator") ||
        message.includes("admin access") ||
        message.includes("permission denied") ||
        message.includes("forbidden")
    ) {
        return 403;
    }

    if (
        message.includes("not found") ||
        message.includes("does not exist")
    ) {
        return 404;
    }

    return 400;

}

/* =========================================================
   ADMIN AUTHENTICATION HELPER
   ========================================================= */

async function authenticateAdmin(request, env) {

    return await requireAdmin(request, env);

}

/* =========================================================
   MEMBER AUTHENTICATION HELPER
   ========================================================= */

async function authenticateMember(request, env) {

    return await requireMember(request, env);

}

/* =========================================================
   ADMIN ROUTER
   ========================================================= */

async function handleAdminRequest(
    request,
    env,
    pathname,
    method
) {

    const admin = await authenticateAdmin(request, env);

    /* -----------------------------------------------------
       ADMIN OVERVIEW
       GET /admin/overview
       ----------------------------------------------------- */

    if (
        pathname === "/admin/overview" &&
        method === "GET"
    ) {

        const overview =
            await getAdminOverview(env);

        const users =
            await listAdminUsers(env);

        return {
            success: true,
            overview,
            recentUsers: users.slice(0, 10)
        };

    }

    /* -----------------------------------------------------
       ADMIN USERS
       GET /admin/users
       ----------------------------------------------------- */

    if (
        pathname === "/admin/users" &&
        method === "GET"
    ) {

        const users =
            await listAdminUsers(env);

        return {
            success: true,
            users
        };

    }

    /* -----------------------------------------------------
       REGISTRATION PAYMENTS
       GET /admin/registration-payments
       ----------------------------------------------------- */

    if (
        pathname === "/admin/registration-payments" &&
        method === "GET"
    ) {

        const payments =
            await listRegistrationPayments(env);

        return {
            success: true,
            payments
        };

    }

    /* -----------------------------------------------------
       DEPOSITS
       GET /admin/deposits
       ----------------------------------------------------- */

    if (
        pathname === "/admin/deposits" &&
        method === "GET"
    ) {

        const deposits =
            await listDeposits(env);

        return {
            success: true,
            deposits
        };

    }

    /* -----------------------------------------------------
       WITHDRAWALS
       GET /admin/withdrawals
       ----------------------------------------------------- */

    if (
        pathname === "/admin/withdrawals" &&
        method === "GET"
    ) {

        const withdrawals =
            await listWithdrawals(env);

        return {
            success: true,
            withdrawals
        };

    }

    /* -----------------------------------------------------
       REFERRALS
       GET /admin/referrals
       ----------------------------------------------------- */

    if (
        pathname === "/admin/referrals" &&
        method === "GET"
    ) {

        const referrals =
            await listReferrals(env);

        return {
            success: true,
            referrals
        };

    }

    /* -----------------------------------------------------
       REFERRAL COMMISSIONS
       GET /admin/referral-commissions
       ----------------------------------------------------- */

    if (
        pathname === "/admin/referral-commissions" &&
        method === "GET"
    ) {

        const commissions =
            await listReferralCommissions(env);

        return {
            success: true,
            commissions
        };

    }

    /* -----------------------------------------------------
       TASK SUBMISSIONS
       GET /admin/task-submissions
       ----------------------------------------------------- */

    if (
        pathname === "/admin/task-submissions" &&
        method === "GET"
    ) {

        const submissions =
            await listTaskSubmissions(env);

        return {
            success: true,
            submissions
        };

    }

    /* -----------------------------------------------------
       NOTIFICATIONS
       GET /admin/notifications
       ----------------------------------------------------- */

    if (
        pathname === "/admin/notifications" &&
        method === "GET"
    ) {

        const notifications =
            await listNotifications(env);

        return {
            success: true,
            notifications
        };

    }

    /* -----------------------------------------------------
       CREATE NOTIFICATION
       POST /admin/notifications
       ----------------------------------------------------- */

    if (
        pathname === "/admin/notifications" &&
        method === "POST"
    ) {

        const data =
            await readRequestBody(request);

        return await createAdminNotification(
            env,
            admin,
            data
        );

    }

    /* -----------------------------------------------------
       ACTIVITY LOGS
       GET /admin/activity-logs
       ----------------------------------------------------- */

    if (
        pathname === "/admin/activity-logs" &&
        method === "GET"
    ) {

        const logs =
            await listAdminLogs(env);

        return {
            success: true,
            logs
        };

    }

    /* -----------------------------------------------------
       USER DETAILS
       GET /admin/users/:uid
       ----------------------------------------------------- */

    let match = pathname.match(
        /^\/admin\/users\/([^/]+)$/
    );

    if (match && method === "GET") {

        const uid = decodeURIComponent(match[1]);

        const user =
            await getAdminUserDetails(env, uid);

        return {
            success: true,
            user
        };

    }

    /* -----------------------------------------------------
       SUSPEND USER
       POST /admin/users/:uid/suspend
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/users\/([^/]+)\/suspend$/
    );

    if (match && method === "POST") {

        const uid = decodeURIComponent(match[1]);

        const data =
            await readRequestBody(request);

        return await suspendMember(
            env,
            admin,
            uid,
            data.reason || "Suspended by administrator."
        );

    }

    /* -----------------------------------------------------
       REACTIVATE USER
       POST /admin/users/:uid/reactivate
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/users\/([^/]+)\/reactivate$/
    );

    if (match && method === "POST") {

        const uid = decodeURIComponent(match[1]);

        return await reactivateMember(
            env,
            admin,
            uid
        );

    }

    /* -----------------------------------------------------
       APPROVE / REJECT REGISTRATION PAYMENT
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/registration-payments\/([^/]+)\/(approve|reject)$/
    );

    if (match && method === "POST") {

        const paymentId =
            decodeURIComponent(match[1]);

        const action = match[2];

        if (action === "approve") {

            return await approveRegistrationPayment(
                env,
                admin,
                paymentId
            );

        }

        const data =
            await readRequestBody(request);

        return await rejectRegistrationPayment(
            env,
            admin,
            paymentId,
            data.reason || "Payment rejected."
        );

    }

    /* -----------------------------------------------------
       APPROVE / REJECT DEPOSIT
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/deposits\/([^/]+)\/(approve|reject)$/
    );

    if (match && method === "POST") {

        const depositId =
            decodeURIComponent(match[1]);

        const action = match[2];

        if (action === "approve") {

            return await approveDeposit(
                env,
                admin,
                depositId
            );

        }

        const data =
            await readRequestBody(request);

        return await rejectDeposit(
            env,
            admin,
            depositId,
            data.reason || "Deposit rejected."
        );

    }

    /* -----------------------------------------------------
       APPROVE / REJECT WITHDRAWAL
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/withdrawals\/([^/]+)\/(approve|reject)$/
    );

    if (match && method === "POST") {

        const withdrawalId =
            decodeURIComponent(match[1]);

        const action = match[2];

        if (action === "approve") {

            return await approveWithdrawal(
                env,
                admin,
                withdrawalId
            );

        }

        const data =
            await readRequestBody(request);

        return await rejectWithdrawal(
            env,
            admin,
            withdrawalId,
            data.reason || "Withdrawal rejected."
        );

    }

    /* -----------------------------------------------------
       APPROVE / REJECT TASK SUBMISSION
       ----------------------------------------------------- */

    match = pathname.match(
        /^\/admin\/task-submissions\/([^/]+)\/(approve|reject)$/
    );

    if (match && method === "POST") {

        const submissionId =
            decodeURIComponent(match[1]);

        const action = match[2];

        if (action === "approve") {

            return await approveTaskSubmission(
                env,
                admin,
                submissionId
            );

        }

        const data =
            await readRequestBody(request);

        return await rejectTaskSubmission(
            env,
            admin,
            submissionId,
            data.reason || "Task submission rejected."
        );

    }

    throw new Error("Admin endpoint not found.");

}

/* =========================================================
   MEMBER ROUTER
   ========================================================= */

async function handleMemberRequest(
    request,
    env,
    pathname,
    method
) {

    const member =
        await authenticateMember(request, env);

    const uid = member.uid;

    /* -----------------------------------------------------
       MEMBER PROFILE
       GET /member/profile
       ----------------------------------------------------- */

    if (
        pathname === "/member/profile" &&
        method === "GET"
    ) {

        const profile =
            await getMemberProfile(env, uid);

        return {
            success: true,
            profile
        };

    }

    /* -----------------------------------------------------
       MEMBER DASHBOARD
       GET /member/dashboard
       ----------------------------------------------------- */

    if (
        pathname === "/member/dashboard" &&
        method === "GET"
    ) {

        const dashboard =
            await getMemberDashboard(env, uid);

        return {
            success: true,
            dashboard
        };

    }

    /* -----------------------------------------------------
       MEMBER REGISTRATION PAYMENT
       POST /member/registration-payment
       ----------------------------------------------------- */

    if (
        pathname === "/member/registration-payment" &&
        method === "POST"
    ) {

        const data =
            await readRequestBody(request);

        return await submitRegistrationPayment(
            env,
            member,
            data
        );

    }

    /* -----------------------------------------------------
       MEMBER DEPOSIT
       POST /member/deposits
       ----------------------------------------------------- */

    if (
        pathname === "/member/deposits" &&
        method === "POST"
    ) {

        await requireActiveMember(env, uid);

        const data =
            await readRequestBody(request);

        return await submitDeposit(
            env,
            member,
            data
        );

    }

    /* -----------------------------------------------------
       MEMBER WITHDRAWAL
       POST /member/withdrawals
       ----------------------------------------------------- */

    if (
        pathname === "/member/withdrawals" &&
        method === "POST"
    ) {

        await requireActiveMember(env, uid);

        const data =
            await readRequestBody(request);

        return await submitWithdrawal(
            env,
            member,
            data
        );

    }

    /* -----------------------------------------------------
       MEMBER TASK SUBMISSION
       POST /member/tasks
       ----------------------------------------------------- */

    if (
        pathname === "/member/tasks" &&
        method === "POST"
    ) {

        await requireActiveMember(env, uid);

        const data =
            await readRequestBody(request);

        return await submitTask(
            env,
            member,
            data
        );

    }

    /* -----------------------------------------------------
       MEMBER NOTIFICATIONS
       GET /member/notifications
       ----------------------------------------------------- */

    if (
        pathname === "/member/notifications" &&
        method === "GET"
    ) {

        const notifications =
            await getMemberNotifications(env, uid);

        return {
            success: true,
            notifications
        };

    }

    /* -----------------------------------------------------
       MEMBER TRANSACTIONS
       GET /member/transactions
       ----------------------------------------------------- */

    if (
        pathname === "/member/transactions" &&
        method === "GET"
    ) {

        const transactions =
            await getMemberTransactions(env, uid);

        return {
            success: true,
            transactions
        };

    }

    /* -----------------------------------------------------
       MEMBER POINTS HISTORY
       GET /member/points-history
       ----------------------------------------------------- */

    if (
        pathname === "/member/points-history" &&
        method === "GET"
    ) {

        const history =
            await getMemberPointsHistory(env, uid);

        return {
            success: true,
            history
        };

    }

    throw new Error("Member endpoint not found.");

}

/* =========================================================
   MAIN FETCH HANDLER
   ========================================================= */

const worker_default = {

    async fetch(request, env) {

        /* -------------------------------------------------
           PREFLIGHT
           ------------------------------------------------- */

        if (request.method === "OPTIONS") {
            return handleOptions(request);
        }

        /* -------------------------------------------------
           ORIGIN VALIDATION
           ------------------------------------------------- */

        const origin =
            request.headers.get("Origin");

        if (
            origin &&
            origin !== ALLOWED_ORIGIN
        ) {

            return new Response(
                JSON.stringify({
                    success: false,
                    error: "Origin not allowed."
                }),
                {
                    status: 403,
                    headers: {
                        "Content-Type": "application/json"
                    }
                }
            );

        }

        const url = new URL(request.url);

        const pathname =
            url.pathname.replace(/\/+$/, "") || "/";

        const method = request.method.toUpperCase();

        try {

            /* ---------------------------------------------
   HEALTH CHECK
   GET /health
   --------------------------------------------- */

if (
    pathname === "/health" &&
    method === "GET"
) {

    return jsonResponse(
        {
            success: true,
            service: "GAEL TECH API",
            version: VERSION,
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
                "admin-registration-payments",
                "admin-deposit-management",
                "admin-withdrawal-management",
                "admin-referral-management",
                "admin-notifications",
                "admin-activity-logs",
                "member-notifications",
                "member-transactions",
                "member-points-history"
            ]
        },
        200,
        request
    );

}

/* ---------------------------------------------
   ROOT STATUS
   GET /
   --------------------------------------------- */

if (
    pathname === "/" &&
    method === "GET"
) {

    return jsonResponse(
        {
            success: true,
            service: "GAEL TECH API",
            version: VERSION,
            status: "online",
            health: "/health"
        },
        200,
        request
    );

}

/* ---------------------------------------------
   ADMIN ROUTES
   --------------------------------------------- */

if (pathname.startsWith("/admin/")) {

    const result = await handleAdminRequest(
        request,
        env,
        pathname,
        method
    );

    return jsonResponse(
        result,
        200,
        request
    );

}

/* ---------------------------------------------
   MEMBER ROUTES
   --------------------------------------------- */

if (pathname.startsWith("/member/")) {

    const result = await handleMemberRequest(
        request,
        env,
        pathname,
        method
    );

    return jsonResponse(
        result,
        200,
        request
    );

}

/* ---------------------------------------------
   PUBLIC TASK LIST
   GET /tasks
   --------------------------------------------- */

if (
    pathname === "/tasks" &&
    method === "GET"
) {

    const tasks = await listAvailableTasks(env);

    return jsonResponse(
        {
            success: true,
            tasks
        },
        200,
        request
    );

}

/* ---------------------------------------------
   NOT FOUND
   --------------------------------------------- */

return errorResponse(
    "API endpoint not found.",
    404,
    request
);

} catch (error) {

    const status = getErrorStatus(error);

    return errorResponse(
        error?.message || "Internal server error.",
        status,
        request
    );

}

}

};

/* ---------------------------------------------
   FINAL WORKER EXPORT
   --------------------------------------------- */

export default worker_default;

/* ---------------------------------------------
   END OF GAEL TECH WORKER v13.0
   --------------------------------------------- */
