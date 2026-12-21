async function firestoreRequest(env, path, options = {}) {
  const accessToken = await getGoogleAccessToken(env);

  const endpoint = path.startsWith(":")
    ? `${FIRESTORE_BASE}${path}`
    : `${FIRESTORE_BASE}${path.startsWith("/") ? path : "/" + path}`;

  const response = await fetch(endpoint, {
    ...options,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const text = await response.text();
  let result = {};

  try {
    result = text ? JSON.parse(text) : {};
  } catch {
    result = { raw: text };
  }

  if (!response.ok) {
    const error = new Error(
      result.error?.message ||
      `Firestore request failed (${response.status}).`
    );

    error.status = response.status;
    error.details = result;
    throw error;
  }

  return result;
}async function extractCertificatePublicKey(certificateBytes) {
  let offset = 0;

  function readTLV() {
    const start = offset;
    const tag = certificateBytes[offset++];

    let length = certificateBytes[offset++];

    if (length & 0x80) {
      const count = length & 0x7f;

      if (count === 0 || count > 4) {
        throw new Error("Invalid certificate length.");
      }

      length = 0;

      for (let i = 0; i < count; i++) {
        length = (length << 8) |
          certificateBytes[offset++];
      }
    }

    const contentStart = offset;
    const end = contentStart + length;

    if (end > certificateBytes.length) {
      throw new Error("Invalid certificate structure.");
    }

    offset = end;

    return {
      tag,
      start,
      contentStart,
      end
    };
  }

  function children(element) {
    const savedOffset = offset;
    const result = [];

    offset = element.contentStart;

    while (offset < element.end) {
      result.push(readTLV());
    }

    offset = savedOffset;
    return result;
  }

  const certificate = readTLV();

  if (certificate.tag !== 0x30) {
    throw new Error("Invalid X.509 certificate.");
  }

  const certificateChildren = children(certificate);
  const tbs = certificateChildren[0];

  if (!tbs || tbs.tag !== 0x30) {
    throw new Error("Invalid certificate TBS section.");
  }

  const tbsChildren = children(tbs);

  // Locate SubjectPublicKeyInfo.
  const spki = tbsChildren.find((element, index) => {
    return element.tag === 0x30 &&
      index >= 5;
  });

  if (!spki) {
    throw new Error("Certificate public key not found.");
  }

  return certificateBytes.slice(spki.start, spki.end);
}// ======================================================
// PART 3/5 — CAMPAIGNS, TASKS AND REWARD RULES
// ======================================================

// ------------------------------------------------------
// CONSTANTS
// ------------------------------------------------------

const TASK_REWARD = 50;
const DAILY_TASK_LIMIT = 3;
const DEFAULT_TASK_DURATION = 60;

const REFERRAL_COMMISSIONS = {
  level1: 1500,
  level2: 750,
  level3: 300
};

const REGISTRATION_FEE = 5000;
const MINIMUM_WITHDRAWAL = 10000;

// ------------------------------------------------------
// DATE HELPERS
// ------------------------------------------------------

function getDateKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function getDayStart(date = new Date()) {
  const result = new Date(date);
  result.setUTCHours(0, 0, 0, 0);
  return result;
}

function getNextDayStart(date = new Date()) {
  const result = getDayStart(date);
  result.setUTCDate(result.getUTCDate() + 1);
  return result;
}

// ------------------------------------------------------
// ID GENERATION
// ------------------------------------------------------

function generateId(prefix = "GT") {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
}

function generateReferralCode() {
  const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const random = new Uint8Array(10);

  crypto.getRandomValues(random);

  let code = "GT";

  for (const byte of random) {
    code += characters[byte % characters.length];
  }

  return code;
}

// ------------------------------------------------------
// CAMPAIGN HELPERS
// ------------------------------------------------------

async function getCampaign(env, campaignId) {
  return getDocument(env, "campaigns", campaignId);
}

function isCampaignActive(campaign) {
  if (!campaign) return false;

  if (
    campaign.status !== "active" ||
    campaign.active === false
  ) {
    return false;
  }

  const now = Date.now();

  if (
    campaign.startAt &&
    new Date(campaign.startAt).getTime() > now
  ) {
    return false;
  }

  if (
    campaign.endAt &&
    new Date(campaign.endAt).getTime() < now
  ) {
    return false;
  }

  return true;
}

function getTaskMinimumDuration(campaign) {
  const duration = Number(
    campaign?.durationSeconds || DEFAULT_TASK_DURATION
  );

  return Math.max(
    DEFAULT_TASK_DURATION,
    Math.min(duration, 3600)
  );
}

// ------------------------------------------------------
// TASK SESSION HELPERS
// ------------------------------------------------------

async function getTaskSession(env, sessionId) {
  return getDocument(env, "taskSessions", sessionId);
}

function validateTaskSession(session, uid) {
  if (!session) {
    return {
      valid: false,
      message: "Task session not found."
    };
  }

  if (session.uid !== uid) {
    return {
      valid: false,
      message: "This task session does not belong to you."
    };
  }

  if (session.status !== "started") {
    return {
      valid: false,
      message: "This task session is no longer active."
    };
  }

  const start = new Date(session.startedAt).getTime();

  if (!Number.isFinite(start)) {
    return {
      valid: false,
      message: "Invalid task session."
    };
  }

  const elapsed = Math.floor((Date.now() - start) / 1000);

  if (elapsed < Number(session.minimumDurationSeconds || 60)) {
    return {
      valid: false,
      remainingSeconds:
        Number(session.minimumDurationSeconds || 60) - elapsed,
      message: "The required task time has not elapsed."
    };
  }

  return {
    valid: true,
    elapsedSeconds: elapsed
  };
}

// ------------------------------------------------------
// APPROVED TASK COUNT
// ------------------------------------------------------

async function getApprovedTasksToday(env, uid) {
  const documents = await queryCollection(
    env,
    "taskSubmissions",
    500
  );

  const today = getDateKey();

  return documents.filter(item => {
    const approvedAt = item.approvedAt || item.completedAt;

    return (
      item.uid === uid &&
      item.status === "approved" &&
      approvedAt &&
      getDateKey(new Date(approvedAt)) === today
    );
  }).length;
}

async function getDailyTaskStatus(env, uid) {
  const approved = await getApprovedTasksToday(env, uid);

  return {
    approved,
    limit: DAILY_TASK_LIMIT,
    remaining: Math.max(0, DAILY_TASK_LIMIT - approved),
    rewardPerTask: TASK_REWARD,
    maximumDailyPoints: DAILY_TASK_LIMIT * TASK_REWARD
  };
}

// ------------------------------------------------------
// TASK REWARD LEDGER
// ------------------------------------------------------

function createTaskRewardLedger(
  uid,
  campaignId,
  sessionId
) {
  return {
    uid,
    campaignId,
    sessionId,
    type: "task_reward",
    amount: TASK_REWARD,
    currency: "POINTS",
    status: "approved",
    createdAt: nowISO()
  };
}

// ------------------------------------------------------
// REGISTRATION PAYMENT VALIDATION
// ------------------------------------------------------

function validateRegistrationPayment(data) {
  if (Number(data.amount) !== REGISTRATION_FEE) {
    return {
      valid: false,
      message: "Registration fee must be 5,000 FC."
    };
  }

  const allowedMethods = [
    "Airtel Money",
    "M-Pesa",
    "Orange Money",
    "Afrimoney"
  ];

  if (!allowedMethods.includes(data.method)) {
    return {
      valid: false,
      message: "Select a valid payment method."
    };
  }

  return { valid: true };
}

// ------------------------------------------------------
// WITHDRAWAL VALIDATION
// ------------------------------------------------------

function validateWithdrawalAmount(amount) {
  if (!Number.isFinite(amount) || amount < MINIMUM_WITHDRAWAL) {
    return {
      valid: false,
      message: "Minimum withdrawal is 10,000 FC."
    };
  }

  return { valid: true };
}

// ======================================================
// END OF PART 3/5
// Continue with Part 4.
// ======================================================// ======================================================
// PART 4/5 — MEMBER API AND AUTOMATIC TASK APPROVAL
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
  const result = await requireActiveMember(env, auth);

  if (!result.success) {
    return result.response;
  }

  const user = result.user;

  return successResponse({
    member: {
      uid: auth.uid,
      fullName: user.fullName || user.name || "",
      name: user.name || user.fullName || "",
      email: user.email || auth.email || "",
      phone: user.phone || auth.phoneNumber || "",
      referralCode: user.referralCode || "",
      role: user.role || "member",
      status: user.status || "active",
      paymentStatus: user.paymentStatus,
      registrationStatus: user.registrationStatus,
      accountActive: true,
      cashBalance: getNumber(user.cashBalance),
      referralBalance: getNumber(user.referralBalance),
      entertainmentPoints: getNumber(user.entertainmentPoints),
      createdAt: user.createdAt || null
    }
  });
}

// ------------------------------------------------------
// AVAILABLE TASKS
// ------------------------------------------------------

async function handleGetTasks(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;

  const member = await requireActiveMember(env, auth);

  if (!member.success) {
    return member.response;
  }

  const campaigns = await queryCollection(
    env,
    "campaigns",
    500
  );

  const tasks = campaigns
    .filter(isCampaignActive)
    .map(campaign => ({
      id: campaign.id,
      title: campaign.title || "Available task",
      description: campaign.description || "",
      category: campaign.category || "daily",
      reward: TASK_REWARD,
      durationSeconds: getTaskMinimumDuration(campaign),
      url: campaign.url || "",
      status: "available"
    }));

  const daily = await getDailyTaskStatus(env, auth.uid);

  return successResponse({
    tasks,
    daily,
    rewardPerTask: TASK_REWARD,
    dailyLimit: DAILY_TASK_LIMIT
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

  const campaign = await getCampaign(env, campaignId);

  if (!isCampaignActive(campaign)) {
    return errorResponse("This task is not available.", 404);
  }

  const daily = await getDailyTaskStatus(env, auth.uid);

  if (daily.remaining <= 0) {
    return errorResponse(
      "You have reached your daily limit of 3 approved tasks.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const sessionId = generateId("SESSION");
  const startedAt = nowISO();

  const session = {
    uid: auth.uid,
    campaignId,
    status: "started",
    startedAt,
    dateKey: getDateKey(),
    minimumDurationSeconds:
      getTaskMinimumDuration(campaign),
    createdAt: startedAt,
    updatedAt: startedAt
  };

  try {
    await createOnlyWrite(
      env,
      "taskSessions",
      sessionId,
      session
    );
  } catch (error) {
    console.error("Task session creation failed:", error);

    return errorResponse(
      "Unable to start this task.",
      500
    );
  }

  return successResponse({
    sessionId,
    campaignId,
    startedAt,
    durationSeconds: session.minimumDurationSeconds,
    reward: TASK_REWARD,
    message: "Task started successfully."
  }, 201);
}

// ------------------------------------------------------
// ATOMIC TASK COMPLETION
// ------------------------------------------------------

async function commitTaskCompletion(
  env,
  uid,
  user,
  sessionId,
  session,
  ledgerId,
  ledger,
  newPoints
) {
  if (!user._updateTime || !session._updateTime) {
    throw new Error("Missing Firestore updateTime.");
  }

  const userPath =
    `${FIRESTORE_BASE}/users/${encodeURIComponent(uid)}`;

  const sessionPath =
    `${FIRESTORE_BASE}/taskSessions/${encodeURIComponent(sessionId)}`;

  const ledgerPath =
    `${FIRESTORE_BASE}/pointsLedger/${encodeURIComponent(ledgerId)}`;

  const now = nowISO();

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
          approved: true,
          reward: TASK_REWARD,
          approvedAt: now,
          completedAt: now,
          updatedAt: now
        })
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

  return commitFirestoreWrites(env, writes);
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

  if (!session) {
    return errorResponse("Task session not found.", 404);
  }

  if (session.uid !== auth.uid) {
    return errorResponse("Access denied.", 403);
  }

  if (session.status === "approved") {
    return successResponse({
      alreadyCompleted: true,
      reward: 0,
      message: "This task has already been approved."
    });
  }

  const validation = validateTaskSession(
    session,
    auth.uid
  );

  if (!validation.valid) {
    return errorResponse(
      validation.message,
      429,
      "TASK_NOT_READY"
    );
  }

  const campaign = await getCampaign(
    env,
    session.campaignId
  );

  if (!isCampaignActive(campaign)) {
    return errorResponse(
      "This campaign is no longer active.",
      403
    );
  }

  const daily = await getDailyTaskStatus(
    env,
    auth.uid
  );

  if (daily.remaining <= 0) {
    return errorResponse(
      "Daily limit of 3 tasks reached.",
      429,
      "DAILY_LIMIT_REACHED"
    );
  }

  const user = await getUser(env, auth.uid);

  if (!user || !user._updateTime) {
    return errorResponse(
      "Unable to load member account.",
      500
    );
  }

  const currentPoints = getNumber(
    user.entertainmentPoints
  );

  const newPoints = currentPoints + TASK_REWARD;

  const ledgerId = `task_${sessionId}`;

  const ledger = createTaskRewardLedger(
    auth.uid,
    session.campaignId,
    sessionId
  );

  try {
    await commitTaskCompletion(
      env,
      auth.uid,
      user,
      sessionId,
      session,
      ledgerId,
      ledger,
      newPoints
    );

  } catch (error) {
    console.error(
      "Atomic task completion failed:",
      error
    );

    return errorResponse(
      "Task completion conflict. Refresh your dashboard and try again.",
      409,
      "TASK_COMPLETION_CONFLICT"
    );
  }

  return successResponse({
    approved: true,
    reward: TASK_REWARD,
    pointsBalance: newPoints,
    message:
      "Task automatically approved. 50 entertainment points credited."
  });
}

// ------------------------------------------------------
// DAILY TASK STATUS
// ------------------------------------------------------

async function handleTaskDaily(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;

  const member = await requireActiveMember(env, auth);

  if (!member.success) {
    return member.response;
  }

  const daily = await getDailyTaskStatus(
    env,
    auth.uid
  );

  return successResponse({
    daily
  });
}

// ------------------------------------------------------
// DISABLE OLD MANUAL TASK SUBMISSION
// ------------------------------------------------------

async function handleLegacyTaskSubmission() {
  return errorResponse(
    "Manual task submissions are disabled. Use automatic task completion.",
    410,
    "LEGACY_SUBMISSION_DISABLED"
  );
}

// ======================================================
// END OF PART 4/5
// Continue with Part 5.
// ======================================================// ======================================================
// GAEL TECH WORKER v6.3
// PART 5/5 — PAYMENTS, WITHDRAWALS, REFERRALS, ADMIN,
// CORS AND MAIN ROUTER
// ======================================================

// ------------------------------------------------------
// REGISTRATION PAYMENT SUBMISSION
// ------------------------------------------------------

async function handleRegistrationPayment(request, env) {
  const authentication = await requireAuthentication(request);

  if (!authentication.success) {
    return authentication.response;
  }

  const auth = authentication.auth;
  const user = await getUser(env, auth.uid);

  if (!user) {
    return errorResponse("Member account not found.", 404);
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

  const paymentId = generateId("PAYMENT");
  const now = nowISO();

  try {
    await createOnlyWrite(
      env,
      "registrationPayments",
      paymentId,
      {
        uid: auth.uid,
        amount: REGISTRATION_FEE,
        currency: "FC",
        method,
        transactionReference: reference,
        status: "pending",
        createdAt: now,
        updatedAt: now
      }
    );
  } catch (error) {
    console.error("Registration payment error:", error);

    return errorResponse(
      "Unable to submit registration payment.",
      500
    );
  }

  return successResponse({
    paymentId,
    status: "pending",
    message: "Payment submitted for administrator review."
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
    return errorResponse("Complete all withdrawal details.");
  }

  const user = member.user;
  const availableBalance = getNumber(user.referralBalance);

  if (amount > availableBalance) {
    return errorResponse("Insufficient referral balance.");
  }

  if (!user._updateTime) {
    return errorResponse("Unable to verify your wallet.", 500);
  }

  const withdrawalId = generateId("WITHDRAWAL");
  const now = nowISO();

  const withdrawalPath =
    `${FIRESTORE_BASE}/withdrawals/${withdrawalId}`;

  const userPath =
    `${FIRESTORE_BASE}/users/${encodeURIComponent(auth.uid)}`;

  try {
    await commitFirestoreWrites(env, [
      {
        update: {
          name: userPath,
          fields: encodeFirestoreFields({
            referralBalance: availableBalance - amount,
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
    console.error("Withdrawal creation error:", error);

    return errorResponse(
      "Withdrawal could not be created. Refresh your wallet and try again.",
      409,
      "WITHDRAWAL_CONFLICT"
    );
  }

  return successResponse({
    withdrawalId,
    status: "pending",
    message: "Withdrawal request submitted for review."
  }, 201);
}

// ------------------------------------------------------
// REFERRAL COMMISSION CREATION
// ------------------------------------------------------

async function creditReferralCommissions(
  env,
  activatedUser
) {
  const sponsorCode = getString(
    activatedUser.sponsorCode ||
    activatedUser.referralCodeUsed,
    50
  );

  if (!sponsorCode) return;

  const referralCode = await getDocument(
    env,
    "referralCodes",
    sponsorCode
  );

  if (!referralCode?.uid) return;

  const levels = [
    {
      level: 1,
      uid: referralCode.uid,
      amount: REFERRAL_COMMISSIONS.level1
    }
  ];

  const firstSponsor = await getUser(env, referralCode.uid);

  if (firstSponsor?.sponsorCode) {
    const secondCode = await getDocument(
      env,
      "referralCodes",
      firstSponsor.sponsorCode
    );

    if (secondCode?.uid) {
      levels.push({
        level: 2,
        uid: secondCode.uid,
        amount: REFERRAL_COMMISSIONS.level2
      });

      const secondSponsor = await getUser(env, secondCode.uid);

      if (secondSponsor?.sponsorCode) {
        const thirdCode = await getDocument(
          env,
          "referralCodes",
          secondSponsor.sponsorCode
        );

        if (thirdCode?.uid) {
          levels.push({
            level: 3,
            uid: thirdCode.uid,
            amount: REFERRAL_COMMISSIONS.level3
          });
        }
      }
    }
  }

  const commissionId = `activation_${activatedUser.id || activatedUser.uid}`;

  for (const level of levels) {
    if (level.uid === activatedUser.uid) continue;

    const sponsor = await getUser(env, level.uid);

    if (!sponsor || !sponsor._updateTime) continue;

    const ledgerId = `${commissionId}_level_${level.level}`;

    const ledgerPath =
      `${FIRESTORE_BASE}/referralCommissions/${ledgerId}`;

    const userPath =
      `${FIRESTORE_BASE}/users/${encodeURIComponent(level.uid)}`;

    const now = nowISO();

    const currentBalance = getNumber(sponsor.referralBalance);

    try {
      await commitFirestoreWrites(env, [
        {
          update: {
            name: userPath,
            fields: encodeFirestoreFields({
              referralBalance: currentBalance + level.amount,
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
              uid: level.uid,
              referredUid: activatedUser.uid,
              level: level.level,
              amount: level.amount,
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
        "Referral commission credit failed:",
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

  const result = await requireAdmin(env, authentication.auth);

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
    queryCollection(env, "users", 500),
    queryCollection(env, "registrationPayments", 500),
    queryCollection(env, "withdrawals", 500),
    queryCollection(env, "referrals", 500)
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
// ADMIN COLLECTION LISTS
// ------------------------------------------------------

async function handleAdminList(request, env, collection) {
  const admin = await authorizeAdmin(request, env);

  if (!admin.success) return admin.response;

  const items = await queryCollection(
    env,
    collection,
    500
  );

  return successResponse({ items });
}

// ------------------------------------------------------
// ADMIN PAYMENT DECISION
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
  const decision = getString(body.decision, 20).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Invalid payment decision.");
  }

  const user = await getUser(env, payment.uid);

  if (!user || !payment._updateTime || !user._updateTime) {
    return errorResponse("Payment or user record is invalid.", 409);
  }

  const now = nowISO();

  const paymentPath =
    `${FIRESTORE_BASE}/registrationPayments/${encodeURIComponent(paymentId)}`;

  const userPath =
    `${FIRESTORE_BASE}/users/${encodeURIComponent(payment.uid)}`;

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
    console.error("Admin payment decision failed:", error);

    return errorResponse(
      "Payment review conflict. Refresh and try again.",
      409
    );
  }

  if (decision === "approved") {
    await creditReferralCommissions(env, {
      ...user,
      uid: payment.uid,
      id: payment.uid
    });
  }

  return successResponse({
    status: decision,
    message: `Registration payment ${decision}.`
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
  const decision = getString(body.decision, 20).toLowerCase();

  if (!["approved", "rejected"].includes(decision)) {
    return errorResponse("Invalid withdrawal decision.");
  }

  const now = nowISO();

  const writes = [];
  const withdrawalPath =
    `${FIRESTORE_BASE}/withdrawals/${encodeURIComponent(withdrawalId)}`;

  writes.push({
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
  });

  // Restore reserved balance if withdrawal is rejected.
  if (decision === "rejected") {
    const user = await getUser(env, withdrawal.uid);

    if (!user || !user._updateTime) {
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
    console.error("Withdrawal review failed:", error);

    return errorResponse(
      "Withdrawal review conflict. Refresh and try again.",
      409
    );
  }

  return successResponse({
    status: decision,
    message: `Withdrawal ${decision}.`
  });
}

// ------------------------------------------------------
// HEALTH ENDPOINT
// ------------------------------------------------------

async function handleHealth() {
  return successResponse({
    service: "GAEL TECH API",
    version: API_VERSION,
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
      "referral-commissions",
      "admin-overview",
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

  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  // CORS preflight must be handled before authentication.
  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders
    });
  }

  // Reject unexpected browser origins.
  const origin = request.headers.get("Origin");

  if (origin && origin !== ALLOWED_ORIGIN) {
    return errorResponse("Origin not allowed.", 403, "CORS_DENIED");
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

    if (method === "POST" && path === "/registration-payment") {
      return await handleRegistrationPayment(request, env);
    }

    if (method === "POST" && path === "/withdrawals") {
      return await handleCreateWithdrawal(request, env);
    }

    if (method === "GET" && path === "/admin/overview") {
      return await handleAdminOverview(request, env);
    }

    if (method === "GET" && path === "/admin/users") {
      return await handleAdminList(request, env, "users");
    }

    if (method === "GET" && path === "/admin/payments") {
      return await handleAdminList(
        request,
        env,
        "registrationPayments"
      );
    }

    if (method === "GET" && path === "/admin/withdrawals") {
      return await handleAdminList(
        request,
        env,
        "withdrawals"
      );
    }

    if (method === "GET" && path === "/admin/referrals") {
      return await handleAdminList(request, env, "referrals");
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
    console.error("GAEL TECH Worker error:", {
      message: error.message,
      status: error.status,
      stack: error.stack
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
// END OF GAEL TECH WORKER v6.3
// ======================================================
