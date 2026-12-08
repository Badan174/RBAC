const crypto = require("crypto");
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const RevokedToken = require("../models/RevokedToken");
const { authenticate } = require("../middleware/auth");
const { recordAudit } = require("../utils/audit");
const { PASSWORD_RE, sha256, fail, detail, notAllowedFields, userView } = require("../utils/http");

const router = express.Router();

const getAccessTtl = () => Number(process.env.ACCESS_TOKEN_TTL || 3600);
const getRefreshTtl = () => Number(process.env.REFRESH_TOKEN_TTL || 604800);
const getMaxAttempts = () => Number(process.env.LOGIN_MAX_ATTEMPTS || 5);
const getWindowMs = () => Number(process.env.LOGIN_WINDOW_MS || 15 * 60 * 1000);

const failedAttempts = new Map();

function resetLoginAttempts() {
  failedAttempts.clear();
}

function getClientIp(req) {
  const forwarded = (req.get("x-forwarded-for") || "").split(",")[0].trim();
  return forwarded || req.ip || "unknown";
}

function checkRateLimit(key) {
  const now = Date.now();
  const windowMs = getWindowMs();
  const maxAttempts = getMaxAttempts();
  const list = (failedAttempts.get(key) || []).filter((ts) => now - ts < windowMs);
  if (list.length === 0) {
    failedAttempts.delete(key);
    return { blocked: false, retryAfterSec: 0 };
  }
  failedAttempts.set(key, list);
  if (list.length >= maxAttempts) {
    const oldest = list[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    return { blocked: true, retryAfterSec };
  }
  return { blocked: false, retryAfterSec: 0 };
}

function recordFailedAttempt(key) {
  const now = Date.now();
  const windowMs = getWindowMs();
  const list = (failedAttempts.get(key) || []).filter((ts) => now - ts < windowMs);
  list.push(now);
  failedAttempts.set(key, list);
}

async function issueTokenPair(user) {
  const accessTtl = getAccessTtl();
  const refreshTtl = getRefreshTtl();
  const accessToken = jwt.sign({ sub: String(user._id) }, process.env.JWT_SECRET, {
    expiresIn: accessTtl,
  });
  const refreshToken = crypto.randomBytes(48).toString("hex");
  await RefreshToken.create({
    tokenHash: sha256(refreshToken),
    userId: user._id,
    expiresAt: new Date(Date.now() + refreshTtl * 1000),
  });
  return {
    tokenType: "Bearer",
    accessToken,
    expiresIn: accessTtl,
    refreshToken,
    refreshExpiresIn: refreshTtl,
  };
}

router.post("/auth/tokens", async (req, res) => {
  const { grantType, email, password, refreshToken } = req.body || {};

  if (grantType === "refresh_token") {
    if (!refreshToken || typeof refreshToken !== "string") {
      return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", [
        detail("refreshToken", "REQUIRED", "Thiếu refreshToken."),
      ]);
    }
    const existing = await RefreshToken.findOne({
      tokenHash: sha256(refreshToken),
      revokedAt: null,
      expiresAt: { $gt: new Date() },
    });
    if (!existing) {
      return fail(res, 401, "INVALID_TOKEN", "Refresh token không hợp lệ hoặc đã hết hạn.");
    }
    const user = await User.findById(existing.userId);
    if (!user || user.status !== "active") {
      return fail(res, 401, "INVALID_TOKEN", "Tài khoản không còn hoạt động.");
    }
    existing.revokedAt = new Date();
    await existing.save();

    const tokens = await issueTokenPair(user);
    res.set("Cache-Control", "no-store");
    return res.json(tokens);
  }

  const details = [];
  if (grantType !== "password") {
    details.push(detail("grantType", "UNSUPPORTED", "grantType phải là 'password' hoặc 'refresh_token'."));
  }
  if (!email) details.push(detail("email", "REQUIRED", "Thiếu email."));
  if (!password) details.push(detail("password", "REQUIRED", "Thiếu mật khẩu."));
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const limitKey = `${getClientIp(req)}:${normalizedEmail}`;
  const rate = checkRateLimit(limitKey);
  if (rate.blocked) {
    res.set("Retry-After", String(rate.retryAfterSec));
    return fail(
      res,
      429,
      "TOO_MANY_REQUESTS",
      `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${rate.retryAfterSec} giây.`
    );
  }

  const user = await User.findOne({
    email: normalizedEmail,
    status: { $ne: "deleted" },
  }).select("+passwordHash");

  const ok = user && (await bcrypt.compare(String(password), user.passwordHash));
  if (!ok) {
    recordFailedAttempt(limitKey);
    return fail(res, 401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }

  if (user.status === "locked") {
    return fail(res, 403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");
  }

  failedAttempts.delete(limitKey);
  user.lastLoginAt = new Date();
  await user.save();

  const tokens = await issueTokenPair(user);
  req.user = user;
  await recordAudit(req, {
    action: "AUTH_LOGIN",
    targetType: "auth",
    targetId: user._id,
    targetLabel: user.email,
  });

  res.set("Cache-Control", "no-store");
  return res.json(tokens);
});

router.delete("/auth/tokens", authenticate, async (req, res) => {
  const { refreshToken, allDevices } = req.body || {};
  const expiresAt = new Date((req.tokenExp || Math.floor(Date.now() / 1000) + getAccessTtl()) * 1000);
  const tokenHash = sha256(req.token);

  await RevokedToken.updateOne(
    { tokenHash },
    { $setOnInsert: { tokenHash, expiresAt } },
    { upsert: true }
  );

  if (allDevices) {
    await RefreshToken.updateMany(
      { userId: req.user._id, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
  } else if (refreshToken && typeof refreshToken === "string") {
    await RefreshToken.updateOne(
      { tokenHash: sha256(refreshToken), userId: req.user._id, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
  }

  await recordAudit(req, {
    action: "AUTH_LOGOUT",
    targetType: "auth",
    targetId: req.user._id,
    targetLabel: req.user.email,
    details: { allDevices: Boolean(allDevices) },
  });

  return res.status(204).end();
});

router.get("/me", authenticate, (req, res) => {
  return res.json({ ...userView(req.user), permissions: [...req.permissions].sort() });
});

router.patch("/me", authenticate, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["fullName", "phone"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const changedFields = [];
  if ("fullName" in body) {
    req.user.fullName = body.fullName;
    changedFields.push("fullName");
  }
  if ("phone" in body) {
    req.user.phone = body.phone === "" ? null : body.phone;
    changedFields.push("phone");
  }

  await req.user.save();
  if (changedFields.length) {
    await recordAudit(req, {
      action: "ME_UPDATE",
      targetType: "user",
      targetId: req.user._id,
      targetLabel: req.user.email,
      details: { changedFields },
    });
  }

  return res.json({ ...userView(req.user), permissions: [...req.permissions].sort() });
});

router.put("/me/password", authenticate, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["currentPassword", "newPassword"]);
  if (!body.currentPassword) {
    details.push(detail("currentPassword", "REQUIRED", "Mật khẩu hiện tại không được để trống."));
  }
  if (!body.newPassword) {
    details.push(detail("newPassword", "REQUIRED", "Mật khẩu mới không được để trống."));
  } else if (!PASSWORD_RE.test(String(body.newPassword))) {
    details.push(
      detail(
        "newPassword",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const user = await User.findById(req.user._id).select("+passwordHash");
  const ok = user && (await bcrypt.compare(String(body.currentPassword), user.passwordHash));
  if (!ok) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", [
      detail("currentPassword", "INVALID_VALUE", "Mật khẩu hiện tại không đúng."),
    ]);
  }

  user.passwordHash = await bcrypt.hash(String(body.newPassword), 10);
  await user.save();

  await RefreshToken.updateMany(
    { userId: user._id, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  await recordAudit(req, {
    action: "ME_PASSWORD_CHANGE",
    targetType: "user",
    targetId: user._id,
    targetLabel: user.email,
  });

  return res.status(204).end();
});

module.exports = router;
module.exports.resetLoginAttempts = resetLoginAttempts;
