const crypto = require("crypto");
const mongoose = require("mongoose");

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

const sha256 = (value) => crypto.createHash("sha256").update(String(value)).digest("hex");

function fail(res, status, code, message, details) {
  const error = { code, message };
  if (details && details.length) error.details = details;
  return res.status(status).json({ error });
}

const detail = (field, issue, message) => ({ field, issue, message });

function notAllowedFields(body, allowed) {
  return Object.keys(body || {})
    .filter((k) => !allowed.includes(k))
    .map((k) => detail(k, "FIELD_NOT_ALLOWED", `Trường '${k}' không được phép gửi lên endpoint này.`));
}

const isObjectId = (id) =>
  mongoose.isValidObjectId(id) && String(new mongoose.Types.ObjectId(id)) === String(id);

function parsePaging(query, details) {
  const hasPage = query.page !== undefined;
  const hasLimit = query.limit !== undefined;
  const page = !hasPage ? 1 : query.page === "" ? NaN : Number(query.page);
  const limit = !hasLimit ? 10 : query.limit === "" ? NaN : Number(query.limit);
  if (!Number.isInteger(page) || page < 1) {
    details.push(detail("page", "INVALID_VALUE", "page phải là số nguyên >= 1."));
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    details.push(detail("limit", "OUT_OF_RANGE", "limit phải trong khoảng 1–100."));
  }
  return { page, limit };
}

function parseSort(raw, allowed, details) {
  const sort = {};
  for (const part of String(raw).split(",").map((s) => s.trim()).filter(Boolean)) {
    const field = part.replace(/^-/, "");
    if (!allowed.includes(field)) {
      details.push(detail("sort", "FIELD_NOT_SORTABLE", `Không sắp xếp được theo '${field}'.`));
      continue;
    }
    sort[field] = part.startsWith("-") ? -1 : 1;
  }
  return sort;
}

const escapeRegex = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const VI_CHAR_MAP = {
  a: "[aàáảãạăằắẳẵặâầấẩẫậ]",
  e: "[eèéẻẽẹêềếểễệ]",
  i: "[iìíỉĩị]",
  o: "[oòóỏõọôồốổỗộơờớởỡợ]",
  u: "[uùúủũụưừứửữự]",
  y: "[yỳýỷỹỵ]",
  d: "[dđ]",
};

function buildVietnameseRegex(raw) {
  const escaped = escapeRegex(String(raw).trim());
  return escaped.replace(/\\.|[aeioudy]/gi, (m) => {
    if (m.startsWith("\\")) return m;
    return VI_CHAR_MAP[m.toLowerCase()] || m;
  });
}

const pageMeta = (page, limit, totalItems) => ({
  page,
  limit,
  totalItems,
  totalPages: Math.max(1, Math.ceil(totalItems / limit)),
});

const roleSummary = (r) => ({ id: String(r._id), code: r.code, name: r.name });

function userView(u) {
  return {
    id: String(u._id),
    email: u.email,
    fullName: u.fullName,
    phone: u.phone ?? null,
    status: u.status,
    roles: (u.roles || []).filter((r) => r && r.code).map(roleSummary),
    lastLoginAt: u.lastLoginAt ?? null,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
  };
}

function roleView(r, userCount) {
  return {
    id: String(r._id),
    code: r.code,
    name: r.name,
    description: r.description ?? null,
    isSystem: Boolean(r.isSystem),
    permissions: [...(r.permissions || [])],
    userCount,
    createdAt: r.createdAt,
    updatedAt: r.updatedAt,
  };
}

function auditLogView(a) {
  return {
    id: String(a._id),
    actorId: a.actorId ? String(a.actorId) : null,
    actorEmail: a.actorEmail ?? null,
    actorName: a.actorName ?? null,
    action: a.action,
    targetType: a.targetType,
    targetId: a.targetId ?? null,
    targetLabel: a.targetLabel ?? null,
    details: a.details || {},
    ip: a.ip ?? null,
    createdAt: a.createdAt,
  };
}

module.exports = {
  PASSWORD_RE,
  sha256,
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  buildVietnameseRegex,
  pageMeta,
  roleSummary,
  userView,
  roleView,
  auditLogView,
};
