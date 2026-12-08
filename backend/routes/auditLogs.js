const express = require("express");
const AuditLog = require("../models/AuditLog");
const { authenticate, requirePermission } = require("../middleware/auth");
const {
  fail,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  auditLogView,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

router.get("/", requirePermission("users:read", "roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["createdAt", "action"], details);
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = {};
  if (q.action && String(q.action).trim()) {
    filter.action = String(q.action).trim();
  }
  if (q.targetType && String(q.targetType).trim()) {
    filter.targetType = String(q.targetType).trim();
  }
  if (q.q && String(q.q).trim()) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ actorEmail: re }, { actorName: re }, { targetLabel: re }, { action: re }];
  }

  const [items, totalItems] = await Promise.all([
    AuditLog.find(filter)
      .sort({ ...sort, _id: -1 })
      .skip((page - 1) * limit)
      .limit(limit),
    AuditLog.countDocuments(filter),
  ]);

  return res.json({ data: items.map(auditLogView), meta: pageMeta(page, limit, totalItems) });
});

module.exports = router;
