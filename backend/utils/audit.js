const AuditLog = require("../models/AuditLog");

async function recordAudit(req, { action, targetType, targetId = null, targetLabel = null, details = {} }) {
  try {
    const actor = req.user || null;
    const forwarded = (req.get("x-forwarded-for") || "").split(",")[0].trim();
    const ip = forwarded || req.ip || null;
    await AuditLog.create({
      actorId: actor ? actor._id : null,
      actorEmail: actor ? actor.email : null,
      actorName: actor ? actor.fullName : null,
      action,
      targetType,
      targetId: targetId ? String(targetId) : null,
      targetLabel: targetLabel || null,
      details,
      ip,
    });
  } catch (err) {
    console.error("AuditLog error:", err.message);
  }
}

module.exports = { recordAudit };
