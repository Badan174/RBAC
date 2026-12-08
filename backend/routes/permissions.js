const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { sha256 } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const filter = {};
  if (req.query.resource) {
    filter.resource = String(req.query.resource).trim();
  }

  const docs = await Permission.find(filter).sort({ resource: 1, code: 1 });
  const data = docs.map((p) => ({
    code: p.code,
    resource: p.resource,
    action: p.action,
    description: p.description,
  }));

  const payload = { data, meta: { totalItems: data.length } };
  const etag = `W/"${sha256(JSON.stringify(payload)).slice(0, 16)}"`;

  res.set("ETag", etag);
  res.set("Cache-Control", "private, must-revalidate");

  if (req.get("If-None-Match") === etag) {
    return res.status(304).end();
  }

  return res.json(payload);
});

module.exports = router;
