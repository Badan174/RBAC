const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const { recordAudit } = require("../utils/audit");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
  userView,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: "Dữ liệu đầu vào không hợp lệ.",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };
  }
  const uniquePerms = [...new Set(perms)];
  const known = new Set(
    (await Permission.find({ code: { $in: uniquePerms } })).map((p) => p.code)
  );
  const unknown = uniquePerms.filter((p) => !known.has(p));
  if (unknown.length) {
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      message: `Có mã quyền không tồn tại: ${unknown.join(", ")}.`,
      details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)),
    };
  }
  return null;
}

router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = {};
  if (q.q && String(q.q).trim()) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }

  const [roles, totalItems] = await Promise.all([
    Role.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit),
    Role.countDocuments(filter),
  ]);

  const counts = await Promise.all(roles.map((r) => countUsers(r._id)));
  const data = roles.map((r, i) => roleView(r, counts[i]));

  return res.json({ data, meta: pageMeta(page, limit, totalItems) });
});

router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const perms = body.permissions === undefined ? [] : body.permissions;
  const permErr = await checkPermissionList(perms);
  if (permErr) {
    return fail(res, permErr.status, permErr.code, permErr.message, permErr.details);
  }

  const uniquePerms = [...new Set(perms)];
  const missing = missingPermissions(uniquePerms, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể cấp quyền bạn không có: ${missing.join(", ")}.`
    );
  }

  if (body.code && (await Role.exists({ code: String(body.code).trim() }))) {
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
  }

  const role = await Role.create({
    code: body.code,
    name: body.name,
    description: body.description === "" || body.description === undefined ? null : body.description,
    permissions: uniquePerms,
  });

  await recordAudit(req, {
    action: "ROLE_CREATE",
    targetType: "role",
    targetId: role._id,
    targetLabel: role.code,
    details: { permissions: role.permissions },
  });

  return res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  const usersCount = await countUsers(req.role._id);
  return res.json(roleView(req.role, usersCount));
});

router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["name", "description"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const changedFields = [];
  if ("name" in body) {
    req.role.name = body.name;
    changedFields.push("name");
  }
  if ("description" in body) {
    req.role.description = body.description === "" ? null : body.description;
    changedFields.push("description");
  }

  await req.role.save();
  if (changedFields.length) {
    await recordAudit(req, {
      action: "ROLE_UPDATE",
      targetType: "role",
      targetId: req.role._id,
      targetLabel: req.role.code,
      details: { changedFields },
    });
  }

  const usersCount = await countUsers(req.role._id);
  return res.json(roleView(req.role, usersCount));
});

router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) {
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  }

  const usersCount = await countUsers(req.role._id);
  if (usersCount > 0) {
    return fail(
      res,
      409,
      "ROLE_IN_USE",
      `Vai trò đang được gán cho ${usersCount} người dùng, không thể xóa.`
    );
  }

  await req.role.deleteOne();

  await recordAudit(req, {
    action: "ROLE_DELETE",
    targetType: "role",
    targetId: req.role._id,
    targetLabel: req.role.code,
  });

  return res.status(204).end();
});

router.get(
  "/:roleId/permissions",
  requirePermission("roles:read"),
  loadRole,
  async (req, res) => {
    const docs = await Permission.find({ code: { $in: req.role.permissions } }).sort({
      resource: 1,
      code: 1,
    });
    const data = docs.map((p) => ({
      code: p.code,
      resource: p.resource,
      action: p.action,
      description: p.description,
    }));
    return res.json({ data, meta: { totalItems: data.length } });
  }
);

router.put(
  "/:roleId/permissions",
  requirePermission("roles:update"),
  loadRole,
  async (req, res) => {
    const body = req.body || {};
    const details = notAllowedFields(body, ["permissions"]);
    if (details.length) {
      return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
    }

    if (req.role.isSystem) {
      return fail(
        res,
        409,
        "SYSTEM_ROLE_PROTECTED",
        "Không thể thay đổi bộ quyền của vai trò hệ thống."
      );
    }

    const permErr = await checkPermissionList(body.permissions);
    if (permErr) {
      return fail(res, permErr.status, permErr.code, permErr.message, permErr.details);
    }

    const nextPerms = [...new Set(body.permissions)];
    const currentSet = new Set(req.role.permissions);
    const nextSet = new Set(nextPerms);

    const added = nextPerms.filter((p) => !currentSet.has(p));
    const removed = req.role.permissions.filter((p) => !nextSet.has(p));
    const missing = missingPermissions([...added, ...removed], req.permissions);

    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể thêm hoặc bớt quyền bạn không có: ${missing.join(", ")}.`
      );
    }

    req.role.permissions = nextPerms;
    await req.role.save();

    await recordAudit(req, {
      action: "ROLE_PERMISSIONS_UPDATE",
      targetType: "role",
      targetId: req.role._id,
      targetLabel: req.role.code,
      details: { added, removed },
    });

    const usersCount = await countUsers(req.role._id);
    return res.json(roleView(req.role, usersCount));
  }
);

router.get(
  "/:roleId/users",
  requirePermission("roles:read", "users:read"),
  loadRole,
  async (req, res) => {
    const q = req.query;
    const details = [];
    const { page, limit } = parsePaging(q, details);
    const sort = parseSort(q.sort || "fullName", ["fullName", "email", "createdAt"], details);
    if (details.length) {
      return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
    }

    const filter = { roles: req.role._id, status: { $ne: "deleted" } };
    const [items, totalItems] = await Promise.all([
      User.find(filter)
        .sort({ ...sort, _id: 1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .populate("roles"),
      User.countDocuments(filter),
    ]);

    return res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
  }
);

module.exports = router;
