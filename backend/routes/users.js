const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const Permission = require("../models/Permission");
const RefreshToken = require("../models/RefreshToken");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const { recordAudit } = require("../utils/audit");
const {
  PASSWORD_RE,
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  buildVietnameseRegex,
  pageMeta,
  userView,
  roleSummary,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(
    q.sort || "-createdAt",
    ["fullName", "email", "createdAt", "lastLoginAt"],
    details
  );

  if (q.status !== undefined && q.status !== "" && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (q.roleId !== undefined && q.roleId !== "" && !isObjectId(q.roleId)) {
    details.push(detail("roleId", "INVALID_VALUE", "roleId phải là ObjectId hợp lệ."));
  }
  if (q.q !== undefined && q.q !== "" && String(q.q).trim().length < 2) {
    details.push(detail("q", "MIN_LENGTH", "Từ khóa tìm kiếm q phải có ít nhất 2 ký tự."));
  }

  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId;
  if (q.q && String(q.q).trim()) {
    const re = { $regex: buildVietnameseRegex(q.q), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("roles"),
    User.countDocuments(filter),
  ]);

  return res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);

  if (!body.password) {
    details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  } else if (!PASSWORD_RE.test(String(body.password))) {
    details.push(
      detail(
        "password",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }

  if (body.roleIds !== undefined) {
    if (!Array.isArray(body.roleIds)) {
      details.push(detail("roleIds", "INVALID_TYPE", "roleIds phải là mảng ObjectId."));
    } else if (body.roleIds.some((id) => !isObjectId(id))) {
      details.push(detail("roleIds", "INVALID_VALUE", "roleIds chứa ObjectId không hợp lệ."));
    }
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  let roles = [];
  const roleIds = [...new Set((body.roleIds || []).map(String))];
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) {
      return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
    }
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) {
      return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    }
    const missing = missingPermissions(
      roles.flatMap((r) => r.permissions),
      req.permissions
    );
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò có quyền vượt quá quyền của bạn: ${missing.join(", ")}.`
      );
    }
  } else {
    roles = await Role.find({ code: "member" });
  }

  if (
    body.email &&
    (await User.exists({ email: String(body.email).trim().toLowerCase() }))
  ) {
    return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone === "" || body.phone === undefined ? null : body.phone,
    passwordHash: await bcrypt.hash(String(body.password), 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");

  await recordAudit(req, {
    action: "USER_CREATE",
    targetType: "user",
    targetId: user._id,
    targetLabel: user.email,
    details: { roles: roles.map((r) => r.code) },
  });

  return res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => {
  return res.json(userView(req.target));
});

router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["fullName", "phone", "email", "status"]);

  if ("status" in body && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "status chỉ được phép là active hoặc locked."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  if (body.status === "locked") {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản của chính mình.");
    }
    if (req.target.status === "active" && (await isLastSuperAdmin(req.target))) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể khóa người dùng super-admin đang hoạt động cuối cùng."
      );
    }
  }

  if ("email" in body && body.email) {
    const normalizedEmail = String(body.email).trim().toLowerCase();
    if (
      normalizedEmail !== req.target.email &&
      (await User.exists({ email: normalizedEmail, _id: { $ne: req.target._id } }))
    ) {
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }
  }

  const changedFields = [];
  for (const key of ["fullName", "phone", "email", "status"]) {
    if (key in body) {
      req.target[key] = key === "phone" && body[key] === "" ? null : body[key];
      changedFields.push(key);
    }
  }

  await req.target.save();
  if (changedFields.length) {
    await recordAudit(req, {
      action: "USER_UPDATE",
      targetType: "user",
      targetId: req.target._id,
      targetLabel: req.target.email,
      details: { changedFields, status: req.target.status },
    });
  }

  return res.json(userView(req.target));
});

router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  if (String(req.target._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản của chính mình.");
  }
  if (req.target.status === "active" && (await isLastSuperAdmin(req.target))) {
    return fail(
      res,
      409,
      "LAST_SUPER_ADMIN",
      "Không thể xóa người dùng super-admin đang hoạt động cuối cùng."
    );
  }

  req.target.status = "deleted";
  await req.target.save();
  await RefreshToken.updateMany(
    { userId: req.target._id, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  await recordAudit(req, {
    action: "USER_DELETE",
    targetType: "user",
    targetId: req.target._id,
    targetLabel: req.target.email,
  });

  return res.status(204).end();
});

router.get("/:userId/permissions", requirePermission("users:read"), loadUser, async (req, res) => {
  const sourceMap = new Map();
  for (const role of req.target.roles || []) {
    if (!role || !role.code) continue;
    const summary = roleSummary(role);
    for (const permCode of role.permissions || []) {
      if (!sourceMap.has(permCode)) sourceMap.set(permCode, []);
      sourceMap.get(permCode).push(summary);
    }
  }

  const codes = [...sourceMap.keys()].sort();
  const permDocs = codes.length
    ? await Permission.find({ code: { $in: codes } }).sort({ resource: 1, code: 1 })
    : [];
  const docMap = new Map(permDocs.map((p) => [p.code, p]));

  const data = codes.map((code) => {
    const doc = docMap.get(code);
    return {
      code,
      resource: doc ? doc.resource : code.split(":")[0],
      action: doc ? doc.action : code.split(":")[1] || "",
      description: doc ? doc.description : "",
      grantedBy: sourceMap.get(code),
    };
  });

  return res.json({ data, meta: { totalItems: data.length } });
});

router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const roles = (req.target.roles || []).filter((r) => r && r.code).map(roleSummary);
  return res.json({ data: roles, meta: { totalItems: roles.length } });
});

router.put(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });

    await recordAudit(req, {
      action: "USER_ROLE_ASSIGN",
      targetType: "user",
      targetId: req.target._id,
      targetLabel: req.target.email,
      details: { roleCode: req.role.code, roleName: req.role.name },
    });

    return res.status(204).end();
  }
);

router.delete(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò của chính mình.");
    }

    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gỡ vai trò '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    if (
      req.role.code === "super-admin" &&
      req.target.status === "active" &&
      (await isLastSuperAdmin(req.target))
    ) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể gỡ vai trò super-admin khỏi người dùng super-admin đang hoạt động cuối cùng."
      );
    }

    await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });

    await recordAudit(req, {
      action: "USER_ROLE_REMOVE",
      targetType: "user",
      targetId: req.target._id,
      targetLabel: req.target.email,
      details: { roleCode: req.role.code, roleName: req.role.name },
    });

    return res.status(204).end();
  }
);

module.exports = router;
