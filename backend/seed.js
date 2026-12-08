require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");
const RefreshToken = require("./models/RefreshToken");
const RevokedToken = require("./models/RevokedToken");
const AuditLog = require("./models/AuditLog");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán / gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền quản trị hệ thống, người dùng và phân quyền",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý danh sách, tạo, cập nhật và gán vai trò cho người dùng",
    isSystem: true,
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem danh sách người dùng, vai trò và danh mục quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng thông thường, chỉ xem hồ sơ cá nhân",
    isSystem: true,
    permissions: [],
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Vai trò tùy chỉnh hỗ trợ xem danh sách người dùng và vai trò",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

const USERS = [
  // 1. Bản thân ở vị trí đầu tiên (sort mặc định -createdAt sẽ hiện ở STT 1)
  {
    email: "dan.tb235291@sis.hust.edu.vn",
    fullName: "Trần Bá Dân",
    phone: "+84912345678",
    password: "Admin@2026",
    roles: ["super-admin"],
  },
  // 2. Danh sách thành viên lớp / nhóm thực tế
  {
    email: "cong.cc235281@sis.hust.edu.vn",
    fullName: "Cao Chí Công",
    phone: null,
    password: "User@2026",
    roles: ["user-manager"],
  },
  {
    email: "hung.dd235340@sis.hust.edu.vn",
    fullName: "Dương Đình Hưng",
    phone: null,
    password: "User@2026",
    roles: ["auditor"],
  },
  {
    email: "tuan.ct235449@sis.hust.edu.vn",
    fullName: "Chử Trọng Tuân",
    phone: null,
    password: "User@2026",
    roles: ["member", "tro-giang"],
  },
  {
    email: "duc.pt235296@sis.hust.edu.vn",
    fullName: "Phạm Trung Đức",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "hoang.nh235336@sis.hust.edu.vn",
    fullName: "Nguyễn Huy Hoàng",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "bao.td235271@sis.hust.edu.vn",
    fullName: "Trần Đức Bảo",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "dung.lq235301@sis.hust.edu.vn",
    fullName: "Lê Quang Dũng",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "vuong.bd235464@sis.hust.edu.vn",
    fullName: "Bùi Đức Vượng",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "toan.tn235439@sis.hust.edu.vn",
    fullName: "Trần Ngọc Toàn",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "lam.nd235360@sis.hust.edu.vn",
    fullName: "Nguyễn Đức Lâm",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "huy.vx2416518@sis.hust.edu.vn",
    fullName: "Vũ Xuân Huy",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "ba.nx235267@sis.hust.edu.vn",
    fullName: "Nguyễn Xuân Ba",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "hai.vl235322@sis.hust.edu.vn",
    fullName: "Vũ Long Hải",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "bien.kg235272@sis.hust.edu.vn",
    fullName: "Kiều Giang Biên",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  // 3. Bốn tài khoản riêng cho giảng viên kiểm tra (Mục 1.2 báo cáo)
  {
    email: "gv.admin@hust.edu.vn",
    fullName: "Giảng viên Super Admin",
    phone: null,
    password: "GvAdmin@2026",
    roles: ["super-admin"],
  },
  {
    email: "gv.manager@hust.edu.vn",
    fullName: "Giảng viên User Manager",
    phone: null,
    password: "GvManager@2026",
    roles: ["user-manager"],
  },
  {
    email: "gv.auditor@hust.edu.vn",
    fullName: "Giảng viên Auditor",
    phone: null,
    password: "GvAuditor@2026",
    roles: ["auditor"],
  },
  {
    email: "gv.member@hust.edu.vn",
    fullName: "Giảng viên Member",
    phone: null,
    password: "GvMember@2026",
    roles: ["member"],
  },
  // 4. Tài khoản khóa mẫu để kiểm thử 403 ACCOUNT_LOCKED
  {
    email: "khoa.locked@sis.hust.edu.vn",
    fullName: "Trần Tài Khoản Khóa",
    phone: null,
    password: "User@2026",
    status: "locked",
    roles: ["member"],
  },
];

async function seedDatabase() {
  await Promise.all([
    Permission.deleteMany({}),
    Role.deleteMany({}),
    User.deleteMany({}),
    RefreshToken.deleteMany({}),
    RevokedToken.deleteMany({}),
    AuditLog.deleteMany({}),
  ]);
  await Promise.all([
    Permission.init(),
    Role.init(),
    User.init(),
    RefreshToken.init(),
    RevokedToken.init(),
    AuditLog.init(),
  ]);

  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

  const baseTime = Date.now();
  for (let i = 0; i < USERS.length; i += 1) {
    const u = USERS[i];
    // Đảm bảo người dùng đầu danh sách (Trần Bá Dân) có createdAt mới nhất -> đứng STT 1 khi sort=-createdAt
    const ts = new Date(baseTime - i * 1000);
    await User.create({
      email: u.email,
      fullName: u.fullName,
      phone: u.phone ?? null,
      status: u.status || "active",
      passwordHash: await bcrypt.hash(u.password, 10),
      roles: u.roles.map((code) => roleId[code]),
      createdAt: ts,
      updatedAt: ts,
    });
  }

  return {
    permissionsCount: PERMISSIONS.length,
    rolesCount: roles.length,
    usersCount: USERS.length,
  };
}

async function runCli() {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    const result = await seedDatabase();
    console.log(
      `Đã tạo ${result.permissionsCount} quyền, ${result.rolesCount} role, ${result.usersCount} người dùng.`
    );
  } finally {
    await mongoose.disconnect();
  }
}

if (require.main === module) {
  runCli();
}

module.exports = { PERMISSIONS, ROLES, USERS, seedDatabase };
