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

// Lưu ý: có thể thay họ tên/email các thành viên nhóm BTL & các bạn xung quanh cho khớp thực tế lớp học
const USERS = [
  // 1. Bản thân ở vị trí đầu tiên (sort mặc định -createdAt sẽ hiện ở STT 1)
  {
    email: "dan.tb235291@sis.hust.edu.vn",
    fullName: "Trần Bá Dân",
    phone: "+84912345678",
    password: "Admin@2026",
    roles: ["super-admin"],
  },
  // 2. Bốn tài khoản riêng cho giảng viên kiểm tra (Mục 1.2 báo cáo)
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
  // 3. Thành viên nhóm BTL & các bạn xung quanh
  {
    email: "minh.nguyen235101@sis.hust.edu.vn",
    fullName: "Nguyễn Văn Minh",
    phone: "+84911111101",
    password: "User@2026",
    roles: ["user-manager"],
  },
  {
    email: "huong.le235102@sis.hust.edu.vn",
    fullName: "Lê Thị Hương",
    phone: "+84911111102",
    password: "User@2026",
    roles: ["auditor"],
  },
  {
    email: "an.nguyen235103@sis.hust.edu.vn",
    fullName: "Nguyễn Văn An",
    phone: "+84911111103",
    password: "User@2026",
    roles: ["member", "tro-giang"],
  },
  {
    email: "linh.nguyen235104@sis.hust.edu.vn",
    fullName: "Nguyễn Thị Linh",
    phone: "+84911111104",
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "cuong.pv235105@sis.hust.edu.vn",
    fullName: "Phạm Văn Cường",
    phone: "+84911111105",
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "tuan.dh235106@sis.hust.edu.vn",
    fullName: "Đỗ Hoàng Tuấn",
    phone: "+84911111106",
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "mai.vt235107@sis.hust.edu.vn",
    fullName: "Vũ Thị Mai",
    phone: "+84911111107",
    password: "User@2026",
    roles: ["member"],
  },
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
