# IT4409 — Fullstack RBAC (Quản lý Người dùng & Phân quyền)

Ứng dụng Web Fullstack quản lý người dùng và phân quyền theo vai trò (**RBAC – Role-Based Access Control**), xây dựng theo đặc tả học phần **Công nghệ Web và Dịch vụ trực tuyến (IT4409)**.

- **Sinh viên thực hiện:** Trần Bá Dân (MSSV: `20235291` — `dan.tb235291@sis.hust.edu.vn`)
- **Công nghệ:** Node.js, Express 5, MongoDB / Mongoose, JWT, bcryptjs, React 18 (CDN), Axios
- **Frontend (online):** https://badan174.github.io/RBAC/
- **Backend Base URL (online):** https://rbac-backend-20235291.onrender.com/api/v1

---

## 1. Cấu trúc thư mục

```text
rbac-app/
├── .gitignore
├── README.md
├── backend/
│   ├── .env.example
│   ├── package.json
│   ├── server.js
│   ├── seed.js
│   ├── middleware/
│   │   └── auth.js
│   ├── models/
│   │   ├── AuditLog.js
│   │   ├── Permission.js
│   │   ├── RefreshToken.js
│   │   ├── RevokedToken.js
│   │   ├── Role.js
│   │   └── User.js
│   ├── routes/
│   │   ├── auditLogs.js
│   │   ├── auth.js
│   │   ├── permissions.js
│   │   ├── roles.js
│   │   └── users.js
│   └── utils/
│       ├── audit.js
│       ├── http.js
│       └── rbac.js
├── frontend/
│   └── index.html
└── postman/
    └── rbac-collection.json
```

---

## 2. Chức năng đã hiện thực

### Chức năng bắt buộc
- **Xác thực & Hồ sơ:** `POST /api/v1/auth/tokens`, `GET /api/v1/me` (JWT chỉ chứa `sub`, kiểm tra trạng thái và nạp lại quyền từ CSDL ở mỗi request).
- **Quản lý Người dùng:** Danh sách (`GET /users` tìm kiếm thoát ký tự regex, lọc trạng thái/vai trò, sắp xếp, phân trang), tạo (`POST /users` với allow-list, mật khẩu mạnh, chống leo thang đặc quyền), chi tiết (`GET /users/:userId`), cập nhật một phần & khóa/mở khóa (`PATCH /users/:userId`), xóa mềm (`DELETE /users/:userId`).
- **Gán / Gỡ vai trò:** `GET /users/:userId/roles`, `PUT /users/:userId/roles/:roleId` (idempotent `$addToSet`), `DELETE /users/:userId/roles/:roleId` (`$pull`), bảo vệ `BR-02` (chống leo thang), `BR-03` (không tự thao tác), `BR-04` (luôn còn ít nhất 1 `super-admin` active).
- **Quản lý Vai trò & Danh mục quyền:** `GET/POST/GET-by-id/PATCH/DELETE /roles`, `GET/PUT /roles/:roleId/permissions` (chống leo thang trên cả quyền thêm vào và quyền bớt đi, bảo vệ vai trò hệ thống `BR-05` và vai trò đang dùng `BR-06`), `GET /permissions`.
- **Frontend React CDN (`frontend/index.html`):** Đăng nhập, Axios interceptor gắn `Bearer` và xử lý `401` tập trung, hiển thị tab/nút theo `me.permissions`, `UsersPage` (debounce 400ms, `UserModal`, `RoleAssignModal` với `Promise.allSettled`), `RolesPage`, `MyProfile`, Responsive `< 768px`.

### Chức năng mở rộng (điểm cộng)
1. **Refresh Token Rotation:** `POST /api/v1/auth/tokens` hỗ trợ `grantType: "refresh_token"`.
2. **Đăng xuất phía server (thu hồi access token & refresh token):** `DELETE /api/v1/auth/tokens`.
3. **Giới hạn số lần đăng nhập sai (`429 TOO_MANY_REQUESTS` + header `Retry-After`):** bảo vệ brute-force trên `POST /api/v1/auth/tokens`.
4. **Tự cập nhật hồ sơ & đổi mật khẩu:** `PATCH /api/v1/me`, `PUT /api/v1/me/password`.
5. **Xem quyền hiệu lực kèm nguồn gốc vai trò:** `GET /api/v1/users/:userId/permissions` + modal trên UI.
6. **Xem người dùng thuộc vai trò:** `GET /api/v1/roles/:roleId/users` + modal khi bấm số lượng người dùng.
7. **HTTP Caching (`ETag` / `304 Not Modified`):** trên `GET /api/v1/permissions`.
8. **Nhật ký thao tác (`AuditLog`):** ghi lại các thao tác quản trị & xác thực, xem qua `GET /api/v1/audit-logs` và tab **Nhật ký** trên Frontend.

---

## 3. Hướng dẫn chạy ở máy local

1. **Cấu hình môi trường Backend:**
   ```bash
   cd backend
   cp .env.example .env
   npm install
   ```
   Điền `MONGODB_URI` (database `it4409_rbac` trên MongoDB Atlas) và `JWT_SECRET` vào file `backend/.env`.

2. **Seed dữ liệu mẫu:**
   ```bash
   node seed.js
   ```
   > Lưu ý: Có thể chỉnh sửa danh sách thành viên nhóm BTL / các bạn cùng lớp trong `backend/seed.js` trước khi chạy `node seed.js` lên MongoDB Atlas.

3. **Chạy Backend:**
   ```bash
   npm start
   ```
   Server mặc định chạy tại `http://localhost:3001/api/v1`.

4. **Chạy Frontend:**
   Mở `frontend/index.html` bằng **VS Code Live Server** (`http://127.0.0.1:5500` hoặc `http://localhost:5500`) để khớp với `CORS_ORIGINS` (không mở trực tiếp qua `file://`).

5. **Kiểm thử Postman (`T01–T24` & Mở rộng):**
   - Import file `postman/rbac-collection.json` vào Postman.
   - Đảm bảo biến collection `baseUrl` trỏ đúng tới `http://localhost:3001/api/v1` (hoặc URL Backend online khi chạy nghiệm thu).
   - Chạy toàn bộ collection bằng **Collection Runner**.

---

## 4. Hướng dẫn tạo GitHub Public & Triển khai Online

### 4.1. Đẩy mã nguồn lên GitHub Public
1. Tạo repository **Public** mới trên GitHub (ví dụ `it4409-rbac-fullstack`), không khởi tạo sẵn README/gitignore trên GitHub.
2. Trong thư mục `rbac-app/`, chạy:
   ```bash
   git remote add origin https://github.com/<username>/<repo-name>.git
   git branch -M main
   git push -u origin main
   ```

### 4.2. Cơ sở dữ liệu — MongoDB Atlas (M0 Free)
1. Tạo Cluster M0 trên MongoDB Atlas, tạo database user và lấy chuỗi kết nối tới database `it4409_rbac`.
2. Trong **Network Access**, thêm IP `0.0.0.0/0` để Render (IP động) có thể kết nối.
3. Chạy `node seed.js` một lần từ máy local với `MONGODB_URI` của Atlas để nạp dữ liệu khởi tạo.

### 4.3. Triển khai Backend — Render (Web Service Free)
1. Tạo **Web Service** mới trên Render, kết nối repository GitHub vừa tạo.
2. Cấu hình:
   - **Root Directory:** `backend`
   - **Build Command:** `npm install`
   - **Start Command:** `node server.js`
3. Thêm Environment Variables:
   - `MONGODB_URI`: chuỗi kết nối MongoDB Atlas (`.../it4409_rbac`)
   - `JWT_SECRET`: chuỗi bí mật ngẫu nhiên dài
   - `ACCESS_TOKEN_TTL`: `3600`
   - `REFRESH_TOKEN_TTL`: `604800`
   - `CORS_ORIGINS`: URL origin Frontend online (ví dụ `https://<site>.netlify.app`)
   - `LOGIN_MAX_ATTEMPTS`: `5`
   - `LOGIN_WINDOW_MS`: `900000`

### 4.4. Triển khai Frontend — Netlify hoặc GitHub Pages
1. Mở `frontend/index.html`, cập nhật `API_BASE` thành `https://<your-backend>.onrender.com/api/v1`, commit và push lên GitHub.
2. Deploy thư mục `frontend` lên **Netlify** (Publish directory: `frontend`) hoặc **GitHub Pages**.
3. Cập nhật lại biến `CORS_ORIGINS` trên Render khớp chính xác origin của Frontend (không có dấu `/` ở cuối).

---

## 5. Tài khoản mẫu phục vụ kiểm tra

| Vai trò | Email | Mật khẩu | Ghi chú |
|---|---|---|---|
| `super-admin` | `dan.tb235291@sis.hust.edu.vn` | `Admin@2026` | Sinh viên (vị trí đầu danh sách) |
| `super-admin` | `gv.admin@hust.edu.vn` | `GvAdmin@2026` | Tài khoản giảng viên |
| `user-manager` | `gv.manager@hust.edu.vn` | `GvManager@2026` | Tài khoản giảng viên |
| `auditor` | `gv.auditor@hust.edu.vn` | `GvAuditor@2026` | Tài khoản giảng viên |
| `member` | `gv.member@hust.edu.vn` | `GvMember@2026` | Tài khoản giảng viên |

---

## 6. Bản đồ Endpoint → Mã nguồn

| Endpoint | Vị trí trong mã nguồn | Permission kiểm tra |
|---|---|---|
| `POST /auth/tokens` | `backend/routes/auth.js:77` | Công khai |
| `DELETE /auth/tokens` | `backend/routes/auth.js:161` | Đã đăng nhập |
| `GET /me` | `backend/routes/auth.js:195` | Đã đăng nhập |
| `PATCH /me` | `backend/routes/auth.js:199` | Đã đăng nhập |
| `PUT /me/password` | `backend/routes/auth.js:230` | Đã đăng nhập |
| `GET /users` | `backend/routes/users.js:45` | `users:read` |
| `POST /users` | `backend/routes/users.js:88` | `users:create` (+ `roles:assign` nếu gửi `roleIds`) |
| `GET /users/:userId` | `backend/routes/users.js:169` | `users:read` |
| `PATCH /users/:userId` | `backend/routes/users.js:173` | `users:update` |
| `DELETE /users/:userId` | `backend/routes/users.js:230` | `users:delete` |
| `GET /users/:userId/permissions` | `backend/routes/users.js:260` | `users:read` |
| `GET /users/:userId/roles` | `backend/routes/users.js:291` | `users:read` |
| `PUT /users/:userId/roles/:roleId` | `backend/routes/users.js:296` | `roles:assign` |
| `DELETE /users/:userId/roles/:roleId` | `backend/routes/users.js:326` | `roles:assign` |
| `GET /roles` | `backend/routes/roles.js:59` | `roles:read` |
| `POST /roles` | `backend/routes/roles.js:88` | `roles:create` |
| `GET /roles/:roleId` | `backend/routes/roles.js:134` | `roles:read` |
| `PATCH /roles/:roleId` | `backend/routes/roles.js:139` | `roles:update` |
| `DELETE /roles/:roleId` | `backend/routes/roles.js:171` | `roles:delete` |
| `GET /roles/:roleId/permissions` | `backend/routes/roles.js:198` | `roles:read` |
| `PUT /roles/:roleId/permissions` | `backend/routes/roles.js:217` | `roles:update` |
| `GET /roles/:roleId/users` | `backend/routes/roles.js:275` | `roles:read`, `users:read` |
| `GET /permissions` | `backend/routes/permissions.js:9` | `permissions:read` |
| `GET /audit-logs` | `backend/routes/auditLogs.js:16` | `users:read`, `roles:read` |
