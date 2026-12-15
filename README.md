# NimbusAuth Console — Spring Boot 3 + Security 6 + Nimbus JOSE+JWT

Đồ án hoàn chỉnh thực hiện bài tập **JSON Web Token (JWT)** trên **Spring Boot 3.3.5 – Spring Security 6** (Java 21), nâng cấp từ bài giảng mẫu với:
1. **Thư viện Nimbus JOSE + JWT (`com.nimbusds:nimbus-jose-jwt:9.47`)** thay thế `jjwt` để tạo, ký (`HS256` với `MACSigner`), phân tích và xác thực (`MACVerifier`) JWT.
2. **Quản lý vòng đời Token trong Database** (H2 lưu file tại `./data/jwt_nimbus_db`, hỗ trợ tùy chọn MySQL):
   - Bảng `tokens`: Lưu Access Token theo `jti`, IP, thiết bị (`User-Agent`), `lastUsedAt`, trạng thái thu hồi/hết hạn; kiểm tra DB trên từng request.
   - Bảng `refresh_tokens`: Hỗ trợ **Refresh Token Rotation** (`replacedByToken`) và **Reuse Detection** (phát hiện tái sử dụng refresh token đã thu hồi để tự động vô hiệu hóa toàn bộ phiên đăng nhập).
   - Bảng `audit_logs`: Ghi nhận toàn bộ sự kiện bảo mật (`SIGNUP`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `TOKEN_REFRESH`, `REFRESH_REUSE_DETECTED`, `TOKEN_REVOKED`, `REVOKE_ALL`, `LOGOUT`, `PASSWORD_CHANGE`, `ACCOUNT_LOCKED`).
3. **Phân quyền RBAC (`USER` / `ADMIN`) & Quản trị Hệ thống**:
   - Tài khoản Demo được tự động khởi tạo trong DB qua [`DataInitializer.java`](src/main/java/vn/iotstar/configs/DataInitializer.java):
     - **USER**: `user@hcmute.edu.vn` / `User@123`
     - **ADMIN**: `admin@hcmute.edu.vn` / `Admin@123`
   - Admin có thể xem thống kê KPI, khóa/mở khóa tài khoản (kiểm tra `AccountStatusException` 403), force-revoke bất kỳ token nào, và dọn dẹp token hết hạn/thu hồi.
4. **Giao diện Web hiện đại (Split-Screen Auth + Sidebar Security Console)**:
   - Tự động mở trình duyệt tới `http://localhost:8005/login` khi khởi chạy ứng dụng (`app.open-browser=true`).
   - Hỗ trợ: Trực quan hóa 3 phần JWT theo màu, đếm ngược thời hạn token, bộ lọc bảng token DB, **JWT Inspector & Tamper Lab** (giả mạo payload để kiểm chứng `MACVerifier`), nhật ký bảo mật, cập nhật hồ sơ & đổi mật khẩu.

---

## 1. File chạy chính (Main Entry Point)

- **Main Class**: [`src/main/java/vn/iotstar/JwtSpringboot3Application.java`](src/main/java/vn/iotstar/JwtSpringboot3Application.java)
- **Port mặc định**: `8005` (`http://localhost:8005/login`)

---

## 2. Cấu trúc thư mục

```text
d:\BT10
├── .vscode/
│   ├── extensions.json             # Extension khuyến nghị cho VS Code
│   ├── launch.json                 # Cấu hình chạy & debug (F5) trong VS Code
│   ├── settings.json               # Thiết lập Java / UTF-8
│   └── tasks.json                  # Task chạy app, build, test Maven
├── src/
│   ├── main/
│   │   ├── java/vn/iotstar/
│   │   │   ├── JwtSpringboot3Application.java        # File chạy chính + tự mở trình duyệt
│   │   │   ├── configs/
│   │   │   │   ├── ApplicationConfiguration.java
│   │   │   │   ├── DataInitializer.java              # Seed 2 tài khoản Demo (USER / ADMIN)
│   │   │   │   └── SecurityConfiguration.java        # SecurityFilterChain + @EnableMethodSecurity
│   │   │   ├── controllers/
│   │   │   │   ├── AdminController.java              # RBAC Admin APIs (/api/admin/**)
│   │   │   │   ├── AuthController.java               # View Controller (/login, /user/profile)
│   │   │   │   ├── AuthenticationController.java     # Auth, Refresh, Revoke, JWT Lab, Audit Log
│   │   │   │   └── UserController.java               # /users/me, /users/, đổi mật khẩu
│   │   │   ├── entity/                               # User, Token, RefreshToken, AuditLog
│   │   │   ├── exception/                            # Custom exceptions + GlobalExceptionHandler
│   │   │   ├── filter/JwtAuthenticationFilter.java   # Xác thực Nimbus + kiểm tra DB revocation
│   │   │   ├── models/                               # Request/Response DTOs
│   │   │   ├── repository/                           # JPA Repositories
│   │   │   └── services/                             # JwtService, TokenService, AuditLogService, ...
│   │   └── resources/
│   │       ├── application.properties
│   │       ├── application-mysql.properties
│   │       ├── static/css/app.css
│   │       ├── static/images/                        # default-avatar.svg, avatar-dev.svg, avatar-admin.svg
│   │       ├── static/js/mainjs.js
│   │       └── templates/                            # login.html, profile.html
│   └── test/java/vn/iotstar/JwtAuthIntegrationTest.java
├── mvnw.cmd
├── pom.xml
└── README.md
```

---

## 3. Hướng dẫn chạy trên VS Code

1. Mở thư mục `d:\BT10` bằng VS Code.
2. Nhấn **`F5`** (`Run JwtSpringboot3Application`) hoặc mở [`JwtSpringboot3Application.java`](src/main/java/vn/iotstar/JwtSpringboot3Application.java) và bấm **Run**, hoặc chạy trong Terminal:
   ```powershell
   .\mvnw.cmd spring-boot:run -o
   ```
3. Ứng dụng tự động mở trình duyệt tới **`http://localhost:8005/login`**.
4. Chạy bộ test tích hợp:
   ```powershell
   .\mvnw.cmd test -o
   ```

---

## 4. Danh sách API Endpoints

| Method | Endpoint | Quyền | Chức năng |
|---|---|---|---|
| `POST` | `/auth/signup` | Public | Đăng ký tài khoản mới (`USER`) |
| `POST` | `/auth/login` | Public | Đăng nhập, cấp Access Token (Nimbus HS256) + Refresh Token |
| `POST` | `/auth/refresh` | Public | Xoay vòng Refresh Token & cấp cặp token mới |
| `GET` | `/auth/tokens` | Authenticated | Danh sách Access/Refresh Token trong DB của user |
| `POST` | `/auth/verify-inspect` | Authenticated | Kiểm tra cấu trúc, chữ ký Nimbus, hạn dùng và trạng thái DB của JWT |
| `GET` | `/auth/audit-logs` | Authenticated | Nhật ký bảo mật của tài khoản hiện tại |
| `POST` | `/auth/revoke` | Authenticated | Thu hồi token hiện tại hoặc theo `jti` / `token` / `refreshToken` |
| `POST` | `/auth/revoke-all` | Authenticated | Thu hồi toàn bộ token đang hoạt động của user |
| `POST` | `/auth/logout` | Authenticated | Đăng xuất và thu hồi token phiên hiện tại |
| `GET` / `PUT` | `/users/me` | Authenticated | Xem / cập nhật hồ sơ cá nhân |
| `POST` | `/users/change-password` | Authenticated | Đổi mật khẩu và thu hồi toàn bộ token cũ |
| `GET` | `/users/` | Authenticated | Danh sách người dùng |
| `GET` | `/api/admin/overview` | `ROLE_ADMIN` | Thống kê hệ thống, danh sách user, token & audit log |
| `POST` | `/api/admin/users/{id}/toggle-lock` | `ROLE_ADMIN` | Khóa / mở khóa tài khoản user |
| `POST` | `/api/admin/tokens/{jti}/revoke` | `ROLE_ADMIN` | Admin thu hồi cưỡng bức một token |
| `POST` | `/api/admin/tokens/cleanup` | `ROLE_ADMIN` | Dọn dẹp token đã thu hồi / hết hạn khỏi DB |
