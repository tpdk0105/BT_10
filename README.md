# JWT_springboot4 - JWT (jjwt + Nimbus) & Token Management

Project thực hiện đầy đủ 3 yêu cầu trong bài tập JWT với Spring Boot 4, Spring Security 7 và SQL Server (`jwt_springboot4`):

1. **Bài tập ví dụ trong bài giảng JWT:**
   - Đăng ký (`/auth/signup`), đăng nhập (`/auth/login`), lấy thông tin user (`/users/me`), danh sách users (`/users/`), xử lý ngoại lệ trả về `ProblemDetail` ([GlobalExceptionHandler.java](src/main/java/vn/iotstar/exception/GlobalExceptionHandler.java)).
   - Giao diện Thymeleaf + jQuery AJAX ([login.html](src/main/resources/templates/login.html), [profile.html](src/main/resources/templates/profile.html), [mainjs.js](src/main/resources/static/js/mainjs.js)).
2. **Thư viện Nimbus JOSE + JWT thay thế JJWT:**
   - Giao diện chung [JwtService.java](src/main/java/vn/iotstar/services/JwtService.java) với 2 cài đặt chuyển đổi qua cấu hình `security.jwt.provider` trong [application.properties](src/main/resources/application.properties):
     - `security.jwt.provider=jjwt` → [JjwtServiceImpl.java](src/main/java/vn/iotstar/services/impl/JjwtServiceImpl.java)
     - `security.jwt.provider=nimbus` → [NimbusJwtServiceImpl.java](src/main/java/vn/iotstar/services/impl/NimbusJwtServiceImpl.java)
3. **Quản lý Token (Refresh Token & Revoke Token) trong Database:**
   - Bảng `refresh_tokens` ([RefreshToken.java](src/main/java/vn/iotstar/entity/RefreshToken.java)) lưu phiên đăng nhập, hỗ trợ xoay vòng token khi làm mới (`POST /auth/refresh`).
   - Bảng `revoked_tokens` ([RevokedToken.java](src/main/java/vn/iotstar/entity/RevokedToken.java)) lưu blacklist theo `jti` khi đăng xuất (`POST /auth/logout`), thu hồi 1 phiên (`POST /auth/revoke`, `DELETE /auth/tokens/{id}`), hoặc thu hồi tất cả (`POST /auth/revoke-all`).

## Chạy ứng dụng

```powershell
.\mvnw.cmd spring-boot:run
```
Hoặc chạy class `JwtSpringboot4Application` trong STS, sau đó mở `http://localhost:8005/login`.

## Chạy test tự động

```powershell
.\mvnw.cmd test
```
