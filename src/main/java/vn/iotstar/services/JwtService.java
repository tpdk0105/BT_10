package vn.iotstar.services;

import java.util.Date;
import java.util.Map;

import org.springframework.security.core.userdetails.UserDetails;

/**
 * Hợp đồng chung cho dịch vụ JWT. Có 2 cài đặt:
 * - JjwtServiceImpl   (security.jwt.provider=jjwt)   : thư viện io.jsonwebtoken (bài giảng)
 * - NimbusJwtServiceImpl (security.jwt.provider=nimbus): thư viện Nimbus JOSE + JWT
 */
public interface JwtService {

    String extractUsername(String token);

    /** jti (JWT ID) - định danh duy nhất của token, dùng để thu hồi (blacklist). */
    String extractJti(String token);

    Date extractExpiration(String token);

    String generateToken(UserDetails userDetails);

    String generateToken(Map<String, Object> extraClaims, UserDetails userDetails);

    long getExpirationTime();

    boolean isTokenValid(String token, UserDetails userDetails);
}
