package vn.iotstar.services.impl;

import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import vn.iotstar.exception.TokenExpiredException;
import vn.iotstar.exception.TokenInvalidException;
import vn.iotstar.services.JwtService;

/**
 * Bài 2: JWT bằng thư viện Nimbus JOSE + JWT (thay thế jjwt).
 * Dùng cùng secret-key (Base64) và thuật toán HS256 nên token tương thích với bản jjwt.
 */
@Service
@ConditionalOnProperty(name = "security.jwt.provider", havingValue = "nimbus")
public class NimbusJwtServiceImpl implements JwtService {

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Override
    public String extractUsername(String token) {
        return parseAndVerify(token).getSubject();
    }

    @Override
    public String extractJti(String token) {
        return parseAndVerify(token).getJWTID();
    }

    @Override
    public Date extractExpiration(String token) {
        return parseAndVerify(token).getExpirationTime();
    }

    @Override
    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    @Override
    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        long now = System.currentTimeMillis();

        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        extraClaims.forEach(builder::claim);
        JWTClaimsSet claims = builder
                .subject(userDetails.getUsername())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date(now))
                .expirationTime(new Date(now + jwtExpiration))
                .build();

        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                    .type(JOSEObjectType.JWT)
                    .build();
            SignedJWT signedJWT = new SignedJWT(header, claims);
            signedJWT.sign(new MACSigner(secret()));
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Không thể ký JWT bằng Nimbus", e);
        }
    }

    @Override
    public long getExpirationTime() {
        return jwtExpiration;
    }

    @Override
    public boolean isTokenValid(String token, UserDetails userDetails) {
        JWTClaimsSet claims = parseAndVerify(token);
        return userDetails.getUsername().equals(claims.getSubject())
                && !claims.getExpirationTime().before(new Date());
    }

    /** Parse + kiểm tra thuật toán + chữ ký + hạn dùng. */
    private JWTClaimsSet parseAndVerify(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new TokenInvalidException("JWT token không hợp lệ: thuật toán không được hỗ trợ");
            }
            if (!jwt.verify(new MACVerifier(secret()))) {
                throw new TokenInvalidException("JWT token không hợp lệ: chữ ký sai");
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Date exp = claims.getExpirationTime();
            if (exp == null || exp.before(new Date())) {
                throw new TokenExpiredException("JWT token đã hết hạn");
            }
            return claims;
        } catch (ParseException | JOSEException e) {
            throw new TokenInvalidException("JWT token không hợp lệ: " + e.getMessage());
        }
    }

    private byte[] secret() {
        return Base64.getDecoder().decode(secretKey);
    }
}
