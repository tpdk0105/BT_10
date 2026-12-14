package vn.iotstar.services;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.RevokedToken;
import vn.iotstar.entity.User;
import vn.iotstar.exception.TokenExpiredException;
import vn.iotstar.exception.TokenInvalidException;
import vn.iotstar.exception.TokenRevokedException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.TokenInfo;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.RevokedTokenRepository;

/**
 * Quản lý token trong database:
 *  - cấp access token (JWT) + refresh token (chuỗi ngẫu nhiên, lưu bảng refresh_tokens)
 *  - refresh (xoay vòng refresh token)
 *  - thu hồi (revoke) 1 phiên / tất cả phiên / khi logout
 *  - access token bị thu hồi được đưa vào blacklist (bảng revoked_tokens) theo jti
 */
@Service
public class TokenService {

    private final JwtService jwtService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedTokenRepository revokedTokenRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${security.jwt.refresh-expiration-time}")
    private long refreshExpiration;

    public TokenService(JwtService jwtService,
                        RefreshTokenRepository refreshTokenRepository,
                        RevokedTokenRepository revokedTokenRepository) {
        this.jwtService = jwtService;
        this.refreshTokenRepository = refreshTokenRepository;
        this.revokedTokenRepository = revokedTokenRepository;
    }

    /** Cấp cặp access + refresh token mới cho user. */
    @Transactional
    public LoginResponse issueTokens(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("user_id", user.getId());
        claims.put("full_name", user.getFullName());
        claims.put("authorities", user.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
        if (user.getImages() != null) {
            claims.put("images", user.getImages());
        }

        String accessToken = jwtService.generateToken(claims, user);
        Instant now = Instant.now();

        RefreshToken refreshToken = RefreshToken.builder()
                .token(newOpaqueToken())
                .user(user)
                .createdAt(now)
                .expiresAt(now.plusMillis(refreshExpiration))
                .accessJti(jwtService.extractJti(accessToken))
                .accessExpiresAt(jwtService.extractExpiration(accessToken).toInstant())
                .build();
        refreshTokenRepository.save(refreshToken);

        LoginResponse response = new LoginResponse();
        response.setToken(accessToken);
        response.setExpiresIn(jwtService.getExpirationTime());
        response.setRefreshToken(refreshToken.getToken());
        response.setRefreshExpiresIn(refreshExpiration);
        response.setTokenType("Bearer");
        return response;
    }

    /** Đổi refresh token lấy cặp token mới (refresh token cũ bị thu hồi - rotation). */
    @Transactional
    public LoginResponse refresh(String refreshTokenValue) {
        if (refreshTokenValue == null || refreshTokenValue.isBlank()) {
            throw new TokenInvalidException("Thiếu refresh token");
        }
        RefreshToken stored = refreshTokenRepository.findByToken(refreshTokenValue)
                .orElseThrow(() -> new TokenInvalidException("Refresh token không tồn tại"));
        if (stored.isRevoked()) {
            throw new TokenRevokedException("Refresh token đã bị thu hồi");
        }
        if (stored.getExpiresAt().isBefore(Instant.now())) {
            throw new TokenExpiredException("Refresh token đã hết hạn");
        }
        User user = stored.getUser();
        revoke(stored);
        return issueTokens(user);
    }

    /** Đăng xuất: thu hồi access token hiện tại và phiên (refresh token) tương ứng. */
    @Transactional
    public void logout(User user, String accessToken, String refreshTokenValue) {
        String jti = jwtService.extractJti(accessToken);
        Date exp = jwtService.extractExpiration(accessToken);
        blacklistAccessToken(jti, exp.toInstant(), user.getUsername());
        refreshTokenRepository.findByAccessJti(jti).ifPresent(this::revoke);

        if (refreshTokenValue != null && !refreshTokenValue.isBlank()) {
            refreshTokenRepository.findByToken(refreshTokenValue)
                    .filter(rt -> rt.getUser().getId().equals(user.getId()))
                    .ifPresent(this::revoke);
        }
    }

    /** Thu hồi một refresh token cụ thể (phải thuộc về user). */
    @Transactional
    public void revokeRefreshToken(User user, String refreshTokenValue) {
        RefreshToken stored = refreshTokenRepository.findByToken(refreshTokenValue)
                .orElseThrow(() -> new TokenInvalidException("Refresh token không tồn tại"));
        assertOwner(user, stored);
        revoke(stored);
    }

    /** Thu hồi một phiên theo id (dùng cho màn hình quản lý token). */
    @Transactional
    public void revokeById(User user, Long id) {
        RefreshToken stored = refreshTokenRepository.findById(id)
                .orElseThrow(() -> new TokenInvalidException("Phiên đăng nhập không tồn tại"));
        assertOwner(user, stored);
        revoke(stored);
    }

    /** Thu hồi tất cả phiên đăng nhập của user. Trả về số phiên đã thu hồi. */
    @Transactional
    public int revokeAll(User user) {
        List<RefreshToken> active = refreshTokenRepository
                .findByUserIdAndRevokedFalseOrderByCreatedAtDesc(user.getId());
        active.forEach(this::revoke);
        return active.size();
    }

    /** Danh sách phiên (refresh token) còn hiệu lực của user. */
    @Transactional(readOnly = true)
    public List<TokenInfo> listActive(User user, String currentJti) {
        Instant now = Instant.now();
        return refreshTokenRepository.findByUserIdAndRevokedFalseOrderByCreatedAtDesc(user.getId())
                .stream()
                .filter(rt -> rt.getExpiresAt().isAfter(now))
                .map(rt -> new TokenInfo(
                        rt.getId(),
                        preview(rt.getToken()),
                        rt.getCreatedAt(),
                        rt.getExpiresAt(),
                        rt.getAccessExpiresAt(),
                        currentJti != null && currentJti.equals(rt.getAccessJti())))
                .toList();
    }

    @Transactional(readOnly = true)
    public boolean isAccessTokenRevoked(String jti) {
        return jti != null && revokedTokenRepository.existsByJti(jti);
    }

    /** Dọn blacklist: xóa các access token đã hết hạn (không cần giữ nữa). */
    @Scheduled(initialDelay = 60_000, fixedRate = 3_600_000)
    @Transactional
    public void cleanupExpiredRevokedTokens() {
        revokedTokenRepository.deleteByExpiresAtBefore(Instant.now());
    }

    // ---------------------------------------------------------------- helpers

    private void revoke(RefreshToken rt) {
        if (!rt.isRevoked()) {
            rt.setRevoked(true);
            rt.setRevokedAt(Instant.now());
            refreshTokenRepository.save(rt);
        }
        blacklistAccessToken(rt.getAccessJti(), rt.getAccessExpiresAt(), rt.getUser().getUsername());
    }

    private void blacklistAccessToken(String jti, Instant expiresAt, String username) {
        if (jti == null || expiresAt == null || expiresAt.isBefore(Instant.now())) {
            return;
        }
        if (!revokedTokenRepository.existsByJti(jti)) {
            revokedTokenRepository.save(RevokedToken.builder()
                    .jti(jti)
                    .username(username)
                    .expiresAt(expiresAt)
                    .revokedAt(Instant.now())
                    .build());
        }
    }

    private void assertOwner(User user, RefreshToken rt) {
        if (!rt.getUser().getId().equals(user.getId())) {
            throw new AccessDeniedException("Token không thuộc về bạn");
        }
    }

    private String newOpaqueToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String preview(String token) {
        return token.length() <= 12 ? token : token.substring(0, 6) + "..." + token.substring(token.length() - 4);
    }
}
