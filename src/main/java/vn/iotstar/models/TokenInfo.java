package vn.iotstar.models;

import java.time.Instant;

/** Thông tin một phiên (refresh token) đang hoạt động - dùng cho màn hình quản lý token. */
public record TokenInfo(
        Long id,
        String tokenPreview,
        Instant createdAt,
        Instant expiresAt,
        Instant accessExpiresAt,
        boolean current) {
}
