package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.List;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class TokenInfoResponse {

    private List<AccessTokenSummary> accessTokens;
    private List<RefreshTokenSummary> refreshTokens;

    @AllArgsConstructor
    @NoArgsConstructor
    @Builder
    @Data
    public static class AccessTokenSummary {
        private Long id;
        private String jti;
        private String ownerEmail;
        private String tokenPreview;
        private String ipAddress;
        private String deviceInfo;
        private Instant issuedAt;
        private Instant expiresAt;
        private Instant lastUsedAt;
        private boolean revoked;
        private boolean expired;
        private Instant revokedAt;
        private String revokeReason;
        private boolean active;
    }

    @AllArgsConstructor
    @NoArgsConstructor
    @Builder
    @Data
    public static class RefreshTokenSummary {
        private Long id;
        private String token;
        private String ownerEmail;
        private String accessTokenJti;
        private String ipAddress;
        private String deviceInfo;
        private Instant issuedAt;
        private Instant expiryDate;
        private boolean revoked;
        private boolean expired;
        private Instant revokedAt;
        private String replacedByToken;
        private String revokeReason;
        private boolean active;
    }
}
