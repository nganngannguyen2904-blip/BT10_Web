package vn.iotstar.services;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.exception.InvalidTokenException;
import vn.iotstar.exception.TokenExpiredException;
import vn.iotstar.exception.TokenRevokedException;
import vn.iotstar.models.InspectJwtResponse;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.MessageResponse;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class TokenService {

    private final TokenRepository tokenRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;

    public TokenService(
            TokenRepository tokenRepository,
            RefreshTokenRepository refreshTokenRepository,
            JwtService jwtService,
            AuditLogService auditLogService
    ) {
        this.tokenRepository = tokenRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public LoginResponse issueTokenPair(User user, HttpServletRequest request) {
        String ipAddress = auditLogService.extractClientIp(request);
        String deviceInfo = auditLogService.parseDeviceInfo(request);
        return issueTokenPairInternal(user, ipAddress, deviceInfo);
    }

    @Transactional
    public LoginResponse issueTokenPair(User user) {
        return issueTokenPairInternal(user, "127.0.0.1", "API Client");
    }

    private LoginResponse issueTokenPairInternal(User user, String ipAddress, String deviceInfo) {
        JwtService.GeneratedJwt generatedJwt = jwtService.generateTokenWithDetails(user);

        Token accessTokenEntity = Token.builder()
                .jti(generatedJwt.jti())
                .token(generatedJwt.token())
                .tokenType("BEARER")
                .issuedAt(generatedJwt.issuedAt())
                .expiresAt(generatedJwt.expiresAt())
                .lastUsedAt(generatedJwt.issuedAt())
                .ipAddress(ipAddress)
                .deviceInfo(deviceInfo)
                .revoked(false)
                .expired(false)
                .user(user)
                .build();
        tokenRepository.save(accessTokenEntity);

        Instant now = Instant.now();
        String refreshTokenValue = UUID.randomUUID() + "." + UUID.randomUUID().toString().replace("-", "");
        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .token(refreshTokenValue)
                .issuedAt(now)
                .expiryDate(now.plusMillis(jwtService.getRefreshExpirationTime()))
                .ipAddress(ipAddress)
                .deviceInfo(deviceInfo)
                .revoked(false)
                .accessTokenJti(generatedJwt.jti())
                .user(user)
                .build();
        refreshTokenRepository.save(refreshTokenEntity);

        return LoginResponse.builder()
                .token(generatedJwt.token())
                .refreshToken(refreshTokenValue)
                .tokenType("Bearer")
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .jti(generatedJwt.jti())
                .email(user.getEmail())
                .fullName(user.getFullName())
                .build();
    }

    @Transactional(noRollbackFor = {TokenExpiredException.class})
    public void validateAccessTokenInDatabase(String jti) {
        if (jti == null || jti.isBlank()) {
            throw new InvalidTokenException("JWT missing jti claim");
        }

        Token storedToken = tokenRepository.findByJti(jti)
                .orElseThrow(() -> new InvalidTokenException("Token is not registered in database"));

        if (storedToken.isRevoked()) {
            throw new TokenRevokedException("Access token has been revoked");
        }

        Instant now = Instant.now();
        if (storedToken.isExpired() || storedToken.getExpiresAt().isBefore(now)) {
            if (!storedToken.isExpired()) {
                storedToken.setExpired(true);
                tokenRepository.save(storedToken);
            }
            throw new TokenExpiredException("Access token has expired");
        }

        storedToken.setLastUsedAt(now);
        tokenRepository.save(storedToken);
    }

    @Transactional(noRollbackFor = {TokenRevokedException.class, TokenExpiredException.class})
    public LoginResponse refreshAccessToken(String refreshTokenValue, HttpServletRequest request) {
        if (refreshTokenValue == null || refreshTokenValue.isBlank()) {
            throw new InvalidTokenException("Refresh token is required");
        }

        String ipAddress = auditLogService.extractClientIp(request);
        String deviceInfo = auditLogService.parseDeviceInfo(request);

        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenValue.trim())
                .orElseThrow(() -> new InvalidTokenException("Refresh token does not exist"));

        User user = refreshToken.getUser();

        if (refreshToken.isRevoked()) {
            int invalidated = revokeAllUserTokensInternal(user, "Refresh token reuse detected");
            auditLogService.record(
                    user.getEmail(),
                    "REFRESH_REUSE_DETECTED",
                    false,
                    ipAddress,
                    deviceInfo,
                    "Revoked refresh token reused; invalidated " + invalidated + " active token(s)"
            );
            throw new TokenRevokedException("Refresh token has already been revoked; all active sessions invalidated");
        }

        Instant now = Instant.now();
        if (refreshToken.getExpiryDate().isBefore(now)) {
            refreshToken.setRevoked(true);
            refreshToken.setRevokedAt(now);
            refreshToken.setRevokeReason("Refresh token expired");
            refreshTokenRepository.save(refreshToken);
            auditLogService.record(user.getEmail(), "TOKEN_REFRESH", false, ipAddress, deviceInfo, "Refresh token expired");
            throw new TokenExpiredException("Refresh token has expired");
        }

        LoginResponse newTokens = issueTokenPairInternal(user, ipAddress, deviceInfo);

        refreshToken.setRevoked(true);
        refreshToken.setRevokedAt(now);
        refreshToken.setReplacedByToken(newTokens.getRefreshToken());
        refreshToken.setRevokeReason("Rotated via /auth/refresh");
        refreshTokenRepository.save(refreshToken);

        auditLogService.record(
                user.getEmail(),
                "TOKEN_REFRESH",
                true,
                ipAddress,
                deviceInfo,
                "Rotated refresh token; issued new access token jti=" + newTokens.getJti()
        );

        return newTokens;
    }

    @Transactional
    public MessageResponse logout(String authorizationHeader, String refreshTokenOptional, User currentUser, HttpServletRequest request) {
        int count = 0;
        Instant now = Instant.now();
        String currentJti = null;

        if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
            String rawJwt = authorizationHeader.substring(7).trim();
            currentJti = jwtService.extractJti(rawJwt);
            Token stored = tokenRepository.findByJti(currentJti).orElse(null);
            if (stored != null && stored.getUser().getId().equals(currentUser.getId()) && !stored.isRevoked()) {
                stored.setRevoked(true);
                stored.setRevokedAt(now);
                stored.setRevokeReason("User logout");
                tokenRepository.save(stored);
                count++;
            }
        }

        if (refreshTokenOptional != null && !refreshTokenOptional.isBlank()) {
            RefreshToken rt = refreshTokenRepository.findByToken(refreshTokenOptional.trim()).orElse(null);
            if (rt != null && rt.getUser().getId().equals(currentUser.getId()) && !rt.isRevoked()) {
                rt.setRevoked(true);
                rt.setRevokedAt(now);
                rt.setRevokeReason("User logout");
                refreshTokenRepository.save(rt);
                count++;
            }
        } else if (currentJti != null) {
            final String linkedJti = currentJti;
            List<RefreshToken> linkedRefreshTokens = refreshTokenRepository.findAllByUserIdAndRevokedFalse(currentUser.getId());
            for (RefreshToken rt : linkedRefreshTokens) {
                if (linkedJti.equals(rt.getAccessTokenJti())) {
                    rt.setRevoked(true);
                    rt.setRevokedAt(now);
                    rt.setRevokeReason("User logout");
                    refreshTokenRepository.save(rt);
                    count++;
                }
            }
        }

        auditLogService.record(currentUser.getEmail(), "LOGOUT", true, request, "Revoked " + count + " session token(s)");

        return MessageResponse.builder()
                .message("Logged out and revoked session token(s) in database")
                .affectedTokens(count)
                .timestamp(now)
                .build();
    }

    @Transactional
    public MessageResponse revokeToken(RevokeTokenRequest requestBody, String authorizationHeader, User currentUser, HttpServletRequest httpRequest) {
        int affected = 0;
        Instant now = Instant.now();
        String reason = (requestBody != null && requestBody.getReason() != null && !requestBody.getReason().isBlank())
                ? requestBody.getReason().trim()
                : "Manually revoked by user";

        boolean hasExplicitTarget = requestBody != null && (
                isNotBlank(requestBody.getToken()) ||
                isNotBlank(requestBody.getJti()) ||
                isNotBlank(requestBody.getRefreshToken())
        );

        if (!hasExplicitTarget) {
            if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
                String rawJwt = authorizationHeader.substring(7).trim();
                String jti = jwtService.extractJti(rawJwt);
                affected += revokeAccessTokenByJti(jti, currentUser, reason, now);
            } else {
                throw new IllegalArgumentException("No token, jti, or refreshToken specified to revoke");
            }
        } else {
            if (isNotBlank(requestBody.getJti())) {
                affected += revokeAccessTokenByJti(requestBody.getJti().trim(), currentUser, reason, now);
            }
            if (isNotBlank(requestBody.getToken())) {
                Token tokenEntity = tokenRepository.findByToken(requestBody.getToken().trim())
                        .orElseThrow(() -> new InvalidTokenException("Access token not found in database"));
                verifyOwnership(tokenEntity.getUser(), currentUser);
                if (!tokenEntity.isRevoked()) {
                    tokenEntity.setRevoked(true);
                    tokenEntity.setRevokedAt(now);
                    tokenEntity.setRevokeReason(reason);
                    tokenRepository.save(tokenEntity);
                    affected++;
                }
            }
            if (isNotBlank(requestBody.getRefreshToken())) {
                RefreshToken refreshEntity = refreshTokenRepository.findByToken(requestBody.getRefreshToken().trim())
                        .orElseThrow(() -> new InvalidTokenException("Refresh token not found in database"));
                verifyOwnership(refreshEntity.getUser(), currentUser);
                if (!refreshEntity.isRevoked()) {
                    refreshEntity.setRevoked(true);
                    refreshEntity.setRevokedAt(now);
                    refreshEntity.setRevokeReason(reason);
                    refreshTokenRepository.save(refreshEntity);
                    affected++;
                }
            }
        }

        auditLogService.record(currentUser.getEmail(), "TOKEN_REVOKED", true, httpRequest, "Revoked " + affected + " token(s): " + reason);

        return MessageResponse.builder()
                .message("Token(s) revoked successfully")
                .affectedTokens(affected)
                .timestamp(now)
                .build();
    }

    @Transactional
    public MessageResponse revokeAllUserTokens(User user, String reason, HttpServletRequest httpRequest) {
        String effectiveReason = (reason == null || reason.isBlank()) ? "Revoked all user sessions" : reason.trim();
        int count = revokeAllUserTokensInternal(user, effectiveReason);
        auditLogService.record(user.getEmail(), "REVOKE_ALL", true, httpRequest, "Revoked all active tokens (" + count + ")");
        return MessageResponse.builder()
                .message("All active access tokens and refresh tokens have been revoked")
                .affectedTokens(count)
                .timestamp(Instant.now())
                .build();
    }

    @Transactional
    public MessageResponse adminForceRevokeByJti(String jti, User adminUser, HttpServletRequest httpRequest) {
        Token tokenEntity = tokenRepository.findByJti(jti.trim())
                .orElseThrow(() -> new InvalidTokenException("Token with jti=" + jti + " not found"));
        Instant now = Instant.now();
        int affected = 0;
        if (!tokenEntity.isRevoked()) {
            tokenEntity.setRevoked(true);
            tokenEntity.setRevokedAt(now);
            tokenEntity.setRevokeReason("Force-revoked by admin (" + adminUser.getEmail() + ")");
            tokenRepository.save(tokenEntity);
            affected = 1;
        }
        auditLogService.record(
                adminUser.getEmail(),
                "ADMIN_REVOKE_TOKEN",
                true,
                httpRequest,
                "Force-revoked token jti=" + jti + " of user " + tokenEntity.getUser().getEmail()
        );
        return MessageResponse.builder()
                .message("Admin force-revoked token jti=" + jti)
                .affectedTokens(affected)
                .timestamp(now)
                .build();
    }

    @Transactional
    public MessageResponse adminCleanupInactiveTokens(User adminUser, HttpServletRequest httpRequest) {
        Instant now = Instant.now();
        List<Token> removableAccess = tokenRepository.findAll().stream()
                .filter(t -> t.isRevoked() || t.isExpired() || t.getExpiresAt().isBefore(now))
                .toList();
        List<RefreshToken> removableRefresh = refreshTokenRepository.findAll().stream()
                .filter(rt -> rt.isRevoked() || rt.getExpiryDate().isBefore(now))
                .toList();

        int totalRemoved = removableAccess.size() + removableRefresh.size();
        tokenRepository.deleteAll(removableAccess);
        refreshTokenRepository.deleteAll(removableRefresh);

        auditLogService.record(
                adminUser.getEmail(),
                "ADMIN_CLEANUP_TOKENS",
                true,
                httpRequest,
                "Purged " + totalRemoved + " revoked/expired token record(s)"
        );

        return MessageResponse.builder()
                .message("Purged revoked and expired tokens from database")
                .affectedTokens(totalRemoved)
                .timestamp(now)
                .build();
    }

    @Transactional
    public InspectJwtResponse inspectAndVerifyJwt(String rawJwt) {
        InspectJwtResponse response = jwtService.inspectSignatureAndClaims(rawJwt);
        if (!response.isStructureValid()) {
            return response;
        }

        boolean dbActive = false;
        String dbNote = null;
        if (response.getJti() != null) {
            Token stored = tokenRepository.findByJti(response.getJti()).orElse(null);
            if (stored == null) {
                dbNote = "Token JTI not found in database";
            } else if (stored.isRevoked()) {
                dbNote = "Token is REVOKED in database (" + stored.getRevokeReason() + ")";
            } else if (stored.isExpired() || stored.getExpiresAt().isBefore(Instant.now())) {
                dbNote = "Token is EXPIRED in database";
            } else {
                dbActive = true;
            }
        } else {
            dbNote = "JWT does not contain jti claim";
        }

        response.setActiveInDatabase(dbActive);
        boolean overall = response.isStructureValid()
                && response.isSignatureValid()
                && response.isNotExpired()
                && dbActive;
        response.setOverallValid(overall);

        if (overall) {
            response.setStatusMessage("VALID: Signature, expiration, and database status verified");
        } else if (response.isSignatureValid() && response.isNotExpired() && !dbActive) {
            response.setStatusMessage(dbNote);
        }
        return response;
    }

    @Transactional
    public TokenInfoResponse getUserTokens(User user) {
        Instant now = Instant.now();

        List<Token> accessTokens = tokenRepository.findAllByUserIdOrderByIssuedAtDesc(user.getId());
        List<TokenInfoResponse.AccessTokenSummary> accessSummaries = accessTokens.stream()
                .map(t -> toAccessSummary(t, now))
                .toList();

        List<RefreshToken> refreshTokens = refreshTokenRepository.findAllByUserIdOrderByIssuedAtDesc(user.getId());
        List<TokenInfoResponse.RefreshTokenSummary> refreshSummaries = refreshTokens.stream()
                .map(rt -> toRefreshSummary(rt, now))
                .toList();

        return TokenInfoResponse.builder()
                .accessTokens(accessSummaries)
                .refreshTokens(refreshSummaries)
                .build();
    }

    @Transactional
    public List<TokenInfoResponse.AccessTokenSummary> getRecentSystemAccessTokens() {
        Instant now = Instant.now();
        return tokenRepository.findTop50ByOrderByIssuedAtDesc().stream()
                .map(t -> toAccessSummary(t, now))
                .toList();
    }

    private TokenInfoResponse.AccessTokenSummary toAccessSummary(Token t, Instant now) {
        boolean isExpired = t.isExpired() || t.getExpiresAt().isBefore(now);
        if (isExpired && !t.isExpired()) {
            t.setExpired(true);
            tokenRepository.save(t);
        }
        return TokenInfoResponse.AccessTokenSummary.builder()
                .id(t.getId())
                .jti(t.getJti())
                .ownerEmail(t.getUser().getEmail())
                .tokenPreview(maskToken(t.getToken()))
                .ipAddress(t.getIpAddress())
                .deviceInfo(t.getDeviceInfo())
                .issuedAt(t.getIssuedAt())
                .expiresAt(t.getExpiresAt())
                .lastUsedAt(t.getLastUsedAt())
                .revoked(t.isRevoked())
                .expired(isExpired)
                .revokedAt(t.getRevokedAt())
                .revokeReason(t.getRevokeReason())
                .active(!t.isRevoked() && !isExpired)
                .build();
    }

    private TokenInfoResponse.RefreshTokenSummary toRefreshSummary(RefreshToken rt, Instant now) {
        boolean isExpired = rt.getExpiryDate().isBefore(now);
        return TokenInfoResponse.RefreshTokenSummary.builder()
                .id(rt.getId())
                .token(rt.getToken())
                .ownerEmail(rt.getUser().getEmail())
                .accessTokenJti(rt.getAccessTokenJti())
                .ipAddress(rt.getIpAddress())
                .deviceInfo(rt.getDeviceInfo())
                .issuedAt(rt.getIssuedAt())
                .expiryDate(rt.getExpiryDate())
                .revoked(rt.isRevoked())
                .expired(isExpired)
                .revokedAt(rt.getRevokedAt())
                .replacedByToken(rt.getReplacedByToken())
                .revokeReason(rt.getRevokeReason())
                .active(!rt.isRevoked() && !isExpired)
                .build();
    }

    private int revokeAccessTokenByJti(String jti, User currentUser, String reason, Instant now) {
        Token tokenEntity = tokenRepository.findByJti(jti)
                .orElseThrow(() -> new InvalidTokenException("Token with jti=" + jti + " not found in database"));
        verifyOwnership(tokenEntity.getUser(), currentUser);
        if (!tokenEntity.isRevoked()) {
            tokenEntity.setRevoked(true);
            tokenEntity.setRevokedAt(now);
            tokenEntity.setRevokeReason(reason);
            tokenRepository.save(tokenEntity);
            return 1;
        }
        return 0;
    }

    public int revokeAllUserTokensInternal(User user, String reason) {
        int count = 0;
        Instant now = Instant.now();

        List<Token> activeAccessTokens = tokenRepository.findAllByUserIdAndRevokedFalseAndExpiredFalse(user.getId());
        for (Token t : activeAccessTokens) {
            t.setRevoked(true);
            t.setRevokedAt(now);
            t.setRevokeReason(reason);
            count++;
        }
        if (!activeAccessTokens.isEmpty()) {
            tokenRepository.saveAll(activeAccessTokens);
        }

        List<RefreshToken> activeRefreshTokens = refreshTokenRepository.findAllByUserIdAndRevokedFalse(user.getId());
        for (RefreshToken rt : activeRefreshTokens) {
            rt.setRevoked(true);
            rt.setRevokedAt(now);
            rt.setRevokeReason(reason);
            count++;
        }
        if (!activeRefreshTokens.isEmpty()) {
            refreshTokenRepository.saveAll(activeRefreshTokens);
        }

        return count;
    }

    private void verifyOwnership(User owner, User currentUser) {
        if (!owner.getId().equals(currentUser.getId())) {
            throw new org.springframework.security.access.AccessDeniedException("Cannot revoke another user's token");
        }
    }

    private String maskToken(String rawToken) {
        if (rawToken == null || rawToken.length() <= 24) {
            return rawToken;
        }
        return rawToken.substring(0, 14) + "..." + rawToken.substring(rawToken.length() - 10);
    }

    private boolean isNotBlank(String value) {
        return value != null && !value.isBlank();
    }
}
