package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.AdminOverviewResponse;
import vn.iotstar.models.MessageResponse;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;
import vn.iotstar.services.AuditLogService;
import vn.iotstar.services.TokenService;
import vn.iotstar.services.UserService;

import java.util.List;

@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
@RestController
public class AdminController {

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenService tokenService;
    private final UserService userService;
    private final AuditLogService auditLogService;

    public AdminController(
            UserRepository userRepository,
            TokenRepository tokenRepository,
            RefreshTokenRepository refreshTokenRepository,
            TokenService tokenService,
            UserService userService,
            AuditLogService auditLogService
    ) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenService = tokenService;
        this.userService = userService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/overview")
    public ResponseEntity<AdminOverviewResponse> getOverview() {
        List<TokenInfoResponse.AccessTokenSummary> recentTokens = tokenService.getRecentSystemAccessTokens();
        return ResponseEntity.ok(AdminOverviewResponse.builder()
                .totalUsers(userRepository.count())
                .activeAccessTokens(tokenRepository.countByRevokedFalseAndExpiredFalse())
                .revokedAccessTokens(tokenRepository.countByRevokedTrue())
                .expiredAccessTokens(tokenRepository.countByExpiredTrue())
                .activeRefreshTokens(refreshTokenRepository.countByRevokedFalse())
                .totalAuditLogs(auditLogService.countAll())
                .users(userService.allUsers())
                .recentAccessTokens(recentTokens)
                .recentAuditLogs(auditLogService.getRecentSystemLogs())
                .build());
    }

    @PostMapping("/tokens/{jti}/revoke")
    public ResponseEntity<MessageResponse> forceRevokeToken(
            @PathVariable String jti,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(tokenService.adminForceRevokeByJti(jti, getCurrentUser(), httpRequest));
    }

    @PostMapping("/users/{id}/toggle-lock")
    public ResponseEntity<User> toggleUserLock(
            @PathVariable Integer id,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(userService.toggleAccountLock(id, getCurrentUser(), httpRequest));
    }

    @PostMapping("/tokens/cleanup")
    public ResponseEntity<MessageResponse> cleanupInactiveTokens(HttpServletRequest httpRequest) {
        return ResponseEntity.ok(tokenService.adminCleanupInactiveTokens(getCurrentUser(), httpRequest));
    }

    private User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}
