package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.AuditLog;
import vn.iotstar.entity.User;
import vn.iotstar.models.InspectJwtRequest;
import vn.iotstar.models.InspectJwtResponse;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.MessageResponse;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.services.AuditLogService;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenService;

import java.util.List;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenService tokenService;
    private final AuditLogService auditLogService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenService tokenService,
            AuditLogService auditLogService
    ) {
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
        this.auditLogService = auditLogService;
    }

    @PostMapping("/signup")
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser, HttpServletRequest httpRequest) {
        User registeredUser = authenticationService.signup(registerUser, httpRequest);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@Valid @RequestBody LoginUserModel loginUser, HttpServletRequest httpRequest) {
        User authenticatedUser = authenticationService.authenticate(loginUser, httpRequest);
        LoginResponse loginResponse = tokenService.issueTokenPair(authenticatedUser, httpRequest);
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request, HttpServletRequest httpRequest) {
        LoginResponse refreshed = tokenService.refreshAccessToken(request.getRefreshToken(), httpRequest);
        return ResponseEntity.ok(refreshed);
    }

    @PostMapping("/logout")
    public ResponseEntity<MessageResponse> logout(
            @RequestHeader(value = "Authorization", required = false) String authorizationHeader,
            @RequestBody(required = false) RefreshTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        User currentUser = getCurrentUser();
        String refreshToken = request != null ? request.getRefreshToken() : null;
        return ResponseEntity.ok(tokenService.logout(authorizationHeader, refreshToken, currentUser, httpRequest));
    }

    @PostMapping("/revoke")
    public ResponseEntity<MessageResponse> revoke(
            @RequestHeader(value = "Authorization", required = false) String authorizationHeader,
            @RequestBody(required = false) RevokeTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        User currentUser = getCurrentUser();
        return ResponseEntity.ok(tokenService.revokeToken(request, authorizationHeader, currentUser, httpRequest));
    }

    @PostMapping("/revoke-all")
    public ResponseEntity<MessageResponse> revokeAll(
            @RequestBody(required = false) RevokeTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        User currentUser = getCurrentUser();
        String reason = request != null ? request.getReason() : null;
        return ResponseEntity.ok(tokenService.revokeAllUserTokens(currentUser, reason, httpRequest));
    }

    @GetMapping("/tokens")
    public ResponseEntity<TokenInfoResponse> listUserTokens() {
        User currentUser = getCurrentUser();
        return ResponseEntity.ok(tokenService.getUserTokens(currentUser));
    }

    @PostMapping("/verify-inspect")
    public ResponseEntity<InspectJwtResponse> inspectJwt(@Valid @RequestBody InspectJwtRequest inspectRequest) {
        return ResponseEntity.ok(tokenService.inspectAndVerifyJwt(inspectRequest.getToken()));
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<List<AuditLog>> myAuditLogs() {
        User currentUser = getCurrentUser();
        return ResponseEntity.ok(auditLogService.getLogsForUser(currentUser.getEmail()));
    }

    private User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}
