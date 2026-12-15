package vn.iotstar.services;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.User;
import vn.iotstar.exception.DuplicateEmailException;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
public class AuthenticationService {

    private static final String DEFAULT_AVATAR = "/images/default-avatar.svg";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final AuditLogService auditLogService;

    public AuthenticationService(
            UserRepository userRepository,
            AuthenticationManager authenticationManager,
            PasswordEncoder passwordEncoder,
            AuditLogService auditLogService
    ) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLogService = auditLogService;
    }

    public User signup(RegisterUserModel input, HttpServletRequest request) {
        String normalizedEmail = input.getEmail().trim().toLowerCase();
        if (userRepository.existsByEmail(normalizedEmail)) {
            auditLogService.record(normalizedEmail, "SIGNUP", false, request, "Duplicate email rejected");
            throw new DuplicateEmailException("Email is already registered: " + normalizedEmail);
        }

        String avatar = (input.getImages() == null || input.getImages().isBlank())
                ? DEFAULT_AVATAR
                : input.getImages().trim();

        User user = User.builder()
                .fullName(input.getFullName().trim())
                .email(normalizedEmail)
                .images(avatar)
                .password(passwordEncoder.encode(input.getPassword()))
                .role("USER")
                .accountNonLocked(true)
                .enabled(true)
                .build();

        User saved = userRepository.save(user);
        auditLogService.record(normalizedEmail, "SIGNUP", true, request, "Account created with role USER");
        return saved;
    }

    public User authenticate(LoginUserModel input, HttpServletRequest request) {
        String normalizedEmail = input.getEmail().trim().toLowerCase();
        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            normalizedEmail,
                            input.getPassword()
                    )
            );
            User user = userRepository.findByEmail(normalizedEmail).orElseThrow();
            auditLogService.record(normalizedEmail, "LOGIN_SUCCESS", true, request, "Authenticated via Nimbus JWT");
            return user;
        } catch (AuthenticationException ex) {
            auditLogService.record(normalizedEmail, "LOGIN_FAILED", false, request, ex.getMessage());
            throw ex;
        }
    }
}
