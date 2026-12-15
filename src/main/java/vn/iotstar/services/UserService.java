package vn.iotstar.services;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.User;
import vn.iotstar.models.ChangePasswordRequest;
import vn.iotstar.models.UpdateProfileRequest;
import vn.iotstar.repository.UserRepository;

import java.util.ArrayList;
import java.util.List;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final AuditLogService auditLogService;

    public UserService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            TokenService tokenService,
            AuditLogService auditLogService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.auditLogService = auditLogService;
    }

    public List<User> allUsers() {
        List<User> users = new ArrayList<>();
        userRepository.findAll().forEach(users::add);
        return users;
    }

    @Transactional
    public User updateProfile(User currentUser, UpdateProfileRequest request, HttpServletRequest httpRequest) {
        User user = userRepository.findById(currentUser.getId()).orElseThrow();
        user.setFullName(request.getFullName().trim());
        if (request.getImages() != null && !request.getImages().isBlank()) {
            user.setImages(request.getImages().trim());
        }
        User updated = userRepository.save(user);
        auditLogService.record(user.getEmail(), "PROFILE_UPDATED", true, httpRequest, "Updated full name / avatar");
        return updated;
    }

    @Transactional
    public int changePassword(User currentUser, ChangePasswordRequest request, HttpServletRequest httpRequest) {
        User user = userRepository.findById(currentUser.getId()).orElseThrow();
        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            auditLogService.record(user.getEmail(), "PASSWORD_CHANGE", false, httpRequest, "Current password mismatch");
            throw new BadCredentialsException("Current password is incorrect");
        }
        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);
        int revokedCount = tokenService.revokeAllUserTokensInternal(user, "Password changed");
        auditLogService.record(
                user.getEmail(),
                "PASSWORD_CHANGE",
                true,
                httpRequest,
                "Password updated; revoked " + revokedCount + " active token(s)"
        );
        return revokedCount;
    }

    @Transactional
    public User toggleAccountLock(Integer userId, User adminUser, HttpServletRequest httpRequest) {
        User target = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id=" + userId));
        if (target.getId().equals(adminUser.getId())) {
            throw new IllegalArgumentException("Admin cannot lock their own account");
        }
        boolean nextLockedState = !target.isAccountNonLocked();
        target.setAccountNonLocked(nextLockedState);
        User saved = userRepository.save(target);

        if (!nextLockedState) {
            tokenService.revokeAllUserTokensInternal(saved, "Account locked by admin (" + adminUser.getEmail() + ")");
        }

        auditLogService.record(
                adminUser.getEmail(),
                nextLockedState ? "ACCOUNT_UNLOCKED" : "ACCOUNT_LOCKED",
                true,
                httpRequest,
                (nextLockedState ? "Unlocked " : "Locked ") + saved.getEmail()
        );
        return saved;
    }
}
