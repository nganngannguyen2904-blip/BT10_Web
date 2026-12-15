package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.repository.AuditLogRepository;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;

import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:jwt_test_db;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.open-browser=false"
})
class JwtAuthIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @BeforeEach
    void cleanDb() {
        auditLogRepository.deleteAll();
        refreshTokenRepository.deleteAll();
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void fullNimbusJwtLifecycle_SignupLoginProtectedRefreshRevokeLogout() throws Exception {
        // 1. Signup
        String signupBody = objectMapper.writeValueAsString(Map.of(
                "email", "trungnh@hcmute.edu.vn",
                "password", "123456",
                "fullName", "Nguyen Huu Trung"
        ));

        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(signupBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"))
                .andExpect(jsonPath("$.fullName").value("Nguyen Huu Trung"))
                .andExpect(jsonPath("$.password").doesNotExist());

        // Duplicate email should return 409
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(signupBody))
                .andExpect(status().isConflict());

        // 2. Wrong password -> 401
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "trungnh@hcmute.edu.vn",
                                "password", "wrongpass"
                        ))))
                .andExpect(status().isUnauthorized());

        // 3. Valid login -> Nimbus JWT + RefreshToken persisted in DB
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "trungnh@hcmute.edu.vn",
                                "password", "123456"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken1 = loginJson.get("token").asText();
        String refreshToken1 = loginJson.get("refreshToken").asText();
        String jti1 = loginJson.get("jti").asText();

        // Verify token parses cleanly with Nimbus SignedJWT
        SignedJWT parsedJwt = SignedJWT.parse(accessToken1);
        assertThat(parsedJwt.getHeader().getAlgorithm().getName()).isEqualTo("HS256");
        assertThat(parsedJwt.getJWTClaimsSet().getSubject()).isEqualTo("trungnh@hcmute.edu.vn");
        assertThat(parsedJwt.getJWTClaimsSet().getJWTID()).isEqualTo(jti1);

        // Verify persisted in DB
        assertThat(tokenRepository.findByJti(jti1)).isPresent();
        assertThat(refreshTokenRepository.findByToken(refreshToken1)).isPresent();

        // 4. Protected endpoints without token -> 401, tampered token -> 401
        mockMvc.perform(get("/users/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer invalid.jwt.token"))
                .andExpect(status().isUnauthorized());

        // 5. Protected endpoints with valid Nimbus JWT -> 200
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"));

        mockMvc.perform(get("/users/")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("trungnh@hcmute.edu.vn"));

        mockMvc.perform(get("/auth/tokens")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessTokens[0].active").value(true))
                .andExpect(jsonPath("$.refreshTokens[0].active").value(true));

        // 6. Refresh token rotation
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken1))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode refreshJson = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String accessToken2 = refreshJson.get("token").asText();
        String refreshToken2 = refreshJson.get("refreshToken").asText();
        assertThat(accessToken2).isNotEqualTo(accessToken1);
        assertThat(refreshToken2).isNotEqualTo(refreshToken1);

        RefreshToken oldRefreshEntity = refreshTokenRepository.findByToken(refreshToken1).orElseThrow();
        assertThat(oldRefreshEntity.isRevoked()).isTrue();
        assertThat(oldRefreshEntity.getReplacedByToken()).isEqualTo(refreshToken2);

        // New access token works
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken2))
                .andExpect(status().isOk());

        // 7. Revoke accessToken1 explicitly -> must fail on /users/me with 401
        mockMvc.perform(post("/auth/revoke")
                        .header("Authorization", "Bearer " + accessToken1)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("reason", "Unit test revoke"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.affectedTokens").value(1));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The token has been revoked"));

        // 8. Logout with accessToken2 & refreshToken2 -> both revoked in DB
        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + accessToken2)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken2))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.affectedTokens").value(2));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken2))
                .andExpect(status().isUnauthorized());

        // 9. Reusing revoked refreshToken2 fails with 401
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken2))))
                .andExpect(status().isUnauthorized());

        List<Token> allAccessTokens = tokenRepository.findAll();
        assertThat(allAccessTokens).allMatch(Token::isRevoked);
    }

    @Test
    void expiredNimbusJwt_ShouldReturn401() throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(secretKey.trim());
        Instant past = Instant.now().minusSeconds(120);
        JWTClaimsSet expiredClaims = new JWTClaimsSet.Builder()
                .subject("trungnh@hcmute.edu.vn")
                .issuer("vn.iotstar.jwt")
                .issueTime(Date.from(past.minusSeconds(60)))
                .expirationTime(Date.from(past))
                .jwtID(UUID.randomUUID().toString())
                .build();

        SignedJWT expiredJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                expiredClaims
        );
        expiredJwt.sign(new MACSigner(keyBytes));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + expiredJwt.serialize()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT token has expired"));
    }

    @Test
    void refreshTokenReuseDetection_AndRevokeAll_ShouldInvalidateAllTokens() throws Exception {
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "reuse@hcmute.edu.vn",
                                "password", "123456",
                                "fullName", "Reuse Tester"
                        ))))
                .andExpect(status().isOk());

        MvcResult loginRes = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "reuse@hcmute.edu.vn",
                                "password", "123456"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginRes.getResponse().getContentAsString());
        String accessToken1 = loginJson.get("token").asText();
        String refreshToken1 = loginJson.get("refreshToken").asText();

        // Rotate once -> refreshToken1 is now revoked
        MvcResult refreshRes = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken1))))
                .andExpect(status().isOk())
                .andReturn();

        String accessToken2 = objectMapper.readTree(refreshRes.getResponse().getContentAsString()).get("token").asText();

        // Reuse revoked refreshToken1 -> 401 and all active tokens of user are invalidated
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken1))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The token has been revoked"));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken2))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isUnauthorized());

        // Login again and test /auth/revoke-all
        MvcResult loginRes2 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "reuse@hcmute.edu.vn",
                                "password", "123456"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String accessToken3 = objectMapper.readTree(loginRes2.getResponse().getContentAsString()).get("token").asText();

        mockMvc.perform(post("/auth/revoke-all")
                        .header("Authorization", "Bearer " + accessToken3))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.affectedTokens").value(2));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken3))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void rbacAdminLockAccount_JwtLab_ProfileAndAuditLogs_ShouldWorkEndToEnd() throws Exception {
        User admin = userRepository.save(User.builder()
                .fullName("Admin Boss")
                .email("admin.test@hcmute.edu.vn")
                .password(passwordEncoder.encode("Admin@123"))
                .images("/images/avatar-admin.svg")
                .role("ADMIN")
                .accountNonLocked(true)
                .enabled(true)
                .build());

        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "student@hcmute.edu.vn",
                                "password", "123456",
                                "fullName", "Student One"
                        ))))
                .andExpect(status().isOk());

        // Login as USER
        MvcResult userLoginRes = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "student@hcmute.edu.vn",
                                "password", "123456"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String userJwt = objectMapper.readTree(userLoginRes.getResponse().getContentAsString()).get("token").asText();

        // USER cannot access /api/admin/overview -> 403 Forbidden
        mockMvc.perform(get("/api/admin/overview")
                        .header("Authorization", "Bearer " + userJwt))
                .andExpect(status().isForbidden());

        // JWT Inspector Lab: valid token -> overallValid=true
        mockMvc.perform(post("/auth/verify-inspect")
                        .header("Authorization", "Bearer " + userJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", userJwt))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallValid").value(true))
                .andExpect(jsonPath("$.signatureValid").value(true))
                .andExpect(jsonPath("$.activeInDatabase").value(true));

        // JWT Inspector Lab: tampered payload -> signatureValid=false
        String[] parts = userJwt.split("\\.");
        String tampered = parts[0] + "." + parts[1].substring(0, parts[1].length() - 1) + (parts[1].endsWith("A") ? "B" : "A") + "." + parts[2];
        mockMvc.perform(post("/auth/verify-inspect")
                        .header("Authorization", "Bearer " + userJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", tampered))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signatureValid").value(false))
                .andExpect(jsonPath("$.overallValid").value(false));

        // Update profile
        mockMvc.perform(put("/users/me")
                        .header("Authorization", "Bearer " + userJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "fullName", "Student Updated",
                                "images", "/images/avatar-dev.svg"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fullName").value("Student Updated"));

        // Audit logs recorded for user
        mockMvc.perform(get("/auth/audit-logs")
                        .header("Authorization", "Bearer " + userJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("student@hcmute.edu.vn"));

        // Login as ADMIN
        MvcResult adminLoginRes = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", admin.getEmail(),
                                "password", "Admin@123"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String adminJwt = objectMapper.readTree(adminLoginRes.getResponse().getContentAsString()).get("token").asText();

        // ADMIN can view /api/admin/overview
        mockMvc.perform(get("/api/admin/overview")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers").value(2));

        // ADMIN locks student account -> existing userJwt invalidated & login returns 403 AccountStatusException
        User student = userRepository.findByEmail("student@hcmute.edu.vn").orElseThrow();
        mockMvc.perform(post("/api/admin/users/" + student.getId() + "/toggle-lock")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountNonLocked").value(false));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + userJwt))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "student@hcmute.edu.vn",
                                "password", "123456"
                        ))))
                .andExpect(status().isForbidden());
    }
}
