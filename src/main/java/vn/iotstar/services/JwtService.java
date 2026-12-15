package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.User;
import vn.iotstar.exception.InvalidTokenException;
import vn.iotstar.exception.TokenExpiredException;
import vn.iotstar.models.InspectJwtResponse;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * JWT Service implemented with Nimbus JOSE + JWT (replaces io.jsonwebtoken / jjwt).
 */
@Service
public class JwtService {

    private static final String DEFAULT_ISSUER = "vn.iotstar.jwt";

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.refresh-expiration-time:604800000}")
    private long refreshExpiration;

    public record GeneratedJwt(String token, String jti, Instant issuedAt, Instant expiresAt) {
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return buildToken(extraClaims, userDetails, jwtExpiration).token();
    }

    public GeneratedJwt generateTokenWithDetails(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        if (userDetails instanceof User user) {
            claims.put("user_id", user.getId());
            claims.put("full_name", user.getFullName());
            claims.put("role", user.getRole());
        }
        List<String> authorities = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        claims.put("authorities", authorities);
        return buildToken(claims, userDetails, jwtExpiration);
    }

    private GeneratedJwt buildToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expirationMillis
    ) {
        try {
            Instant now = Instant.now();
            Instant expiresAt = now.plusMillis(expirationMillis);
            String jti = UUID.randomUUID().toString();

            JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                    .subject(userDetails.getUsername())
                    .issuer(DEFAULT_ISSUER)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(expiresAt))
                    .jwtID(jti);

            if (extraClaims != null) {
                extraClaims.forEach(claimsBuilder::claim);
            }

            JWTClaimsSet claimsSet = claimsBuilder.build();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                    .type(JOSEObjectType.JWT)
                    .build();

            SignedJWT signedJWT = new SignedJWT(header, claimsSet);
            JWSSigner signer = new MACSigner(getSigningSecretBytes());
            signedJWT.sign(signer);

            return new GeneratedJwt(signedJWT.serialize(), jti, now, expiresAt);
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT using Nimbus JOSE", e);
        }
    }

    public JWTClaimsSet parseAndVerifyClaims(String token) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("JWT token is empty");
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(getSigningSecretBytes());

            if (!signedJWT.verify(verifier)) {
                throw new InvalidTokenException("Invalid JWT signature");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            Date expirationTime = claims.getExpirationTime();
            if (expirationTime == null || expirationTime.toInstant().isBefore(Instant.now())) {
                throw new TokenExpiredException("JWT token has expired");
            }
            return claims;
        } catch (ParseException e) {
            throw new InvalidTokenException("Malformed JWT token: " + e.getMessage(), e);
        } catch (JOSEException e) {
            throw new InvalidTokenException("Failed to verify JWT signature: " + e.getMessage(), e);
        }
    }

    public String extractUsername(String token) {
        return parseAndVerifyClaims(token).getSubject();
    }

    public String extractJti(String token) {
        return parseAndVerifyClaims(token).getJWTID();
    }

    public Date extractExpiration(String token) {
        return parseAndVerifyClaims(token).getExpirationTime();
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        JWTClaimsSet claims = parseAndVerifyClaims(token);
        String username = claims.getSubject();
        Date expiration = claims.getExpirationTime();
        return username != null
                && username.equals(userDetails.getUsername())
                && expiration != null
                && expiration.toInstant().isAfter(Instant.now());
    }

    public InspectJwtResponse inspectSignatureAndClaims(String token) {
        if (token == null || token.isBlank()) {
            return InspectJwtResponse.builder()
                    .structureValid(false)
                    .signatureValid(false)
                    .notExpired(false)
                    .activeInDatabase(false)
                    .overallValid(false)
                    .statusMessage("JWT token is empty")
                    .build();
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(token.trim());
            JWSVerifier verifier = new MACVerifier(getSigningSecretBytes());
            boolean sigValid = signedJWT.verify(verifier);
            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            Date exp = claims.getExpirationTime();
            boolean notExpired = exp != null && exp.toInstant().isAfter(Instant.now());

            return InspectJwtResponse.builder()
                    .structureValid(true)
                    .signatureValid(sigValid)
                    .notExpired(notExpired)
                    .algorithm(signedJWT.getHeader().getAlgorithm().getName())
                    .jti(claims.getJWTID())
                    .subject(claims.getSubject())
                    .issuedAt(claims.getIssueTime() != null ? claims.getIssueTime().toInstant() : null)
                    .expiresAt(exp != null ? exp.toInstant() : null)
                    .header(signedJWT.getHeader().toJSONObject())
                    .claims(claims.getClaims())
                    .statusMessage(!sigValid ? "Invalid HMAC-SHA256 signature"
                            : (!notExpired ? "JWT token has expired" : "Cryptographic checks passed"))
                    .build();
        } catch (ParseException e) {
            return InspectJwtResponse.builder()
                    .structureValid(false)
                    .signatureValid(false)
                    .notExpired(false)
                    .activeInDatabase(false)
                    .overallValid(false)
                    .statusMessage("Malformed JWT structure: " + e.getMessage())
                    .build();
        } catch (JOSEException e) {
            return InspectJwtResponse.builder()
                    .structureValid(true)
                    .signatureValid(false)
                    .notExpired(false)
                    .activeInDatabase(false)
                    .overallValid(false)
                    .statusMessage("Signature verification error: " + e.getMessage())
                    .build();
        }
    }

    private byte[] getSigningSecretBytes() {
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(secretKey.trim());
        } catch (IllegalArgumentException ex) {
            keyBytes = secretKey.trim().getBytes(StandardCharsets.UTF_8);
        }

        // Nimbus MACSigner for HS256 requires at least 256 bits (32 bytes).
        if (keyBytes.length < 32) {
            try {
                keyBytes = MessageDigest.getInstance("SHA-256").digest(keyBytes);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 not available", e);
            }
        }
        return keyBytes;
    }
}
