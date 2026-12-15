package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.Map;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class InspectJwtResponse {
    private boolean structureValid;
    private boolean signatureValid;
    private boolean notExpired;
    private boolean activeInDatabase;
    private boolean overallValid;
    private String statusMessage;
    private String algorithm;
    private String jti;
    private String subject;
    private Instant issuedAt;
    private Instant expiresAt;
    private Map<String, Object> header;
    private Map<String, Object> claims;
}
