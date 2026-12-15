package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import vn.iotstar.entity.AuditLog;
import vn.iotstar.entity.User;

import java.util.List;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class AdminOverviewResponse {
    private long totalUsers;
    private long activeAccessTokens;
    private long revokedAccessTokens;
    private long expiredAccessTokens;
    private long activeRefreshTokens;
    private long totalAuditLogs;
    private List<User> users;
    private List<TokenInfoResponse.AccessTokenSummary> recentAccessTokens;
    private List<AuditLog> recentAuditLogs;
}
