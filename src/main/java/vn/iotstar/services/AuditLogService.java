package vn.iotstar.services;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.AuditLog;
import vn.iotstar.repository.AuditLogRepository;

import java.time.Instant;
import java.util.List;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    public AuditLogService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String email, String eventType, boolean success, HttpServletRequest request, String details) {
        String ip = extractClientIp(request);
        String device = parseDeviceInfo(request);
        record(email, eventType, success, ip, device, details);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String email, String eventType, boolean success, String ipAddress, String deviceInfo, String details) {
        AuditLog entry = AuditLog.builder()
                .email(email == null || email.isBlank() ? "anonymous" : email.trim().toLowerCase())
                .eventType(eventType)
                .success(success)
                .ipAddress(ipAddress != null ? ipAddress : "127.0.0.1")
                .deviceInfo(deviceInfo != null ? deviceInfo : "API Client")
                .details(details)
                .createdAt(Instant.now())
                .build();
        auditLogRepository.save(entry);
    }

    public List<AuditLog> getLogsForUser(String email) {
        return auditLogRepository.findTop30ByEmailOrderByCreatedAtDesc(email.trim().toLowerCase());
    }

    public List<AuditLog> getRecentSystemLogs() {
        return auditLogRepository.findTop50ByOrderByCreatedAtDesc();
    }

    public long countAll() {
        return auditLogRepository.count();
    }

    public String extractClientIp(HttpServletRequest request) {
        if (request == null) {
            return "127.0.0.1";
        }
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        String remoteAddr = request.getRemoteAddr();
        if ("0:0:0:0:0:0:0:1".equals(remoteAddr) || "::1".equals(remoteAddr)) {
            return "127.0.0.1";
        }
        return remoteAddr != null ? remoteAddr : "127.0.0.1";
    }

    public String parseDeviceInfo(HttpServletRequest request) {
        if (request == null) {
            return "API Client";
        }
        String ua = request.getHeader("User-Agent");
        if (ua == null || ua.isBlank()) {
            return "API Client";
        }
        String browser = "Browser";
        if (ua.contains("Edg/")) {
            browser = "Microsoft Edge";
        } else if (ua.contains("Chrome/") && !ua.contains("Edg/")) {
            browser = "Google Chrome";
        } else if (ua.contains("Firefox/")) {
            browser = "Mozilla Firefox";
        } else if (ua.contains("Safari/") && !ua.contains("Chrome/")) {
            browser = "Safari";
        } else if (ua.contains("PostmanRuntime")) {
            return "Postman";
        } else if (ua.contains("curl/")) {
            return "cURL";
        } else if (ua.contains("PowerShell")) {
            return "PowerShell";
        }

        String os = "Unknown OS";
        if (ua.contains("Windows")) {
            os = "Windows";
        } else if (ua.contains("Mac OS")) {
            os = "macOS";
        } else if (ua.contains("Android")) {
            os = "Android";
        } else if (ua.contains("iPhone") || ua.contains("iPad")) {
            os = "iOS";
        } else if (ua.contains("Linux")) {
            os = "Linux";
        }
        return browser + " / " + os;
    }
}
