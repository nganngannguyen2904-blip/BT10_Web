$(document).ready(function () {
    const isProfilePage = window.location.pathname.startsWith("/user/profile");
    let cachedTokenData = { accessTokens: [], refreshTokens: [] };
    let currentFilter = "ALL";
    let countdownTimer = null;
    let currentUserRole = "USER";

    function showBanner(selector, type, message) {
        const el = $(selector);
        if (!el.length) return;
        el.removeClass("d-none alert-success alert-danger alert-warning alert-info")
          .addClass("alert-" + type)
          .text(message);
    }

    function extractApiError(xhr, fallback) {
        const json = xhr.responseJSON;
        if (!json) return fallback || ("HTTP " + xhr.status);
        if (json.detail && json.description && json.detail !== json.description) {
            return json.description + ": " + json.detail;
        }
        return json.detail || json.description || json.message || fallback;
    }

    function setApiOutput(title, data) {
        const formatted = typeof data === "string" ? data : JSON.stringify(data, null, 2);
        $("#apiOutput").text("[" + title + "]\n" + formatted);
    }

    function escapeHtml(text) {
        return $("<div>").text(text == null ? "" : String(text)).html();
    }

    function formatInstant(iso) {
        if (!iso) return "-";
        return new Date(iso).toLocaleString("vi-VN");
    }

    function decodeJwtPart(base64Url) {
        try {
            const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
            const jsonPayload = decodeURIComponent(
                atob(base64)
                    .split("")
                    .map(c => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
                    .join("")
            );
            return JSON.stringify(JSON.parse(jsonPayload), null, 2);
        } catch (e) {
            return "Unable to decode";
        }
    }

    function startTokenCountdown(expEpochSeconds) {
        if (countdownTimer) clearInterval(countdownTimer);
        if (!expEpochSeconds) {
            $("#tokenCountdownBadge").text("--:--");
            return;
        }
        function tick() {
            const remaining = Math.floor(expEpochSeconds - Date.now() / 1000);
            const badge = $("#tokenCountdownBadge");
            if (remaining <= 0) {
                badge.removeClass("bg-success-subtle text-success").addClass("bg-danger-subtle text-danger").text("EXPIRED");
                clearInterval(countdownTimer);
                return;
            }
            const mins = Math.floor(remaining / 60);
            const secs = remaining % 60;
            badge.removeClass("bg-danger-subtle text-danger").addClass("bg-success-subtle text-success")
                 .text(mins + "m " + (secs < 10 ? "0" : "") + secs + "s");
        }
        tick();
        countdownTimer = setInterval(tick, 1000);
    }

    function renderTokenInspector() {
        const token = localStorage.getItem("token") || "";
        const refreshToken = localStorage.getItem("refreshToken") || "";
        $("#currentAccessToken").val(token);
        $("#currentRefreshToken").val(refreshToken);
        $("#labJwtInput").val(token);

        if (token && token.split(".").length === 3) {
            const parts = token.split(".");
            $("#jwtColorizedBox").html(
                '<span class="jwt-part-header">' + escapeHtml(parts[0]) + '</span>.' +
                '<span class="jwt-part-payload">' + escapeHtml(parts[1]) + '</span>.' +
                '<span class="jwt-part-sig">' + escapeHtml(parts[2]) + '</span>'
            );
            $("#jwtHeaderDecoded").text(decodeJwtPart(parts[0]));
            const payloadText = decodeJwtPart(parts[1]);
            $("#jwtPayloadDecoded").text(payloadText);
            try {
                const parsed = JSON.parse(payloadText);
                $("#currentJtiLabel").text(parsed.jti ? "jti: " + parsed.jti : "");
                startTokenCountdown(parsed.exp);
            } catch (e) {
                $("#currentJtiLabel").text("");
                startTokenCountdown(null);
            }
        } else {
            $("#jwtColorizedBox").text("Không có JWT hợp lệ.");
            $("#jwtHeaderDecoded").text("");
            $("#jwtPayloadDecoded").text("");
            $("#currentJtiLabel").text("");
            startTokenCountdown(null);
        }
    }

    function statusBadge(active, revoked, expired) {
        if (revoked) return '<span class="badge bg-danger">REVOKED</span>';
        if (expired) return '<span class="badge bg-secondary">EXPIRED</span>';
        if (active) return '<span class="badge bg-success">ACTIVE</span>';
        return '<span class="badge bg-warning text-dark">INACTIVE</span>';
    }

    function matchesFilter(item) {
        if (currentFilter === "ALL") return true;
        if (currentFilter === "ACTIVE") return item.active;
        if (currentFilter === "REVOKED") return item.revoked;
        if (currentFilter === "EXPIRED") return item.expired && !item.revoked;
        return true;
    }

    function renderTokenTables() {
        const accessBody = $("#accessTokensTableBody").empty();
        const filteredAccess = (cachedTokenData.accessTokens || []).filter(matchesFilter);
        if (!filteredAccess.length) {
            accessBody.html('<tr><td colspan="8" class="text-center text-muted py-3">Không có Access Token phù hợp bộ lọc.</td></tr>');
        } else {
            filteredAccess.forEach(function (t) {
                const revokeBtn = t.active
                    ? '<button class="btn btn-outline-danger btn-sm revoke-jti-btn" data-jti="' + escapeHtml(t.jti) + '">Revoke</button>'
                    : '<span class="text-muted">-</span>';
                accessBody.append(
                    "<tr>" +
                    "<td>" + t.id + "</td>" +
                    "<td><code>" + escapeHtml(t.jti) + "</code></td>" +
                    "<td><div>" + escapeHtml(t.deviceInfo || "-") + "</div><small class='text-muted'>" + escapeHtml(t.ipAddress || "-") + "</small></td>" +
                    "<td><div>" + formatInstant(t.issuedAt) + "</div><small class='text-muted'>Used: " + formatInstant(t.lastUsedAt) + "</small></td>" +
                    "<td>" + formatInstant(t.expiresAt) + "</td>" +
                    "<td>" + statusBadge(t.active, t.revoked, t.expired) + "</td>" +
                    "<td>" + escapeHtml(t.revokeReason || "-") + "</td>" +
                    "<td>" + revokeBtn + "</td>" +
                    "</tr>"
                );
            });
        }

        const refreshBody = $("#refreshTokensTableBody").empty();
        const filteredRefresh = (cachedTokenData.refreshTokens || []).filter(matchesFilter);
        if (!filteredRefresh.length) {
            refreshBody.html('<tr><td colspan="8" class="text-center text-muted py-3">Không có Refresh Token phù hợp bộ lọc.</td></tr>');
        } else {
            filteredRefresh.forEach(function (rt) {
                const revokeBtn = rt.active
                    ? '<button class="btn btn-outline-danger btn-sm revoke-rt-btn" data-rt="' + escapeHtml(rt.token) + '">Revoke</button>'
                    : '<span class="text-muted">-</span>';
                refreshBody.append(
                    "<tr>" +
                    "<td>" + rt.id + "</td>" +
                    "<td><code>" + escapeHtml(rt.token.substring(0, 18)) + "...</code></td>" +
                    "<td><div>" + escapeHtml(rt.deviceInfo || "-") + "</div><small class='text-muted'>" + escapeHtml(rt.ipAddress || "-") + "</small></td>" +
                    "<td>" + formatInstant(rt.expiryDate) + "</td>" +
                    "<td>" + statusBadge(rt.active, rt.revoked, rt.expired) + "</td>" +
                    "<td><code>" + escapeHtml(rt.replacedByToken ? rt.replacedByToken.substring(0, 14) + "..." : "-") + "</code></td>" +
                    "<td>" + escapeHtml(rt.revokeReason || "-") + "</td>" +
                    "<td>" + revokeBtn + "</td>" +
                    "</tr>"
                );
            });
        }
    }

    function loadProfile() {
        $.ajax({
            type: "GET",
            url: "/users/me",
            dataType: "json",
            beforeSend: function (xhr) {
                if (localStorage.getItem("token")) {
                    xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
                }
            },
            success: function (data) {
                currentUserRole = data.role || "USER";
                $("#profile").text(data.fullName || data.email);
                $("#profileEmail").text(data.email);
                $("#profileRole").text("Role: " + currentUserRole);
                $("#topbarRoleBadge").text(currentUserRole)
                    .removeClass("bg-primary bg-danger")
                    .addClass(currentUserRole === "ADMIN" ? "bg-danger" : "bg-primary");
                if (data.images) {
                    $("#images").attr("src", data.images);
                    $("#editAvatarPath").val(data.images);
                    $(".avatar-option").removeClass("selected");
                    $('.avatar-option[data-avatar="' + data.images + '"]').addClass("selected");
                }
                $("#editFullName").val(data.fullName || "");
                setApiOutput("GET /users/me (200 OK)", data);
            },
            error: function (xhr) {
                const msg = extractApiError(xhr, "Unauthorized");
                showBanner("#feedback", "danger", "Token không hợp lệ, đã hết hạn hoặc bị thu hồi: " + msg);
                setApiOutput("GET /users/me (" + xhr.status + ")", xhr.responseJSON || msg);
            }
        });
    }

    function loadUserTokens() {
        if (!localStorage.getItem("token")) return;
        $.ajax({
            type: "GET",
            url: "/auth/tokens",
            dataType: "json",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                cachedTokenData = data;
                renderTokenTables();
            },
            error: function (xhr) {
                $("#accessTokensTableBody").html('<tr><td colspan="8" class="text-danger text-center">Không thể tải danh sách token (' + xhr.status + ')</td></tr>');
            }
        });
    }

    function loadAuditLogs() {
        if (!localStorage.getItem("token")) return;
        $.ajax({
            type: "GET",
            url: "/auth/audit-logs",
            dataType: "json",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (logs) {
                const body = $("#auditLogsTableBody").empty();
                if (!logs || !logs.length) {
                    body.html('<tr><td colspan="5" class="text-center text-muted py-3">Chưa có nhật ký nào.</td></tr>');
                    return;
                }
                logs.forEach(function (entry) {
                    const badge = entry.success
                        ? '<span class="badge bg-success">SUCCESS</span>'
                        : '<span class="badge bg-danger">FAILED</span>';
                    body.append(
                        "<tr>" +
                        "<td>" + formatInstant(entry.createdAt) + "</td>" +
                        "<td><span class='badge bg-dark'>" + escapeHtml(entry.eventType) + "</span></td>" +
                        "<td>" + badge + "</td>" +
                        "<td><div>" + escapeHtml(entry.deviceInfo) + "</div><small class='text-muted'>" + escapeHtml(entry.ipAddress) + "</small></td>" +
                        "<td>" + escapeHtml(entry.details) + "</td>" +
                        "</tr>"
                    );
                });
            },
            error: function (xhr) {
                $("#auditLogsTableBody").html('<tr><td colspan="5" class="text-danger text-center">Lỗi tải nhật ký (' + xhr.status + ')</td></tr>');
            }
        });
    }

    function loadAdminOverview() {
        $("#adminAlert").addClass("d-none");
        $.ajax({
            type: "GET",
            url: "/api/admin/overview",
            dataType: "json",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                $("#adminContent").removeClass("d-none");
                $("#kpiUsers").text(data.totalUsers);
                $("#kpiActiveAccess").text(data.activeAccessTokens);
                $("#kpiRevokedAccess").text(data.revokedAccessTokens);
                $("#kpiActiveRefresh").text(data.activeRefreshTokens);

                const uBody = $("#adminUsersTableBody").empty();
                (data.users || []).forEach(function (u) {
                    const statusHtml = u.accountNonLocked
                        ? '<span class="badge bg-success">ACTIVE</span>'
                        : '<span class="badge bg-danger">LOCKED</span>';
                    const actionBtn = u.role === "ADMIN"
                        ? '<span class="text-muted">Protected</span>'
                        : '<button class="btn btn-sm ' + (u.accountNonLocked ? 'btn-outline-danger' : 'btn-outline-success') + ' toggle-lock-btn" data-id="' + u.id + '">' +
                          (u.accountNonLocked ? 'Khóa tài khoản' : 'Mở khóa') + '</button>';
                    uBody.append(
                        "<tr>" +
                        "<td>" + u.id + "</td>" +
                        "<td>" + escapeHtml(u.fullName) + "</td>" +
                        "<td>" + escapeHtml(u.email) + "</td>" +
                        "<td><span class='badge " + (u.role === "ADMIN" ? "bg-danger" : "bg-primary") + "'>" + escapeHtml(u.role) + "</span></td>" +
                        "<td>" + statusHtml + "</td>" +
                        "<td>" + actionBtn + "</td>" +
                        "</tr>"
                    );
                });

                const tBody = $("#adminTokensTableBody").empty();
                (data.recentAccessTokens || []).forEach(function (t) {
                    const revokeBtn = t.active
                        ? '<button class="btn btn-outline-danger btn-sm admin-force-revoke-btn" data-jti="' + escapeHtml(t.jti) + '">Force Revoke</button>'
                        : '<span class="text-muted">-</span>';
                    tBody.append(
                        "<tr>" +
                        "<td>" + escapeHtml(t.ownerEmail) + "</td>" +
                        "<td><code>" + escapeHtml(t.jti) + "</code></td>" +
                        "<td><div>" + escapeHtml(t.deviceInfo || "-") + "</div><small class='text-muted'>" + escapeHtml(t.ipAddress || "-") + "</small></td>" +
                        "<td>" + statusBadge(t.active, t.revoked, t.expired) + "</td>" +
                        "<td>" + revokeBtn + "</td>" +
                        "</tr>"
                    );
                });
            },
            error: function (xhr) {
                $("#adminContent").addClass("d-none");
                showBanner("#adminAlert", "warning",
                    "Truy cập bị từ chối (" + xhr.status + "): " + extractApiError(xhr, "Bạn cần đăng nhập bằng tài khoản ADMIN (admin@hcmute.edu.vn / Admin@123) để xem Admin Console."));
            }
        });
    }

    // Login Page interactions
    $(".toggle-pwd").click(function () {
        const input = $($(this).data("target"));
        const icon = $(this).find("i");
        if (input.attr("type") === "password") {
            input.attr("type", "text");
            icon.removeClass("bi-eye").addClass("bi-eye-slash");
        } else {
            input.attr("type", "password");
            icon.removeClass("bi-eye-slash").addClass("bi-eye");
        }
    });

    $("#fillDemoUser").click(function () {
        $("#email").val("user@hcmute.edu.vn");
        $("#password").val("User@123");
        const loginTabEl = document.getElementById("login-tab");
        if (loginTabEl && window.bootstrap && bootstrap.Tab) bootstrap.Tab.getOrCreateInstance(loginTabEl).show();
        showBanner("#authAlert", "info", "Đã điền tài khoản Demo USER. Bấm Login để trải nghiệm!");
    });

    $("#fillDemoAdmin").click(function () {
        $("#email").val("admin@hcmute.edu.vn");
        $("#password").val("Admin@123");
        const loginTabEl = document.getElementById("login-tab");
        if (loginTabEl && window.bootstrap && bootstrap.Tab) bootstrap.Tab.getOrCreateInstance(loginTabEl).show();
        showBanner("#authAlert", "info", "Đã điền tài khoản Demo ADMIN. Bấm Login để mở toàn quyền Admin Console!");
    });

    // Login submit
    $("#Login").click(function () {
        const email = $("#email").val();
        const password = $("#password").val();
        $.ajax({
            type: "POST",
            url: "/auth/login",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ email: email, password: password }),
            success: function (data) {
                localStorage.setItem("token", data.token);
                localStorage.setItem("refreshToken", data.refreshToken);
                window.location.href = "/user/profile";
            },
            error: function (xhr) {
                showBanner("#authAlert", "danger", extractApiError(xhr, "Đăng nhập thất bại!"));
            }
        });
    });

    // Sign Up submit
    $("#RegisterBtn").click(function () {
        const fullName = $("#regFullName").val();
        const email = $("#regEmail").val();
        const password = $("#regPassword").val();
        $.ajax({
            type: "POST",
            url: "/auth/signup",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ fullName: fullName, email: email, password: password }),
            success: function (data) {
                showBanner("#authAlert", "success", "Đăng ký thành công cho " + data.email + "! Hãy đăng nhập.");
                $("#email").val(data.email);
                const loginTabEl = document.getElementById("login-tab");
                if (loginTabEl && window.bootstrap && bootstrap.Tab) {
                    bootstrap.Tab.getOrCreateInstance(loginTabEl).show();
                }
            },
            error: function (xhr) {
                showBanner("#authAlert", "danger", extractApiError(xhr, "Đăng ký thất bại!"));
            }
        });
    });

    if (isProfilePage) {
        if (!localStorage.getItem("token")) {
            window.location.href = "/login";
            return;
        }
        renderTokenInspector();
        loadProfile();
        loadUserTokens();
        loadAuditLogs();
    }

    // Sidebar section switching
    $(".sidebar .nav-btn").click(function () {
        $(".sidebar .nav-btn").removeClass("active");
        $(this).addClass("active");
        const target = $(this).data("section");
        $(".console-section").addClass("d-none");
        $("#" + target).removeClass("d-none");

        const titles = {
            "section-overview": "Tổng quan Phiên & Quản lý Token",
            "section-tokens": "Kho Lưu trữ Access & Refresh Token (Database)",
            "section-lab": "Nimbus JWT Inspector & Kiểm thử Chữ ký",
            "section-audit": "Nhật ký Bảo mật & Hoạt động Xác thực",
            "section-admin": "Quản trị Hệ thống & Phân quyền RBAC"
        };
        $("#topbarTitle").text(titles[target] || "NimbusAuth Console");

        if (target === "section-tokens") loadUserTokens();
        if (target === "section-audit") loadAuditLogs();
        if (target === "section-admin") loadAdminOverview();
    });

    // Copy buttons
    $(document).on("click", ".copy-btn", function () {
        const val = $($(this).data("copy")).val();
        if (val && navigator.clipboard) {
            navigator.clipboard.writeText(val);
            showBanner("#feedback", "info", "Đã sao chép token vào clipboard.");
        }
    });

    // Token table filters
    $(".token-filter").click(function () {
        $(".token-filter").removeClass("active");
        $(this).addClass("active");
        currentFilter = $(this).data("filter");
        renderTokenTables();
    });

    // Refresh Token handler
    $("#RefreshTokenBtn").click(function () {
        const refreshToken = localStorage.getItem("refreshToken");
        if (!refreshToken) {
            showBanner("#feedback", "warning", "Không tìm thấy Refresh Token trong localStorage.");
            return;
        }
        $.ajax({
            type: "POST",
            url: "/auth/refresh",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ refreshToken: refreshToken }),
            success: function (data) {
                localStorage.setItem("token", data.token);
                localStorage.setItem("refreshToken", data.refreshToken);
                renderTokenInspector();
                loadProfile();
                loadUserTokens();
                loadAuditLogs();
                showBanner("#feedback", "success", "Đã làm mới Access Token & xoay vòng Refresh Token thành công!");
                setApiOutput("POST /auth/refresh (200 OK)", data);
            },
            error: function (xhr) {
                const msg = extractApiError(xhr, "Refresh thất bại");
                showBanner("#feedback", "danger", "Refresh thất bại: " + msg);
                setApiOutput("POST /auth/refresh (" + xhr.status + ")", xhr.responseJSON || msg);
            }
        });
    });

    $("#TestMeBtn").click(function () {
        loadProfile();
    });

    $("#TestAllUsersBtn").click(function () {
        $.ajax({
            type: "GET",
            url: "/users/",
            dataType: "json",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                setApiOutput("GET /users/ (200 OK)", data);
            },
            error: function (xhr) {
                setApiOutput("GET /users/ (" + xhr.status + ")", xhr.responseJSON || xhr.responseText);
            }
        });
    });

    $("#RevokeCurrentBtn").click(function () {
        $.ajax({
            type: "POST",
            url: "/auth/revoke",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ reason: "Revoked current token from UI" }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                const jtiText = $("#currentJtiLabel").text().replace("jti: ", "").trim();
                (cachedTokenData.accessTokens || []).forEach(function (t) {
                    if (t.jti === jtiText) {
                        t.revoked = true;
                        t.active = false;
                        t.revokeReason = "Revoked current token from UI";
                    }
                });
                renderTokenTables();
                showBanner("#feedback", "warning", data.message + " — Hãy thử bấm 'GET /users/me' hoặc vào JWT Lab để kiểm tra!");
                setApiOutput("POST /auth/revoke (200 OK)", data);
            },
            error: function (xhr) {
                setApiOutput("POST /auth/revoke (" + xhr.status + ")", xhr.responseJSON || xhr.responseText);
            }
        });
    });

    $("#RevokeAllBtn").click(function () {
        $.ajax({
            type: "POST",
            url: "/auth/revoke-all",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ reason: "Revoked all user tokens from UI" }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                (cachedTokenData.accessTokens || []).forEach(t => { if (t.active) { t.revoked = true; t.active = false; } });
                (cachedTokenData.refreshTokens || []).forEach(rt => { if (rt.active) { rt.revoked = true; rt.active = false; } });
                renderTokenTables();
                showBanner("#feedback", "warning", data.message + " (Đã thu hồi " + data.affectedTokens + " token).");
                setApiOutput("POST /auth/revoke-all (200 OK)", data);
            },
            error: function (xhr) {
                setApiOutput("POST /auth/revoke-all (" + xhr.status + ")", xhr.responseJSON || xhr.responseText);
            }
        });
    });

    $(document).on("click", ".revoke-jti-btn", function () {
        const jti = $(this).data("jti");
        $.ajax({
            type: "POST",
            url: "/auth/revoke",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ jti: jti, reason: "Revoked by JTI from table" }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                showBanner("#feedback", "info", "Đã thu hồi Access Token JTI=" + jti);
                setApiOutput("POST /auth/revoke (jti=" + jti + ")", data);
                loadUserTokens();
            },
            error: function (xhr) {
                setApiOutput("POST /auth/revoke (" + xhr.status + ")", xhr.responseJSON || xhr.responseText);
            }
        });
    });

    $(document).on("click", ".revoke-rt-btn", function () {
        const rt = $(this).data("rt");
        $.ajax({
            type: "POST",
            url: "/auth/revoke",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ refreshToken: rt, reason: "Revoked refresh token from table" }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                showBanner("#feedback", "info", "Đã thu hồi Refresh Token thành công.");
                setApiOutput("POST /auth/revoke (refreshToken)", data);
                loadUserTokens();
            },
            error: function (xhr) {
                setApiOutput("POST /auth/revoke (" + xhr.status + ")", xhr.responseJSON || xhr.responseText);
            }
        });
    });

    $("#ReloadTokensBtn").click(loadUserTokens);
    $("#ReloadAuditBtn").click(loadAuditLogs);
    $("#AdminLoadBtn").click(loadAdminOverview);

    // JWT Lab handlers
    $("#LabLoadCurrentBtn").click(function () {
        $("#labJwtInput").val(localStorage.getItem("token") || "");
    });

    $("#LabTamperBtn").click(function () {
        const val = ($("#labJwtInput").val() || "").trim();
        const parts = val.split(".");
        if (parts.length !== 3) return;
        try {
            const payloadObj = JSON.parse(decodeJwtPart(parts[1]));
            payloadObj.role = payloadObj.role === "ADMIN" ? "SUPER_ADMIN_FAKE" : "ADMIN";
            payloadObj.tampered = true;
            const jsonBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
            let binary = "";
            jsonBytes.forEach(b => { binary += String.fromCharCode(b); });
            const tamperedPayloadB64 = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
            parts[1] = tamperedPayloadB64;
            $("#labJwtInput").val(parts.join("."));
        } catch (e) {
            const mid = parts[1];
            const lastChar = mid.slice(-1);
            parts[1] = mid.slice(0, -1) + (lastChar === "A" ? "B" : "A");
            $("#labJwtInput").val(parts.join("."));
        }
    });

    function setCheckTile(selector, ok, label) {
        const el = $(selector);
        el.removeClass("border-success border-danger bg-success-subtle bg-danger-subtle text-success text-danger");
        if (ok) {
            el.addClass("border-success bg-success-subtle text-success").html('<i class="bi bi-check-circle-fill me-1"></i>' + label + ': PASS');
        } else {
            el.addClass("border-danger bg-danger-subtle text-danger").html('<i class="bi bi-x-circle-fill me-1"></i>' + label + ': FAIL');
        }
    }

    $("#LabVerifyBtn").click(function () {
        const token = ($("#labJwtInput").val() || "").trim();
        $.ajax({
            type: "POST",
            url: "/auth/verify-inspect",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ token: token }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (res) {
                $("#labResultPanel").removeClass("d-none");
                showBanner("#labStatusBanner", res.overallValid ? "success" : "danger", res.statusMessage);
                setCheckTile("#checkStructure", res.structureValid, "Cấu trúc");
                setCheckTile("#checkSignature", res.signatureValid, "Chữ ký Nimbus");
                setCheckTile("#checkExpiry", res.notExpired, "Hạn dùng");
                setCheckTile("#checkDatabase", res.activeInDatabase, "Active DB");
                $("#labDecodedOutput").text(JSON.stringify({ header: res.header, claims: res.claims }, null, 2));
            },
            error: function (xhr) {
                $("#labResultPanel").removeClass("d-none");
                showBanner("#labStatusBanner", "danger", "Không thể gọi /auth/verify-inspect: " + extractApiError(xhr));
            }
        });
    });

    // Profile Update & Change Password
    $(".avatar-option").click(function () {
        $(".avatar-option").removeClass("selected");
        $(this).addClass("selected");
        $("#editAvatarPath").val($(this).data("avatar"));
    });

    $("#SaveProfileBtn").click(function () {
        $.ajax({
            type: "PUT",
            url: "/users/me",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({
                fullName: $("#editFullName").val(),
                images: $("#editAvatarPath").val()
            }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                bootstrap.Modal.getInstance(document.getElementById("editProfileModal")).hide();
                loadProfile();
                loadAuditLogs();
                showBanner("#feedback", "success", "Đã cập nhật hồ sơ thành công!");
            },
            error: function (xhr) {
                showBanner("#feedback", "danger", extractApiError(xhr, "Cập nhật thất bại"));
            }
        });
    });

    $("#SavePasswordBtn").click(function () {
        $.ajax({
            type: "POST",
            url: "/users/change-password",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({
                currentPassword: $("#currentPwdInput").val(),
                newPassword: $("#newPwdInput").val()
            }),
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (data) {
                localStorage.clear();
                window.location.href = "/login";
            },
            error: function (xhr) {
                showBanner("#pwdAlert", "danger", extractApiError(xhr, "Đổi mật khẩu thất bại"));
            }
        });
    });

    // Admin actions
    $(document).on("click", ".toggle-lock-btn", function () {
        const userId = $(this).data("id");
        $.ajax({
            type: "POST",
            url: "/api/admin/users/" + userId + "/toggle-lock",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (user) {
                showBanner("#adminAlert", "success",
                    (user.accountNonLocked ? "Đã mở khóa " : "Đã khóa ") + user.email);
                loadAdminOverview();
            },
            error: function (xhr) {
                showBanner("#adminAlert", "danger", extractApiError(xhr));
            }
        });
    });

    $(document).on("click", ".admin-force-revoke-btn", function () {
        const jti = $(this).data("jti");
        $.ajax({
            type: "POST",
            url: "/api/admin/tokens/" + jti + "/revoke",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (res) {
                showBanner("#adminAlert", "info", res.message);
                loadAdminOverview();
            },
            error: function (xhr) {
                showBanner("#adminAlert", "danger", extractApiError(xhr));
            }
        });
    });

    $("#AdminCleanupBtn").click(function () {
        $.ajax({
            type: "POST",
            url: "/api/admin/tokens/cleanup",
            beforeSend: function (xhr) {
                xhr.setRequestHeader("Authorization", "Bearer " + localStorage.getItem("token"));
            },
            success: function (res) {
                showBanner("#adminAlert", "success", res.message + " (" + res.affectedTokens + " bản ghi).");
                loadAdminOverview();
            },
            error: function (xhr) {
                showBanner("#adminAlert", "warning", extractApiError(xhr, "Chỉ ADMIN mới có quyền dọn dẹp token."));
            }
        });
    });

    // Logout handler
    $("#Logout").click(function () {
        const accessToken = localStorage.getItem("token");
        const refreshToken = localStorage.getItem("refreshToken");
        if (accessToken) {
            $.ajax({
                type: "POST",
                url: "/auth/logout",
                contentType: "application/json; charset=utf-8",
                data: JSON.stringify({ refreshToken: refreshToken || "" }),
                beforeSend: function (xhr) {
                    xhr.setRequestHeader("Authorization", "Bearer " + accessToken);
                },
                complete: function () {
                    localStorage.clear();
                    window.location.href = "/login";
                }
            });
        } else {
            localStorage.clear();
            window.location.href = "/login";
        }
    });
});
