$(document).ready(function () {
    const isProfilePage = window.location.pathname.indexOf('/user/profile') !== -1;

    function showFeedback(message, type) {
        const box = $('#feedback').length ? $('#feedback') : $('#authAlert');
        if (!box.length) return;
        box.html('<div class="alert alert-' + type + ' py-2 small mb-2">' + message + '</div>');
    }

    function loadTokens() {
        if (!localStorage.token) return;
        $.ajax({
            type: 'GET',
            url: '/auth/tokens',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function (tokens) {
                const tbody = $('#tokenTableBody');
                if (!tokens || tokens.length === 0) {
                    tbody.html('<tr><td colspan="6" class="text-center text-muted">Không có phiên hoạt động.</td></tr>');
                    return;
                }
                let rows = '';
                tokens.forEach(function (t) {
                    const badge = t.current
                        ? '<span class="badge bg-success">Phiên hiện tại</span>'
                        : '<span class="badge bg-secondary">Đang hoạt động</span>';
                    rows += '<tr>'
                        + '<td>' + t.id + '</td>'
                        + '<td><code>' + t.tokenPreview + '</code></td>'
                        + '<td>' + new Date(t.createdAt).toLocaleString() + '</td>'
                        + '<td>' + new Date(t.expiresAt).toLocaleString() + '</td>'
                        + '<td>' + badge + '</td>'
                        + '<td><button class="btn btn-sm btn-outline-danger revoke-btn" data-id="' + t.id + '">Thu hồi</button></td>'
                        + '</tr>';
                });
                tbody.html(rows);
            }
        });
    }

    if (isProfilePage) {
        if (!localStorage.token) {
            window.location.href = '/login';
            return;
        }
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function (data) {
                sessionStorage.removeItem('triedRefresh');
                $('#profile').text(data.fullName);
                $('#emailInfo').text(data.email);
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
                loadTokens();
            },
            error: function (e) {
                // access token hết hạn -> tự dùng refresh token lấy token mới (1 lần) rồi tải lại trang
                if (e.status === 401 && localStorage.refreshToken && !sessionStorage.triedRefresh) {
                    sessionStorage.triedRefresh = '1';
                    $.ajax({
                        type: 'POST',
                        url: '/auth/refresh',
                        dataType: 'json',
                        contentType: 'application/json; charset=utf-8',
                        data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
                        success: function (d) {
                            localStorage.token = d.token;
                            localStorage.refreshToken = d.refreshToken;
                            window.location.reload();
                        },
                        error: function () {
                            localStorage.clear();
                            window.location.href = '/login';
                        }
                    });
                    return;
                }
                sessionStorage.removeItem('triedRefresh');
                localStorage.clear();
                showFeedback('Phiên đăng nhập không hợp lệ hoặc đã bị thu hồi: ' + (e.responseText || e.status), 'danger');
                setTimeout(function () {
                    window.location.href = '/login';
                }, 1200);
            }
        });
    }

    // Đăng nhập
    $('#Login').click(function () {
        const email = $('#email').val();
        const password = $('#password').val();
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ email: email, password: password }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken || '';
                window.location.href = '/user/profile';
            },
            error: function (e) {
                showFeedback('Đăng nhập thất bại! Kiểm tra lại email hoặc mật khẩu.', 'danger');
            }
        });
    });

    // Đăng ký
    $('#Signup').click(function () {
        const payload = {
            fullName: $('#regFullName').val(),
            email: $('#regEmail').val(),
            password: $('#regPassword').val()
        };
        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify(payload),
            success: function (data) {
                $('#email').val(data.email);
                showFeedback('Đăng ký thành công cho ' + data.email + '. Hãy đăng nhập!', 'success');
            },
            error: function (e) {
                showFeedback('Đăng ký thất bại: ' + (e.responseJSON?.detail || e.responseText), 'danger');
            }
        });
    });

    // Refresh token
    $('#Refresh').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/refresh',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                showFeedback('Đã làm mới Access Token & xoay vòng Refresh Token thành công!', 'success');
                loadTokens();
            },
            error: function (e) {
                showFeedback('Refresh thất bại: ' + (e.responseJSON?.detail || e.responseText), 'danger');
            }
        });
    });

    // Thu hồi 1 phiên theo id
    $(document).on('click', '.revoke-btn', function () {
        const id = $(this).data('id');
        $.ajax({
            type: 'DELETE',
            url: '/auth/tokens/' + id,
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function (res) {
                showFeedback(res.message, 'warning');
                loadTokens();
            },
            error: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    // Thu hồi tất cả phiên
    $('#RevokeAll').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/revoke-all',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    // Xem danh sách users
    $('#LoadUsers').click(function () {
        $.ajax({
            type: 'GET',
            url: '/users/',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
            },
            success: function (users) {
                $('#usersBox').removeClass('d-none');
                $('#usersJson').text(JSON.stringify(users, null, 2));
            },
            error: function (e) {
                showFeedback('Không thể tải danh sách users: ' + (e.responseJSON?.detail || e.status), 'danger');
            }
        });
    });

    // Đăng xuất
    $('#Logout').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken || '' }),
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });
});
