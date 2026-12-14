package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class RegisterUserModel {
    private String email;

    private String password;

    private String fullName;

    /** Tùy chọn: đường dẫn ảnh đại diện. Mặc định /images/avatar-default.png */
    private String images;
}
