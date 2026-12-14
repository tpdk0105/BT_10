package vn.iotstar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.jayway.jsonpath.JsonPath;

import vn.iotstar.services.JwtService;

/** Bộ test dùng chung cho cả 2 thư viện JWT (jjwt và Nimbus). */
abstract class AbstractJwtFlowTests {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private UserDetailsService userDetailsService;

    private MockMvc mockMvc;

    /** Tên class cài đặt JwtService mong đợi (JjwtServiceImpl / NimbusJwtServiceImpl). */
    protected abstract String expectedImplementation();

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    private record Tokens(String access, String refresh) {
    }

    private String uniqueEmail() {
        return "u" + UUID.randomUUID().toString().substring(0, 8) + "@hcmute.edu.vn";
    }

    private void signup(String email) throws Exception {
        mockMvc.perform(post("/auth/signup").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"123456\",\"fullName\":\"Nguyễn Hữu Trung\"}"))
                .andExpect(status().isOk());
    }

    private Tokens login(String email) throws Exception {
        String body = mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"123456\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return new Tokens(JsonPath.read(body, "$.token"), JsonPath.read(body, "$.refreshToken"));
    }

    private Tokens newUserWithLogin() throws Exception {
        String email = uniqueEmail();
        signup(email);
        return login(email);
    }

    private String bearer(String token) {
        return "Bearer " + token;
    }

    private void assertUnauthorizedMe(String accessToken) throws Exception {
        mockMvc.perform(get("/users/me").header("Authorization", bearer(accessToken)))
                .andExpect(status().isUnauthorized());
    }

    private void assertRefreshRejected(String refreshToken) throws Exception {
        mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void usesExpectedJwtLibrary() {
        assertThat(jwtService.getClass().getSimpleName()).isEqualTo(expectedImplementation());
    }

    @Test
    void signupHidesPasswordAndRejectsDuplicateEmail() throws Exception {
        String email = uniqueEmail();
        mockMvc.perform(post("/auth/signup").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"123456\",\"fullName\":\"Nguyễn Hữu Trung\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.fullName").value("Nguyễn Hữu Trung"))
                .andExpect(jsonPath("$.password").doesNotExist());

        mockMvc.perform(post("/auth/signup").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"123456\",\"fullName\":\"Trùng\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void loginReturnsJwtAndRefreshToken() throws Exception {
        String email = uniqueEmail();
        signup(email);
        mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"123456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.expiresIn").value(3600000));

        Tokens tokens = login(email);
        assertThat(tokens.access().split("\\.")).hasSize(3);

        mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"sai-mat-khau\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void protectedEndpointsRequireValidToken() throws Exception {
        Tokens tokens = newUserWithLogin();

        mockMvc.perform(get("/users/me")).andExpect(status().isUnauthorized());

        mockMvc.perform(get("/users/me").header("Authorization", bearer(tokens.access())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").isNotEmpty())
                .andExpect(jsonPath("$.password").doesNotExist());

        mockMvc.perform(get("/users/").header("Authorization", bearer(tokens.access())))
                .andExpect(status().isOk());

        assertUnauthorizedMe("dfdfdfdfd");

        // sửa chữ ký -> token giả mạo
        String[] parts = tokens.access().split("\\.");
        String sig = parts[2];
        String forged = parts[0] + "." + parts[1] + "." + (sig.charAt(0) == 'A' ? 'B' : 'A') + sig.substring(1);
        assertUnauthorizedMe(forged);
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        String email = uniqueEmail();
        signup(email);
        String expired;
        ReflectionTestUtils.setField(jwtService, "jwtExpiration", -5000L);
        try {
            expired = jwtService.generateToken(userDetailsService.loadUserByUsername(email));
        } finally {
            ReflectionTestUtils.setField(jwtService, "jwtExpiration", 3600000L);
        }
        mockMvc.perform(get("/users/me").header("Authorization", bearer(expired)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT token has expired"));
    }

    @Test
    void refreshRotatesTokensAndRevokesOldOnes() throws Exception {
        Tokens first = newUserWithLogin();

        String body = mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + first.refresh() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        Tokens second = new Tokens(JsonPath.read(body, "$.token"), JsonPath.read(body, "$.refreshToken"));

        assertThat(second.access()).isNotEqualTo(first.access());
        assertThat(second.refresh()).isNotEqualTo(first.refresh());

        mockMvc.perform(get("/users/me").header("Authorization", bearer(second.access())))
                .andExpect(status().isOk());
        // access token cũ và refresh token cũ đều bị thu hồi
        assertUnauthorizedMe(first.access());
        assertRefreshRejected(first.refresh());
        // refresh token mới dùng được
        mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + second.refresh() + "\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void logoutRevokesAccessAndRefreshToken() throws Exception {
        Tokens tokens = newUserWithLogin();

        mockMvc.perform(post("/auth/logout").header("Authorization", bearer(tokens.access()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + tokens.refresh() + "\"}"))
                .andExpect(status().isOk());

        assertUnauthorizedMe(tokens.access());
        assertRefreshRejected(tokens.refresh());
    }

    @Test
    void logoutRequiresAuthentication() throws Exception {
        mockMvc.perform(post("/auth/logout").header("Authorization", "Bearer abc"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void revokeAllInvalidatesEverySession() throws Exception {
        String email = uniqueEmail();
        signup(email);
        Tokens a = login(email);
        Tokens b = login(email);

        mockMvc.perform(get("/auth/tokens").header("Authorization", bearer(a.access())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        mockMvc.perform(post("/auth/revoke-all").header("Authorization", bearer(a.access())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revokedCount").value(2));

        assertUnauthorizedMe(a.access());
        assertUnauthorizedMe(b.access());
        assertRefreshRejected(a.refresh());
        assertRefreshRejected(b.refresh());
    }

    @Test
    void revokeOneSessionByIdKeepsOthersAlive() throws Exception {
        String email = uniqueEmail();
        signup(email);
        Tokens a = login(email);
        Tokens b = login(email);

        String list = mockMvc.perform(get("/auth/tokens").header("Authorization", bearer(a.access())))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        List<Integer> otherIds = JsonPath.read(list, "$[?(@.current==false)].id");
        assertThat(otherIds).hasSize(1);

        mockMvc.perform(delete("/auth/tokens/" + otherIds.get(0)).header("Authorization", bearer(a.access())))
                .andExpect(status().isOk());

        assertUnauthorizedMe(b.access());
        assertRefreshRejected(b.refresh());
        mockMvc.perform(get("/users/me").header("Authorization", bearer(a.access())))
                .andExpect(status().isOk());
    }

    @Test
    void cannotRevokeAnotherUsersRefreshToken() throws Exception {
        Tokens owner = newUserWithLogin();
        Tokens attacker = newUserWithLogin();

        mockMvc.perform(post("/auth/revoke").header("Authorization", bearer(attacker.access()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + owner.refresh() + "\"}"))
                .andExpect(status().isForbidden());

        // phiên của chủ sở hữu vẫn hoạt động
        mockMvc.perform(get("/users/me").header("Authorization", bearer(owner.access())))
                .andExpect(status().isOk());
    }

    @Test
    void ajaxPagesAreReachable() throws Exception {
        mockMvc.perform(get("/login")).andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"Login\"")));
        mockMvc.perform(get("/user/profile")).andExpect(status().isOk());
        mockMvc.perform(get("/js/mainjs.js")).andExpect(status().isOk());
    }
}
