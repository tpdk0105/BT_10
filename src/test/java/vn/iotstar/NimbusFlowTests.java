package vn.iotstar;

import org.springframework.boot.test.context.SpringBootTest;

/** Bài 2: JWT bằng thư viện Nimbus JOSE + JWT. */
@SpringBootTest(properties = {
        "security.jwt.provider=nimbus",
        "spring.datasource.url=jdbc:h2:mem:jwt_nimbus;DB_CLOSE_DELAY=-1"
})
class NimbusFlowTests extends AbstractJwtFlowTests {

    @Override
    protected String expectedImplementation() {
        return "NimbusJwtServiceImpl";
    }
}
