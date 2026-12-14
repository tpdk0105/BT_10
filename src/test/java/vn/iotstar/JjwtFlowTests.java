package vn.iotstar;

import org.springframework.boot.test.context.SpringBootTest;

/** Bài 1: JWT bằng thư viện jjwt (theo bài giảng). */
@SpringBootTest(properties = {
        "security.jwt.provider=jjwt",
        "spring.datasource.url=jdbc:h2:mem:jwt_jjwt;DB_CLOSE_DELAY=-1"
})
class JjwtFlowTests extends AbstractJwtFlowTests {

    @Override
    protected String expectedImplementation() {
        return "JjwtServiceImpl";
    }
}
