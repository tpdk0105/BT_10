package vn.iotstar;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class JwtSpringboot4Application {

    public static void main(String[] args) {
        SpringApplication.run(JwtSpringboot4Application.class, args);
    }
}
