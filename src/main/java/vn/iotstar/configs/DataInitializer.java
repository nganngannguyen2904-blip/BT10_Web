package vn.iotstar.configs;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import vn.iotstar.entity.User;
import vn.iotstar.repository.UserRepository;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner seedDefaultAccounts(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            if (!userRepository.existsByEmail("admin@hcmute.edu.vn")) {
                userRepository.save(User.builder()
                        .fullName("Quản trị viên Hệ thống")
                        .email("admin@hcmute.edu.vn")
                        .password(passwordEncoder.encode("Admin@123"))
                        .images("/images/avatar-admin.svg")
                        .role("ADMIN")
                        .accountNonLocked(true)
                        .enabled(true)
                        .build());
            }

            if (!userRepository.existsByEmail("user@hcmute.edu.vn")) {
                userRepository.save(User.builder()
                        .fullName("Sinh viên Demo")
                        .email("user@hcmute.edu.vn")
                        .password(passwordEncoder.encode("User@123"))
                        .images("/images/avatar-dev.svg")
                        .role("USER")
                        .accountNonLocked(true)
                        .enabled(true)
                        .build());
            }
        };
    }
}
