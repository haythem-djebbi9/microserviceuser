package org.example.microserviceuser.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/**").permitAll()
                        .requestMatchers("/auth/**").permitAll() // nrak7ou faha fel api bech yetsayeb
                        .requestMatchers("/api/users/**").permitAll() // nrak7ou baha fel field
                        .anyRequest().permitAll()
                );

        // NA7iwha 5ater blouquat l 5edma
        // http.oauth2ResourceServer(oauth2 -> oauth2.jwt());

        return http.build();
    }
}