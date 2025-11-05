package com.ecommerce.gateway.config;

import com.ecommerce.gateway.filters.JwtAuthenticationFilter;
import jakarta.ws.rs.HttpMethod;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {
    @Bean
    public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
        http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .authorizeExchange(exchange -> exchange
                        .pathMatchers("/api/auth/**", "/api/auth/**").permitAll()
                        .pathMatchers(HttpMethod.GET, "/users", "/api/categories", "/api/products").permitAll()
                        .pathMatchers(HttpMethod.GET, "/users/{id}", "/api/categories/{id}", "/api/products/{id}").hasAnyRole("ADMIN","USER")
                        .pathMatchers(HttpMethod.POST, "/users", "/api/categories", "/api/products").hasRole("ADMIN")
                        .anyExchange().authenticated()
                );
        return http.build();
    }
}
