package autenticacao.model.enums;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Locale;

public enum Role {
    ADMIN,
    PADARIA,
    RESTAURANTE,
    CLIENTE,
    ENTREGADOR;

    public String asAuthority() {
        return "ROLE_" + name();
    }

    public GrantedAuthority toGrantedAuthority() {
        return new SimpleGrantedAuthority(asAuthority());
    }

    public static Role fromString(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Role inválida: valor vazio ou nulo");
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        try {
            return Role.valueOf(normalized);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Role inválida: '" + value + "'");
        }
    }
}