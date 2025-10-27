package autenticacao.model.enums;

import java.util.Locale;

public enum Modulo {  // <-- mudou aqui
    PEDIDOS,
    PRODUTOS,
    USUARIOS,
    RELATORIOS;

    public static Modulo fromString(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Módulo inválido: valor vazio ou nulo");
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        try {
            return Modulo.valueOf(normalized);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Módulo inválido: '" + value + "'");
        }
    }
}
