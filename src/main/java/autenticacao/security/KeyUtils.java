package autenticacao.security;

import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class KeyUtils {

    private final ResourceLoader resourceLoader;

    public KeyUtils(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    public PrivateKey loadPrivateKey(String location) throws IOException {
        byte[] keyBytes = readPem(location, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
        try {
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePrivate(spec);
        } catch (Exception e) {
            throw new IOException("Falha ao carregar chave privada RSA", e);
        }
    }

    public PublicKey loadPublicKey(String location) throws IOException {
        byte[] keyBytes = readPem(location, "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----");
        try {
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(spec);
        } catch (Exception e) {
            throw new IOException("Falha ao carregar chave pública RSA", e);
        }
    }

    public String readResourceAsString(String location) throws IOException {
        Resource resource = resourceLoader.getResource(location);
        try (InputStream is = resource.getInputStream()) {
            return new String(is.readAllBytes());
        }
    }

    private byte[] readPem(String location, String beginMarker, String endMarker) throws IOException {
        Resource resource = resourceLoader.getResource(location);
        try (InputStream is = resource.getInputStream();
             BufferedReader reader = new BufferedReader(new InputStreamReader(is))) {
            StringBuilder sb = new StringBuilder();
            boolean inKey = false;
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.contains(beginMarker)) {
                    inKey = true;
                    continue;
                } else if (line.contains(endMarker)) {
                    break;
                } else if (inKey) {
                    sb.append(line.trim());
                }
            }
            return Base64.getDecoder().decode(sb.toString());
        }
    }
}