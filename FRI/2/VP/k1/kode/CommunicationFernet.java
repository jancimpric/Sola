package fri.vp;

import fri.isp.Agent;
import fri.isp.Environment;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Pogovor med agentoma Ana in Bor: Fernet
 * <p>
 * Java nima vgrajenega Fernet, zato ga implementiramo po specifikaciji
 * (https://github.com/fernet/spec), enako kot v Pythonovi knjižnici cryptography:
 * <pre>
 *   ključ   = Base64url( signingKey (16 B) || encryptionKey (16 B) )
 *   žeton   = Base64url( 0x80 || čas (8 B, big-endian) || IV (16 B) || tajnopis || HMAC (32 B) )
 *   tajnopis = AES-128-CBC s PKCS7 dopolnjevanjem
 *   HMAC    = HmacSHA256(signingKey, 0x80 || čas || IV || tajnopis)
 * </pre>
 * Ključ izpeljemo iz skupnega gesla (niz v main) s PBKDF2WithHmacSHA256 (32 B).
 * Žetoni so združljivi s Pythonovim cryptography.fernet.Fernet.
 */
public class CommunicationFernet {

    static final int ITERACIJE = 100_000;   // število iteracij PBKDF2
    static final byte VERZIJA = (byte) 0x80;

    /** PBKDF2-HMAC-SHA256 -> 32 B -> Base64url, kot zahteva Fernet. */
    static byte[] genKey(String geslo, byte[] sol) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        final byte[] k = pbkdf.generateSecret(new PBEKeySpec(geslo.toCharArray(), sol, ITERACIJE, 256)).getEncoded();
        return Base64.getUrlEncoder().encode(k);
    }

    /** Fernet šifriranje: AES-128-CBC, nato HMAC-SHA256 (šifriraj, nato overi). */
    static byte[] encrypt(byte[] key, byte[] pt) throws Exception {
        final byte[] k = Base64.getUrlDecoder().decode(key);
        final byte[] signingKey = Arrays.copyOfRange(k, 0, 16);       // prvih 16 B za HMAC
        final byte[] encryptionKey = Arrays.copyOfRange(k, 16, 32);   // drugih 16 B za AES

        final byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);                             // naključen IV za CBC

        final Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding"); // PKCS5 v Javi = PKCS7 za AES
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encryptionKey, "AES"), new IvParameterSpec(iv));
        final byte[] ct = aes.doFinal(pt);

        // glava || tajnopis: verzija (1 B) || čas (8 B) || IV (16 B) || tajnopis
        final ByteBuffer buf = ByteBuffer.allocate(1 + 8 + 16 + ct.length + 32);
        buf.put(VERZIJA).putLong(System.currentTimeMillis() / 1000).put(iv).put(ct);

        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
        mac.update(buf.array(), 0, buf.position());                   // HMAC nad vsem pred značko
        buf.put(mac.doFinal());

        return Base64.getUrlEncoder().encode(buf.array());
    }

    /** Fernet dešifriranje: najprej preveri HMAC v konstantnem času, nato dešifriraj. */
    static byte[] decrypt(byte[] key, byte[] token) throws Exception {
        final byte[] k = Base64.getUrlDecoder().decode(key);
        final byte[] signingKey = Arrays.copyOfRange(k, 0, 16);
        final byte[] encryptionKey = Arrays.copyOfRange(k, 16, 32);

        final byte[] t = Base64.getUrlDecoder().decode(token);
        if (t.length < 1 + 8 + 16 + 16 + 32 || t[0] != VERZIJA)
            throw new SecurityException("Neveljaven žeton");

        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
        mac.update(t, 0, t.length - 32);
        final byte[] tag = Arrays.copyOfRange(t, t.length - 32, t.length);
        if (!MessageDigest.isEqual(tag, mac.doFinal()))               // primerjava v konstantnem času
            throw new SecurityException("Neveljaven žeton (napačna značka)");

        final byte[] iv = Arrays.copyOfRange(t, 9, 25);
        final Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encryptionKey, "AES"), new IvParameterSpec(iv));
        return aes.doFinal(t, 25, t.length - 25 - 32);
    }

    public static void main(String[] args) throws Exception {
        // Simulacijsko okolje, v katerem bivajo agenti
        final Environment env = new Environment();

        // Mesto za deklaracijo globalnih spremenljivk
        final String geslo = "hunter2";                 // skupno geslo Ane in Bora
        final byte[] sol = new byte[16];                // javna naključna sol
        new SecureRandom().nextBytes(sol);

        env.add(new Agent("ana") {
            @Override
            public void task() throws Exception {
                final byte[] kljuc = genKey(geslo, sol);   // Ana izpelje Fernet ključ

                final String[] sporocila = {"Živjo Bor, a greva jutri na kavo?", "Ob desetih pred faksom.", "Se vidiva!", "Pošlji mi 100 €."};
                for (int i = 0; i < sporocila.length; i++) {
                    final byte[] zeton = encrypt(kljuc, sporocila[i].getBytes(StandardCharsets.UTF_8));

                    if (i == sporocila.length - 1) {
                        // simuliramo napadalca: obrne en bit prvega bajta tajnopisa (za verzijo, časom in IV)
                        final byte[] surovo = Base64.getUrlDecoder().decode(zeton);
                        surovo[25] ^= 1;
                        send("bor", Base64.getUrlEncoder().encode(surovo));
                        print("(napadalec je spremenil en bit tajnopisa)");
                    } else {
                        send("bor", zeton);
                    }
                    print("Poslala sem: '%s'  žeton: %s", sporocila[i], new String(zeton, StandardCharsets.US_ASCII));

                    print("Bor odgovarja: '%s'", new String(decrypt(kljuc, receive("bor")), StandardCharsets.UTF_8));
                }
            }
        });

        env.add(new Agent("bor") {
            @Override
            public void task() throws Exception {
                final byte[] kljuc = genKey(geslo, sol);   // Bor izpelje isti ključ

                for (int i = 0; i < 4; i++) {
                    final byte[] zeton = receive("ana");
                    String odgovor;
                    try {
                        final String besedilo = new String(decrypt(kljuc, zeton), StandardCharsets.UTF_8);
                        print("Sporočilo se glasi: '%s'", besedilo);
                        odgovor = "Prejel sem " + besedilo.length() + " znakov, velja!";
                    } catch (SecurityException e) {
                        print("Žeton ni veljaven, sporočilo zavržem.");
                        odgovor = "Tvoje sporočilo je bilo spremenjeno!";
                    }
                    send("ana", encrypt(kljuc, odgovor.getBytes(StandardCharsets.UTF_8)));
                }
            }
        });

        // Povežemo Ano in Bora
        env.connect("ana", "bor");
        // zaženemo simulacijsko okolje
        env.start();
    }
}
