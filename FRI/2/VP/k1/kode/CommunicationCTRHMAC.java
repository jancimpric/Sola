package fri.vp;

import fri.isp.Agent;
import fri.isp.Environment;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Pogovor med agentoma Ana in Bor: AES-CTR + HMAC-SHA256 (šifriraj, nato overi)
 * <p>
 * Iz skupnega gesla (niz v main) in javne soli s PBKDF2WithHmacSHA256 izpeljemo
 * 32 bajtov in jih razdelimo na dva LOČENA ključa:
 * encKey (16 B) za AES-128-CTR in macKey (16 B) za HmacSHA256.
 * <p>
 * Pošiljatelj: ct = AES-CTR(encKey, iv, pt), tag = HMAC(macKey, iv || ct).
 * Pošljemo iv, ct in tag. Prejemnik NAJPREJ preveri značko v konstantnem času
 * (MessageDigest.isEqual) in šele nato dešifrira. Brez HMAC bi lahko napadalec
 * z XOR spreminjal tajnopis, ker je CTR gnetljiv.
 */
public class CommunicationCTRHMAC {

    static final int ITERACIJE = 100_000;   // število iteracij PBKDF2

    /** PBKDF2-HMAC-SHA256 izpelje 32 B: [0] = encKey (AES), [1] = macKey (HMAC). */
    static Key[] genKeys(String geslo, byte[] sol) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        final byte[] k = pbkdf.generateSecret(new PBEKeySpec(geslo.toCharArray(), sol, ITERACIJE, 256)).getEncoded();
        return new Key[]{
                new SecretKeySpec(Arrays.copyOfRange(k, 0, 16), "AES"),          // ključ za šifriranje
                new SecretKeySpec(Arrays.copyOfRange(k, 16, 32), "HmacSHA256")   // ključ za HMAC
        };
    }

    /** HMAC-SHA256 nad iv || ct. */
    static byte[] tag(Key macKey, byte[] iv, byte[] ct) throws Exception {
        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        mac.update(iv);                 // značka pokrije tudi IV
        return mac.doFinal(ct);
    }

    /** AES-CTR (en- ali dešifriranje je ista operacija). */
    static byte[] ctr(int mode, Key encKey, byte[] iv, byte[] data) throws Exception {
        final Cipher aes = Cipher.getInstance("AES/CTR/NoPadding");
        aes.init(mode, encKey, new IvParameterSpec(iv));
        return aes.doFinal(data);
    }

    /** Šifriraj, nato overi; pošlji iv, ct in tag. */
    static void posljiSifrirano(Agent a, String komu, Key[] k, String besedilo, boolean napad) throws Exception {
        final byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);                                      // nov IV za vsako sporočilo
        final byte[] ct = ctr(Cipher.ENCRYPT_MODE, k[0], iv, besedilo.getBytes(StandardCharsets.UTF_8));
        final byte[] tag = tag(k[1], iv, ct);                                  // značka nad iv || ct
        if (napad) {
            ct[0] ^= 1;                                                        // simuliramo napadalca
            a.print("(napadalec je spremenil en bit tajnopisa)");
        }
        a.send(komu, iv);
        a.send(komu, ct);
        a.send(komu, tag);
    }

    /** Prejmi iv, ct in tag; najprej preveri značko, nato dešifriraj. Vrne null, če značka ni veljavna. */
    static String prejmiSifrirano(Agent a, String od, Key[] k) throws Exception {
        final byte[] iv = a.receive(od);
        final byte[] ct = a.receive(od);
        final byte[] tag = a.receive(od);
        if (!MessageDigest.isEqual(tag, tag(k[1], iv, ct)))                    // primerjava v konstantnem času
            return null;
        return new String(ctr(Cipher.DECRYPT_MODE, k[0], iv, ct), StandardCharsets.UTF_8);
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
                final Key[] k = genKeys(geslo, sol);    // Ana izpelje oba ključa

                final String[] sporocila = {"Živjo Bor, a greva jutri na kavo?", "Ob desetih pred faksom.", "Se vidiva!", "Pošlji mi 100 €."};
                for (int i = 0; i < sporocila.length; i++) {
                    final boolean napad = i == sporocila.length - 1;   // zadnje sporočilo napadalec spremeni
                    posljiSifrirano(this, "bor", k, sporocila[i], napad);
                    print("Poslala sem: '%s'", sporocila[i]);

                    final String odgovor = prejmiSifrirano(this, "bor", k);
                    print("Bor odgovarja: '%s'", odgovor);
                }
            }
        });

        env.add(new Agent("bor") {
            @Override
            public void task() throws Exception {
                final Key[] k = genKeys(geslo, sol);    // Bor izpelje ista ključa

                for (int i = 0; i < 4; i++) {
                    final String besedilo = prejmiSifrirano(this, "ana", k);
                    final String odgovor;
                    if (besedilo == null) {
                        print("Značka ni veljavna, sporočilo zavržem.");
                        odgovor = "Tvoje sporočilo je bilo spremenjeno!";
                    } else {
                        print("Sporočilo se glasi: '%s'", besedilo);
                        odgovor = "Prejel sem " + besedilo.length() + " znakov, velja!";
                    }
                    posljiSifrirano(this, "ana", k, odgovor, false);
                }
            }
        });

        // Povežemo Ano in Bora
        env.connect("ana", "bor");
        // zaženemo simulacijsko okolje
        env.start();
    }
}
