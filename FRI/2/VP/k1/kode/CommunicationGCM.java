package fri.vp;

import fri.isp.Agent;
import fri.isp.Environment;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Pogovor med agentoma Ana in Bor: AES-GCM (overjena šifra)
 * <p>
 * Ana in Bor si delita skupno geslo (niz v main). Iz gesla in javne soli oba
 * s PBKDF2WithHmacSHA256 izpeljeta isti 16-bajtni ključ za AES-128-GCM.
 * Vsako sporočilo pošljemo kot dva podatka: IV (12 B) in tajnopis || značka (16 B).
 * <p>
 * Ogrodje Agent/Environment je iz knjižnice isp-communication-model (pom.xml vaj).
 */
public class CommunicationGCM {

    static final int ITERACIJE = 100_000;   // število iteracij PBKDF2

    /** PBKDF2-HMAC-SHA256: geslo + sol -> 128-bitni ključ za AES. */
    static Key genKey(String geslo, byte[] sol) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        final byte[] kljuc = pbkdf.generateSecret(new PBEKeySpec(geslo.toCharArray(), sol, ITERACIJE, 128)).getEncoded();
        return new SecretKeySpec(kljuc, "AES");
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
                final Key kljuc = genKey(geslo, sol);   // Ana izpelje ključ iz gesla

                final String[] sporocila = {"Živjo Bor, a greva jutri na kavo?", "Ob desetih pred faksom.", "Se vidiva!"};
                for (int i = 0; i < sporocila.length + 1; i++) {
                    // zadnje sporočilo je ponovitev prvega, ki ga bo "napadalec" spremenil
                    final String besedilo = i < sporocila.length ? sporocila[i] : "Pošlji mi 100 €.";
                    final byte[] pt = besedilo.getBytes(StandardCharsets.UTF_8);

                    final Cipher ana = Cipher.getInstance("AES/GCM/NoPadding");
                    ana.init(Cipher.ENCRYPT_MODE, kljuc);   // pri tem klicu se IV (12 B) samodejno izbere
                    final byte[] ct = ana.doFinal(pt);      // tajnopis || značka
                    final byte[] iv = ana.getIV();          // preberemo IV

                    if (i == sporocila.length) {
                        ct[0] ^= 1;                         // simuliramo napadalca, ki na kanalu obrne en bit
                        print("(napadalec je spremenil en bit tajnopisa)");
                    }

                    send("bor", ct);
                    send("bor", iv);
                    print("Poslala sem: '%s'  CT: %s", besedilo, HexFormat.of().formatHex(ct));

                    // Ana prejme Borov odgovor
                    final byte[] odgCt = receive("bor");
                    final byte[] odgIv = receive("bor");
                    final Cipher dec = Cipher.getInstance("AES/GCM/NoPadding");
                    dec.init(Cipher.DECRYPT_MODE, kljuc, new GCMParameterSpec(128, odgIv));
                    print("Bor odgovarja: '%s'", new String(dec.doFinal(odgCt), StandardCharsets.UTF_8));
                }
            }
        });

        env.add(new Agent("bor") {
            @Override
            public void task() throws Exception {
                final Key kljuc = genKey(geslo, sol);   // Bor izpelje isti ključ

                for (int i = 0; i < 4; i++) {
                    // Bor prejme sporočilo
                    final byte[] ct = receive("ana");
                    final byte[] iv = receive("ana");

                    String odgovor;
                    try {
                        final Cipher bor = Cipher.getInstance("AES/GCM/NoPadding");
                        bor.init(Cipher.DECRYPT_MODE, kljuc, new GCMParameterSpec(128, iv));
                        final byte[] pt = bor.doFinal(ct);   // preveri značko in dešifrira
                        final String besedilo = new String(pt, StandardCharsets.UTF_8);
                        print("Sporočilo se glasi: '%s'", besedilo);
                        odgovor = "Prejel sem " + besedilo.length() + " znakov, velja!";
                    } catch (AEADBadTagException e) {
                        print("Značka ni veljavna, sporočilo zavržem.");
                        odgovor = "Tvoje sporočilo je bilo spremenjeno!";
                    }

                    // Šifriran odgovor Ani
                    final Cipher enc = Cipher.getInstance("AES/GCM/NoPadding");
                    enc.init(Cipher.ENCRYPT_MODE, kljuc);
                    send("ana", enc.doFinal(odgovor.getBytes(StandardCharsets.UTF_8)));
                    send("ana", enc.getIV());
                }
            }
        });

        // Povežemo Ano in Bora
        env.connect("ana", "bor");
        // zaženemo simulacijsko okolje
        env.start();
    }
}
