package fri.vp;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Šifrirane beležke (Varnost podatkov)
 *
 * Vsaka beležka je v svoji datoteki v trenutnem delovnem imeniku.
 * Iz enega glavnega gesla izpeljemo dva ključa:
 *
 *   macKey (16 B) -> HmacSHA256 naslova -> ime datoteke
 *   encKey (16 B) -> AES-128-GCM (overjena šifra) -> tajnost in celovitost vsebine
 *
 * Ime datoteke: hex( HmacSHA256(macKey, naslov.toLowerCase())[0..16] ) + ".enc"
 * Vsebina:      Base64( nonce (12 B) || tajnopis || značka (16 B) )
 *
 * Uporabljamo le standardni JCA (brez zunanjih knjižnic).
 * Zagon (Java 11+):  java EncryptedNotes.java
 */
public class EncryptedNotes {

    private static final SecureRandom RNG = new SecureRandom();   // generator naključnih števil
    private static final int NONCE_LEN = 12;                       // 96-bitni nonce za GCM
    private static final int TAG_BITS = 128;                       // dolžina značke GCM (16 B)

    /** Par ključev, ki ga vrne genKeys (v Pythonu je to tuple (mac_key, enc_key)). */
    public record Keys(byte[] macKey, byte[] encKey) {}

    // -----------------------------------------------------------------------
    // Izpeljava ključev
    // -----------------------------------------------------------------------
    /**
     * PBKDF2-HMAC-SHA256 iz gesla, soli in števila iteracij izpelje 32 bajtov.
     * Prvih 16 B je macKey (HMAC), drugih 16 B je encKey (AES-128-GCM).
     *
     * - Sol je naključna in javna: enaka gesla dajo različne ključe (ni mavričnih tabel).
     * - Iteracije upočasnijo izpeljavo in podražijo napad s slovarjem.
     * - Oba ključa vzamemo iz enega izhoda PBKDF2. Dva klica z enakimi parametri
     *   bi vrnila dva ENAKA ključa, en ključ za dva namena pa je slaba praksa.
     */
    public static Keys genKeys(String masterPassword, int iterations, byte[] salt) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        // dolžina je podana v bitih: (16 + 16) * 8 = 256 bitov
        final PBEKeySpec spec = new PBEKeySpec(masterPassword.toCharArray(), salt, iterations, (16 + 16) * 8);
        final byte[] kljuci = pbkdf.generateSecret(spec).getEncoded();   // 32 bajtov ključev
        spec.clearPassword();                                            // geslo pobrišemo iz pomnilnika

        final byte[] macKey = Arrays.copyOfRange(kljuci, 0, 16);   // ključ za HMAC
        final byte[] encKey = Arrays.copyOfRange(kljuci, 16, 32);  // ključ za AES-GCM
        return new Keys(macKey, encKey);
    }

    // -----------------------------------------------------------------------
    // Izpeljava imena datoteke
    // -----------------------------------------------------------------------
    /**
     * 1. naslov -> male črke ("Varnost podatkov" == "VARNOST podatkov")
     * 2. HmacSHA256 s ključem macKey (32 B značka)
     * 3. prvih 16 bajtov (skrajšana značka je še vedno varna)
     * 4. hex zapis (32 znakov) + ".enc"
     *
     * HMAC je determinističen, zato isti naslov vedno da isto ime in obstoj
     * beležke preverimo brez dešifriranja. Brez ključa napadalec iz imena ne
     * razbere naslova in ne more preveriti ugibanih naslovov.
     */
    public static String deriveFilename(byte[] macKey, String title) throws Exception {
        final byte[] naslov = title.toLowerCase().getBytes(StandardCharsets.UTF_8);   // male črke -> bajti

        final Mac hmac = Mac.getInstance("HmacSHA256");          // HMAC z SHA-256
        hmac.init(new SecretKeySpec(macKey, "HmacSHA256"));      // ključ macKey
        final byte[] znacka = hmac.doFinal(naslov);              // 32-bajtna značka

        return HexFormat.of().formatHex(znacka, 0, 16) + ".enc"; // prvih 16 B -> hex + končnica
    }

    // -----------------------------------------------------------------------
    // Šifriranje vsebine
    // -----------------------------------------------------------------------
    /**
     * 1. nov naključen 12-bajtni nonce (z istim ključem se ne sme ponoviti,
     *    ker je GCM v jedru števčni način -> dvojna podloga)
     * 2. AES/GCM/NoPadding: doFinal vrne tajnopis || značka (16 B)
     * 3. Base64( nonce || tajnopis || značka )
     */
    public static byte[] encryptContents(byte[] encKey, String contents) throws Exception {
        return encryptContents(encKey, contents, null);   // osnovna različica: brez AAD
    }

    // -----------------------------------------------------------------------
    // Shranjevanje beležke
    // -----------------------------------------------------------------------
    /** Ime datoteke iz naslova, šifrirana vsebina, zapis v trenutni imenik. */
    public static void saveNote(byte[] macKey, byte[] encKey, String title, String note) throws Exception {
        final String imeDatoteke = deriveFilename(macKey, title);   // ime datoteke iz naslova
        final byte[] ct = encryptContents(encKey, note);            // šifrirana vsebina (Base64)
        Files.write(Path.of(imeDatoteke), ct);                      // prepiše obstoječo beležko
    }

    // -----------------------------------------------------------------------
    // Dešifriranje vsebine
    // -----------------------------------------------------------------------
    /**
     * Obratni postopek: Base64 -> bajti -> nonce (prvih 12 B) | tajnopis + značka.
     * doFinal najprej preveri značko; če je datoteka spremenjena ali je ključ
     * napačen, vrže AEADBadTagException.
     */
    public static String decryptContents(byte[] encKey, byte[] ct) throws Exception {
        return decryptContents(encKey, ct, null);   // osnovna različica: brez AAD
    }

    // -----------------------------------------------------------------------
    // Priklic beležke
    // -----------------------------------------------------------------------
    /**
     * Če datoteka ne obstaja, vrne null (nič ni treba dešifrirati).
     * Če obstaja, jo prebere in dešifrira. Izjemo AEADBadTagException namenoma
     * pustimo, da se razširi, saj ponarejene vsebine ne smemo vrniti kot veljavne.
     */
    public static String getNote(byte[] macKey, byte[] encKey, String title) throws Exception {
        final byte[] ct;
        try {
            ct = Files.readAllBytes(Path.of(deriveFilename(macKey, title)));   // Base64 vsebina
        } catch (NoSuchFileException e) {                                       // beležke s tem naslovom ni
            return null;
        }
        return decryptContents(encKey, ct);                                     // dešifriramo in vrnemo
    }

    /*
     * -----------------------------------------------------------------------
     * Napadi: odgovor na vprašanje
     * -----------------------------------------------------------------------
     *
     * 1. Zakaj lahko napadalec zamenja vsebini dveh beležk in zakaj tega ne zaznamo?
     *
     *  - Napadalec sme datoteke preimenovati. Datoteko beležke "Seznam opravil"
     *    preimenuje v ime beležke "Geslo za banko" in obratno. Katera je katera,
     *    mu sploh ni treba vedeti.
     *  - Vse beležke so šifrirane z ISTIM ključem encKey. Značka AES-GCM overi le
     *    nonce in tajnopis, torej da je tajnopis nastal s ključem encKey in se od
     *    takrat ni spremenil.
     *  - Značka NI vezana na naslov oziroma ime datoteke. Naslov vpliva le na to,
     *    katero datoteko odpremo, ne pa na samo šifriranje.
     *  - Ko zahtevamo "Geslo za banko", getNote odpre datoteko s tem imenom, v
     *    kateri je zdaj tajnopis "Seznama opravil". Ta tajnopis je pristen
     *    (narejen z našim ključem, nespremenjen), zato doFinal značko uspešno
     *    preveri in vrne napačno vsebino brez napake.
     *  - Napadalec značke torej ne ponaredi, le premakne veljaven par
     *    (tajnopis, značka) v drug kontekst. Overjeno šifriranje zagotavlja
     *    celovitost tajnopisa, ne pa tudi, KATERI beležki tajnopis pripada.
     *
     * 2. Kako implementacijo spremenimo, da napad preprečimo?
     *
     *  Uporabimo pridružene podatke (AAD, associated data) overjenega šifriranja.
     *  AAD se ne šifrirajo in ne shranijo, so pa vključeni v izračun značke.
     *  Tajnopis tako vežemo na naslov beležke:
     *
     *  a) aad = title.toLowerCase().getBytes(UTF_8)  (normaliziran naslov;
     *     enakovredno bi bilo uporabiti ime datoteke deriveFilename(macKey, title))
     *  b) pri šifriranju po cipher.init(...) in pred doFinal pokličemo
     *     cipher.updateAAD(aad)
     *  c) pri dešifriranju prav tako pred doFinal pokličemo cipher.updateAAD(aad)
     *  d) saveNote kot AAD poda normaliziran naslov beležke
     *  e) getNote kot AAD poda naslov, ki ga je ZAHTEVAL uporabnik, ne nečesa,
     *     kar je zapisano v datoteki
     *  f) Po zamenjavi datotek se ob branju "Geslo za banko" tajnopis preverja z
     *     AAD "geslo za banko", značka pa je bila izračunana z AAD
     *     "seznam opravil". Preverjanje ne uspe, doFinal vrže AEADBadTagException
     *     in getNote ne vrne napačne vsebine (izjemo razširi ali jo javi kot
     *     poškodovano beležko).
     *
     *  Lastnosti:
     *  - velikost datotek se NE poveča (AAD se ne shranjuje, izračunamo ga ob branju),
     *  - pri spreminjanju ene beležke ni treba obdelati ostalih,
     *  - format datoteke ostane Base64(nonce || tajnopis || značka).
     *
     *  Omejitev: napadalec lahko beležko še vedno izbriše ali jo zamenja s
     *  starejšo različico ISTE beležke (rollback), ker je ta za isti naslov
     *  veljavna. Za to bi potrebovali globalno stanje (npr. števec različic),
     *  česar naloga ne zahteva.
     */

    // -----------------------------------------------------------------------
    // Skupno jedro šifriranja/dešifriranja (aad == null pomeni brez AAD)
    // -----------------------------------------------------------------------
    private static byte[] encryptContents(byte[] encKey, String contents, byte[] aad) throws Exception {
        final byte[] nonce = new byte[NONCE_LEN];
        RNG.nextBytes(nonce);                                         // nov naključen nonce

        final Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");   // overjena šifra AES-GCM
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        if (aad != null) aes.updateAAD(aad);                          // pridruženi podatki (samo popravek)
        final byte[] ctInZnacka = aes.doFinal(contents.getBytes(StandardCharsets.UTF_8));   // tajnopis || značka

        final byte[] vse = new byte[NONCE_LEN + ctInZnacka.length];   // nonce || tajnopis || značka
        System.arraycopy(nonce, 0, vse, 0, NONCE_LEN);
        System.arraycopy(ctInZnacka, 0, vse, NONCE_LEN, ctInZnacka.length);

        return Base64.getUrlEncoder().encode(vse);                    // ena vrstica Base64 (URL-safe)
    }

    private static String decryptContents(byte[] encKey, byte[] ct, byte[] aad) throws Exception {
        final byte[] podatki = Base64.getUrlDecoder().decode(ct);     // Base64 -> surovi bajti

        final Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        // nonce so prvih 12 bajtov
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"),
                new GCMParameterSpec(TAG_BITS, podatki, 0, NONCE_LEN));
        if (aad != null) aes.updateAAD(aad);                          // enaki pridruženi podatki
        // ostalo je tajnopis + značka; doFinal preveri značko (sicer AEADBadTagException)
        final byte[] pt = aes.doFinal(podatki, NONCE_LEN, podatki.length - NONCE_LEN);

        return new String(pt, StandardCharsets.UTF_8);                // bajti -> niz
    }

    // -----------------------------------------------------------------------
    // Neobvezno: popravljena različica z AAD (samo za demonstracijo, ni zahtevana)
    // -----------------------------------------------------------------------
    public static void saveNoteAad(byte[] macKey, byte[] encKey, String title, String note) throws Exception {
        final byte[] aad = title.toLowerCase().getBytes(StandardCharsets.UTF_8);   // naslov kot AAD
        Files.write(Path.of(deriveFilename(macKey, title)), encryptContents(encKey, note, aad));
    }

    public static String getNoteAad(byte[] macKey, byte[] encKey, String title) throws Exception {
        final byte[] aad = title.toLowerCase().getBytes(StandardCharsets.UTF_8);   // zahtevani naslov
        final byte[] ct;
        try {
            ct = Files.readAllBytes(Path.of(deriveFilename(macKey, title)));
        } catch (NoSuchFileException e) {
            return null;
        }
        return decryptContents(encKey, ct, aad);   // AEADBadTagException, če je datoteka zamenjana
    }

    // -----------------------------------------------------------------------
    // Primeri uporabe in demonstracija napada
    // -----------------------------------------------------------------------
    /** Napadalec zamenja imeni dveh datotek (ključev ne potrebuje). */
    private static void zamenjajDatoteki(String a, String b) throws Exception {
        Files.move(Path.of(a), Path.of("zacasno.enc"), StandardCopyOption.REPLACE_EXISTING);
        Files.move(Path.of(b), Path.of(a));
        Files.move(Path.of("zacasno.enc"), Path.of(b));
    }

    public static void main(String[] args) throws Exception {
        // Opomba: sol je ob vsakem zagonu nova, zato so beležke iz prejšnjega zagona
        // neberljive. V pravi aplikaciji bi sol (javno) shranili poleg beležk.
        final byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        final Keys k = genKeys("vp", 1000, salt);
        final byte[] macKey = k.macKey(), encKey = k.encKey();
        System.out.println("macKey: " + HexFormat.of().formatHex(macKey));
        System.out.println("encKey: " + HexFormat.of().formatHex(encKey));
        System.out.println("ime datoteke: " + deriveFilename(macKey, "Varnost podatkov"));
        System.out.println();

        // Shranimo in preberemo nekaj beležk
        saveNote(macKey, encKey, "Varnost podatkov", "Predmet o programiranju in kriptografiji");
        saveNote(macKey, encKey, "Algoritmi in podatkovne strukture 1", "Povezani seznami, drevesa in grafi");
        for (String title : new String[]{"VARNOST podatkov", "Algoritmi in podatkovne strukture 1", "Ne obstaja"}) {
            System.out.println(title + " -> " + getNote(macKey, encKey, title));
        }
        System.out.println();

        // Spremenjena datoteka -> AEADBadTagException
        final Path ime = Path.of(deriveFilename(macKey, "Varnost podatkov"));
        final byte[] podatki = Base64.getUrlDecoder().decode(Files.readAllBytes(ime));
        podatki[20] ^= 1;                                               // napadalec obrne en bit tajnopisa
        Files.write(ime, Base64.getUrlEncoder().encode(podatki));
        try {
            getNote(macKey, encKey, "Varnost podatkov");
        } catch (AEADBadTagException e) {
            System.out.println("Spremenjena datoteka: AEADBadTagException (sprememba zaznana)");
        }
        System.out.println();

        // Napad z zamenjavo datotek: osnovna rešitev ga NE zazna
        saveNote(macKey, encKey, "Geslo za banko", "PIN: 4821");
        saveNote(macKey, encKey, "Seznam opravil", "Kupi mleko, odnesi smeti");
        zamenjajDatoteki(deriveFilename(macKey, "Geslo za banko"), deriveFilename(macKey, "Seznam opravil"));
        System.out.println("Brez AAD, po zamenjavi:");
        System.out.println("  Geslo za banko -> " + getNote(macKey, encKey, "Geslo za banko"));
        System.out.println("  Seznam opravil -> " + getNote(macKey, encKey, "Seznam opravil"));
        System.out.println();

        // Ista zamenjava z AAD: napad je zaznan
        saveNoteAad(macKey, encKey, "Geslo za banko", "PIN: 4821");
        saveNoteAad(macKey, encKey, "Seznam opravil", "Kupi mleko, odnesi smeti");
        zamenjajDatoteki(deriveFilename(macKey, "Geslo za banko"), deriveFilename(macKey, "Seznam opravil"));
        System.out.println("Z AAD, po zamenjavi:");
        try {
            getNoteAad(macKey, encKey, "Geslo za banko");
        } catch (AEADBadTagException e) {
            System.out.println("  Geslo za banko -> AEADBadTagException (zamenjava zaznana)");
        }
    }
}
