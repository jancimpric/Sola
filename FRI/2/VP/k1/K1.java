/*
 * =====================================================================================
 *  K1 - RAZLAGA JAVANSKIH PRIMEROV IN NALOG (vaji 5 in 6)
 * =====================================================================================
 *  Koda je ista kot v datotekah 5*.java in 6*.java; vsebina metode main() vsake datoteke
 *  je tukaj zapisana kot svoja statična metoda. Spremenjena so le imena spremenljivk,
 *  dodani so komentarji.
 *
 *    5MessageDigestExample.java     -> messageDigestExample()
 *    5HMACExample.java              -> hmacExample()
 *    5CommunicationExampleHMAC.java -> communicationExampleHMAC()
 *    5WriteToFileHMAC.java          -> writeToFileHMAC()
 *    5ReadFromFileHMAC.java         -> readFromFileHMAC()
 *    6GCMExample.java               -> gcmExample()
 *    6CommunicationExampleGCM.java  -> communicationExampleGCM()
 *    6KeyDerivation.java            -> keyDerivation()
 *    6ReadPhoneBookFile.java        -> readPhoneBookFile() + deriveKey()
 *    6Fernet.java                   -> fernetGenKey(), fernetEncrypt(), fernetDecrypt()
 *                                      (v izvirni datoteki so bile metode prazne - DODANO)
 *
 *  Agenti (Ana, Bor) potrebujejo knjižnico fri.isp iz projekta vaj.
 */

import fri.isp.Agent;                                   // agent v simulacijskem okolju (ima send, receive, print)
import fri.isp.Environment;                             // simulacijsko okolje, v katerem tečejo agenti

import javax.crypto.Cipher;                             // šifre (AES/GCM, AES/CBC, ...)
import javax.crypto.KeyGenerator;                       // ustvarjanje naključnih ključev
import javax.crypto.Mac;                                // overitvene kode sporočil (HMAC)
import javax.crypto.SecretKeyFactory;                   // izpeljava ključa (PBKDF2)
import javax.crypto.spec.GCMParameterSpec;              // parametri GCM: dolžina značke + IV
import javax.crypto.spec.IvParameterSpec;               // IV za CBC (Fernet)
import javax.crypto.spec.PBEKeySpec;                    // geslo + sol + iteracije + dolžina ključa
import javax.crypto.spec.SecretKeySpec;                 // ključ iz poljubnih bajtov
import java.nio.ByteBuffer;                             // sestavljanje bajtov (Fernet)
import java.nio.charset.StandardCharsets;               // UTF-8 za pretvorbo niz <-> bajti
import java.nio.file.Files;                             // branje in pisanje datotek
import java.nio.file.Path;                              // poti do datotek
import java.nio.file.StandardOpenOption;                // APPEND (dodajanje na konec datoteke)
import java.security.GeneralSecurityException;          // izjema za neveljaven Fernet žeton
import java.security.Key;                               // vmesnik za ključ
import java.security.MessageDigest;                     // zgoščevalne funkcije + varna primerjava isEqual
import java.security.SecureRandom;                      // kriptografsko varen generator naključnih števil
import java.security.spec.KeySpec;                      // specifikacija ključa
import java.util.Arrays;                                // copyOfRange, toString
import java.util.Base64;                                // base64url (Fernet)
import java.util.HexFormat;                             // pretvorba bajti <-> šestnajstiški niz
import java.util.Scanner;                               // branje gesla s tipkovnice

public class K1 {

    // #################################################################################
    //  VAJA 5, NALOGA 3.1: ZGOŠČEVANJE (MessageDigestExample) - SHA3-256
    // #################################################################################
    public static void messageDigestExample() throws Exception {

        final String message = "Moje sporočilo";                       // sporočilo kot niz

        final byte[] pt = message.getBytes(StandardCharsets.UTF_8);    // postroj: niz -> bajti (UTF-8)

        // Izberemo zgoščevalno funkcijo; imena: "SHA-256", "SHA3-256", "SHA3-512" ...
        final MessageDigest algoritem = MessageDigest.getInstance("SHA3-256");

        algoritem.update(pt);                                          // dodamo čistopis (lahko večkrat)

        final byte[] zgostitev = algoritem.digest();                   // zaključimo -> 32-bajtni izvleček

        System.out.printf("Sporočilo: %s%n", new String(pt, StandardCharsets.UTF_8));          // bajti -> niz
        System.out.printf("Zgostitev (šestnajstiško): %s%n", HexFormat.of().formatHex(zgostitev));  // bajti -> hex
        System.out.printf("Zgostitev (polje bajtov): %s%n", Arrays.toString(zgostitev));      // Java bajti so predznačeni (-128..127)
    }

    // #################################################################################
    //  VAJA 5, NALOGA 3.2: HMAC (HMACExample) - HmacSHA3-512
    // #################################################################################
    public static void hmacExample() throws Exception {

        final String message = "Moje sporočilo.";                      // sporočilo
        final byte[] pt = message.getBytes(StandardCharsets.UTF_8);    // niz -> bajti

        final Key kljuc = KeyGenerator.getInstance("HmacSHA3-512").generateKey();  // naključen ključ za HMAC

        final Mac ana = Mac.getInstance("HmacSHA3-512");               // Ana ustvari algoritem MAC
        ana.init(kljuc);                                               // in mu poda ključ

        ana.update(pt);                                                // doda vsebino

        final byte[] znacka = ana.doFinal();                           // zaključi in dobi značko (64 B)
        // alternativa v enem koraku: final byte[] znacka = ana.doFinal(pt);

        final String znackaHex = HexFormat.of().formatHex(znacka);     // značka v hex za izpis
        System.out.println("HMAC: " + znackaHex);

        // Simuliramo, da Ana pošlje par (pt, znacka) Boru

        final Mac bor = Mac.getInstance("HmacSHA3-512");               // Bor ustvari enak algoritem
        bor.init(kljuc);                                               // z ISTIM ključem
        final byte[] izracunanaZnacka = bor.doFinal(pt);               // sam izračuna značko iz prejetega sporočila

        // Primerjava z MessageDigest.isEqual -> čas ni odvisen od tega, kje se znački razlikujeta
        // (zaščita pred napadom z merjenjem časa)
        if (!MessageDigest.isEqual(znacka, izracunanaZnacka)) {        // znački se ne ujemata
            System.out.println("Received invalid data, aborting!");
            System.exit(1);                                            // prekinemo program
        }

        // Znački se ujemata -> sporočilo izpišemo (bajti -> niz)
        System.out.printf("Data appears to be valid: '%s'%n", new String(pt, StandardCharsets.UTF_8));
    }

    // #################################################################################
    //  VAJA 5, NALOGA 4: KOMUNIKACIJA Z HMAC (CommunicationExampleHMAC)
    //  Ana pošlje sporočilo + značko, Bor izračuna svojo značko in ju varno primerja.
    // #################################################################################
    public static void communicationExampleHMAC() throws Exception {
        final Environment env = new Environment();                     // simulacijsko okolje
        final Key kljuc = KeyGenerator.getInstance("HmacSHA3-512").generateKey();  // SKUPNI ključ (globalno v main)

        env.add(new Agent("ana") {                                     // dodamo agenta Ano
            @Override
            public void task() throws Exception {                      // to izvaja Ana (v svoji niti)
                final byte[] pt = "Zdravo Bor, tukaj Ana.".getBytes(StandardCharsets.UTF_8);  // sporočilo -> bajti
                final Mac mac = Mac.getInstance("HmacSHA3-512");       // algoritem MAC
                mac.init(kljuc);                                       // skupni ključ
                final byte[] znacka = mac.doFinal(pt);                 // izračun značke

                send("bor", pt);                                       // 1. pošljemo sporočilo
                send("bor", znacka);                                   // 2. pošljemo značko
                print("Poslala sem sporočilo.");
            }
        });

        env.add(new Agent("bor") {                                     // dodamo agenta Bora
            @Override
            public void task() throws Exception {
                final byte[] pt = receive("ana");                      // 1. prejme sporočilo (isti vrstni red kot send)
                final byte[] znackaOdAne = receive("ana");             // 2. prejme značko

                final Mac mac = Mac.getInstance("HmacSHA3-512");       // isti algoritem
                mac.init(kljuc);                                       // isti ključ
                final byte[] znackaBor = mac.doFinal(pt);              // Bor sam izračuna značko

                if (!MessageDigest.isEqual(znackaOdAne, znackaBor)) {  // varna primerjava
                    System.exit(1);                                    // se ne ujemata -> konec programa
                }

                print("Sporočilo se glasi: '%s'", new String(pt, StandardCharsets.UTF_8));  // izpišemo sporočilo
            }
        });

        env.connect("ana", "bor");                                     // povežemo Ano in Bora
        env.start();                                                   // zaženemo okolje (oba agenta hkrati)
    }

    // #################################################################################
    //  VAJA 5, NALOGA 5.1: ZAPIS NA DISK Z HMAC (WriteToFileHMAC)
    //  data/msg.bin = ZNAČKA (32 B) || SPOROČILO,  data/msg.bin.key = ključ
    // #################################################################################
    public static void writeToFileHMAC() throws Exception {
        final Key kljuc = KeyGenerator.getInstance("HmacSHA256").generateKey();  // naključen ključ

        final String message = "Sporočilo, ki bo zapisano na disk in zavarovano pred spremembami.";
        final byte[] pt = message.getBytes(StandardCharsets.UTF_8);    // niz -> bajti

        final Mac mac = Mac.getInstance("HmacSHA256");                 // algoritem HMAC-SHA256
        mac.init(kljuc);                                               // ključ

        mac.update(pt);                                                // dodamo podatke
        final byte[] znacka = mac.doFinal();                           // značka (32 B)

        Files.write(Path.of("data/msg.bin"), znacka);                  // ustvari/prepiše datoteko in zapiše značko
        Files.write(Path.of("data/msg.bin"), pt, StandardOpenOption.APPEND);  // DODA sporočilo na konec (konkatenacija)
        System.out.println("Data written to disk!");

        // Ključ shranimo na disk (NI varno - samo za prenos ključa med Javo in Pythonom)
        Files.write(Path.of("data/msg.bin.key"), kljuc.getEncoded());  // getEncoded() = surovi bajti ključa
        System.out.println("Key written to disk!");
    }

    // #################################################################################
    //  VAJA 5, NALOGA 5.2: BRANJE Z DISKA IN PREVERJANJE (ReadFromFileHMAC)
    // #################################################################################
    public static void readFromFileHMAC() throws Exception {
        final byte[] kljucBajti = Files.readAllBytes(Path.of("data/msg.bin.key"));   // bajti ključa z diska
        final Key kljuc = new SecretKeySpec(kljucBajti, "HmacSHA256");               // bajti -> objekt Key

        final Mac mac = Mac.getInstance("HmacSHA256");                 // algoritem MAC
        mac.init(kljuc);                                               // ključ

        final byte[] znackaInSporocilo = Files.readAllBytes(Path.of("data/msg.bin"));          // vsa vsebina datoteke
        final byte[] znacka = Arrays.copyOfRange(znackaInSporocilo, 0, 32);                    // bajti 0..31 = značka
        final byte[] sporocilo = Arrays.copyOfRange(znackaInSporocilo, 32, znackaInSporocilo.length);  // ostalo = sporočilo

        mac.update(sporocilo);                                         // sporočilo v MAC
        final byte[] izracunanaZnacka = mac.doFinal();                 // izračunamo značko

        if (!MessageDigest.isEqual(znacka, izracunanaZnacka)) {        // primerjava z značko iz datoteke
            System.out.println("Read invalid data, aborting!");        // datoteka je bila spremenjena
            System.exit(1);
        }

        // Le če se značka ujema, nadaljujemo
        System.out.printf("Data appears to be valid: '%s'%n", new String(sporocilo, StandardCharsets.UTF_8));
    }

    // #################################################################################
    //  VAJA 6, NALOGA 2: AES-GCM (GCMExample)
    // #################################################################################
    public static void gcmExample() throws Exception {
        final String message = "Moje sporočilo.";                      // sporočilo
        final byte[] pt = message.getBytes(StandardCharsets.UTF_8);    // niz -> bajti

        System.out.printf("Pošiljam: '%s'%n", new String(pt, StandardCharsets.UTF_8));

        final Key kljuc = KeyGenerator.getInstance("AES").generateKey();  // naključen AES ključ

        final Cipher ana = Cipher.getInstance("AES/GCM/NoPadding");    // algoritem AES-GCM (brez podloge)
        ana.init(Cipher.ENCRYPT_MODE, kljuc);                          // pri tem klicu se IV izbere SAMODEJNO (12 B)
        final byte[] ct = ana.doFinal(pt);                             // šifriramo; ct = tajnopis + 16 B značke
        final byte[] iv = ana.getIV();                                 // preberemo IV (prejemnik ga potrebuje)

        System.out.println("PT: " + HexFormat.of().formatHex(pt));     // izpis čistopisa v hex
        System.out.println("IV: " + HexFormat.of().formatHex(iv));     // izpis IV
        System.out.println("CT: " + HexFormat.of().formatHex(ct));     // izpis tajnopisa

        // Prejemniku pošljemo IV in CT.
        // ct[0] ^= 1;   // <- če odkomentiramo, spremenimo tajnopis in dešifriranje vrže AEADBadTagException

        final Cipher bor = Cipher.getInstance("AES/GCM/NoPadding");    // Bor ustvari enak algoritem
        bor.init(Cipher.DECRYPT_MODE, kljuc, new GCMParameterSpec(128, iv));  // dolžina značke 128 bitov + Anin IV
        final byte[] desifrirano = bor.doFinal(ct);                    // preveri značko in dešifrira
        System.out.println("PT: " + HexFormat.of().formatHex(desifrirano));
        System.out.printf("Prejel sem: '%s'%n", new String(desifrirano, StandardCharsets.UTF_8));
    }

    // #################################################################################
    //  VAJA 6, NALOGA 2: KOMUNIKACIJA Z AES-GCM (CommunicationExampleGCM)
    // #################################################################################
    public static void communicationExampleGCM() throws Exception {
        final Environment env = new Environment();                     // simulacijsko okolje

        final Key kljuc = KeyGenerator.getInstance("AES").generateKey();  // skupni AES ključ (globalno)

        env.add(new Agent("ana") {
            @Override
            public void task() throws Exception {
                final byte[] pt = "Zdravo Bor, tukaj Ana.".getBytes(StandardCharsets.UTF_8);  // sporočilo

                final Cipher sifra = Cipher.getInstance("AES/GCM/NoPadding");  // AES-GCM
                sifra.init(Cipher.ENCRYPT_MODE, kljuc);                // šifriranje; IV se izbere samodejno
                final byte[] ct = sifra.doFinal(pt);                   // tajnopis + značka
                final byte[] iv = sifra.getIV();                       // preberemo IV

                send("bor", ct);                                       // 1. pošljemo tajnopis
                send("bor", iv);                                       // 2. pošljemo IV (ni skriven)
                print("Poslala sem sporočilo.");
            }
        });

        env.add(new Agent("bor") {
            @Override
            public void task() throws Exception {
                final byte[] ct = receive("ana");                      // 1. tajnopis
                final byte[] iv = receive("ana");                      // 2. IV

                final Cipher sifra = Cipher.getInstance("AES/GCM/NoPadding");  // AES-GCM
                sifra.init(Cipher.DECRYPT_MODE, kljuc, new GCMParameterSpec(128, iv));  // dešifriranje z Aninim IV
                final byte[] pt = sifra.doFinal(ct);                   // preveri značko + dešifrira (sicer AEADBadTagException)

                print("Sporočilo se glasi: '%s'", new String(pt, StandardCharsets.UTF_8));  // izpis
            }
        });

        env.connect("ana", "bor");                                     // povezava Ana - Bor
        env.start();                                                   // zagon
    }

    // #################################################################################
    //  VAJA 6, NALOGA 3: IZPELJAVA KLJUČA IZ GESLA (KeyDerivation)
    // #################################################################################
    public static void keyDerivation() throws Exception {
        final String password = "hunter2";                             // geslo

        final byte[] sol = new byte[16];                               // sol: 16 bajtov
        SecureRandom.getInstanceStrong().nextBytes(sol);               // naključna (javna, shrani se poleg podatkov)

        // ali konkretna sol: final byte[] sol = HexFormat.of().parseHex("e24701ca2d923d43e50a405ec718f3af");

        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");  // PBKDF2 s HMAC-SHA256
        final KeySpec specifikacija = new PBEKeySpec(password.toCharArray(), sol, 1000000, 128);  // geslo, sol, iteracije, dolžina v BITIH
        final Key kljuc = pbkdf.generateSecret(specifikacija);         // izpeljemo ključ

        System.out.printf("key = %s%n", HexFormat.of().formatHex(kljuc.getEncoded()));     // ključ v hex
        System.out.printf("len(key) = %d bytes%n", kljuc.getEncoded().length);             // 16 bajtov
    }

    // #################################################################################
    //  VAJA 6, NALOGA 5: BRANJE TELEFONSKEGA IMENIKA IZ PYTHONA (ReadPhoneBookFile)
    //  data/phonebook.bin = SOL (16 B) || IV (16 B) || TAJNOPIS + ZNAČKA  (zapiše 6pb.py)
    // #################################################################################
    public static void readPhoneBookFile() throws Exception {
        final byte[] data = Files.readAllBytes(Path.of("data/phonebook.bin"));  // vsa vsebina datoteke
        final byte[] sol = Arrays.copyOfRange(data, 0, 16);            // bajti 0..15 = sol
        final byte[] iv = Arrays.copyOfRange(data, 16, 32);            // bajti 16..31 = IV
        final byte[] ct = Arrays.copyOfRange(data, 32, data.length);   // ostalo = tajnopis + značka

        Scanner bralnik = new Scanner(System.in);                      // bralnik s tipkovnice
        System.out.print("Vpisi geslo: ");
        String geslo = bralnik.nextLine();                             // preberemo geslo
        final Key kljuc = deriveKey(geslo, sol, 1000000);              // isti ključ kot v Pythonu (isto geslo, sol, iteracije)
        final Cipher sifra = Cipher.getInstance("AES/GCM/NoPadding");  // AES-GCM
        sifra.init(Cipher.DECRYPT_MODE, kljuc, new GCMParameterSpec(128, iv));  // dešifriranje s 16-bajtnim IV iz datoteke
        final byte[] pt = sifra.doFinal(ct);                           // preveri značko in dešifrira
        System.out.println(new String(pt, StandardCharsets.UTF_8));    // izpišemo JSON imenika
        bralnik.close();                                               // zapremo bralnik
    }

    /** Pomožna metoda: PBKDF2-HMAC-SHA256 -> 128-bitni AES ključ. */
    public static Key deriveKey(String password, byte[] salt, int iterations) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");    // PBKDF2
        final KeySpec specifikacija = new PBEKeySpec(password.toCharArray(), salt, iterations, 128);  // 128 bitov = 16 B
        final byte[] kljucBajti = pbkdf.generateSecret(specifikacija).getEncoded();            // surovi bajti ključa
        return new SecretKeySpec(kljucBajti, "AES");                   // zapakiramo kot ključ za AES
    }

    // #################################################################################
    //  VAJA 6, NALOGA 6: FERNET  (DODANO - v 6Fernet.java so bile metode prazne)
    //  Postopek je enak kot v Python rešitvi fernet_encrypt / fernet_decrypt.
    //  Ključ = base64url(32 B): [0..16) ključ za HMAC, [16..32) ključ za AES-128-CBC
    //  Žeton = base64url( 0x80 || čas (8 B) || IV (16 B) || tajnopis || HMAC-SHA256 (32 B) )
    // #################################################################################

    /** Ustvari ključ: 32 naključnih bajtov v base64url. */
    public static byte[] fernetGenKey() throws Exception {
        final byte[] kljuc = new byte[32];                             // 32 bajtov
        new SecureRandom().nextBytes(kljuc);                           // naključne vrednosti
        return Base64.getUrlEncoder().encode(kljuc);                   // base64url (kot urlsafe_b64encode)
    }

    /** Šifrira čistopis v Fernet žeton. */
    public static byte[] fernetEncrypt(byte[] key, byte[] pt) throws Exception {
        final byte[] kljucBajti = Base64.getUrlDecoder().decode(key);  // base64url -> 32 bajtov
        final byte[] kHmac = Arrays.copyOfRange(kljucBajti, 0, 16);    // ključ za HMAC
        final byte[] kEnc = Arrays.copyOfRange(kljucBajti, 16, 32);    // ključ za AES
        final byte verzija = (byte) 0x80;                              // verzija
        final long cas = System.currentTimeMillis() / 1000;            // čas v sekundah
        final byte[] iv = new byte[16];                                // IV
        new SecureRandom().nextBytes(iv);                              // naključen

        final Cipher sifra = Cipher.getInstance("AES/CBC/PKCS5Padding");  // AES-CBC; PKCS5 v Javi = PKCS7 (Java podlaga sama)
        sifra.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kEnc, "AES"), new IvParameterSpec(iv));  // ključ + IV
        final byte[] ct = sifra.doFinal(pt);                           // podloži + šifrira

        final byte[] zaOveriti = ByteBuffer.allocate(1 + 8 + 16 + ct.length)  // verzija + čas + IV + tajnopis
                .put(verzija).putLong(cas).put(iv).put(ct).array();    // ByteBuffer zapiše long big-endian (kot struct ">Q")

        final Mac mac = Mac.getInstance("HmacSHA256");                 // HMAC-SHA256
        mac.init(new SecretKeySpec(kHmac, "HmacSHA256"));              // ključ za HMAC
        final byte[] znacka = mac.doFinal(zaOveriti);                  // značka (32 B)

        final byte[] token = ByteBuffer.allocate(zaOveriti.length + znacka.length)  // overjeni del + značka
                .put(zaOveriti).put(znacka).array();
        return Base64.getUrlEncoder().encode(token);                   // kodiramo v base64url
    }

    /** Preveri in dešifrira Fernet žeton (brez preverjanja časa). */
    public static byte[] fernetDecrypt(byte[] key, byte[] token) throws Exception {
        final byte[] kljucBajti = Base64.getUrlDecoder().decode(key);  // ključ -> bajti
        final byte[] tokenBajti = Base64.getUrlDecoder().decode(token);  // žeton -> bajti
        final byte[] kHmac = Arrays.copyOfRange(kljucBajti, 0, 16);    // ključ za HMAC
        final byte[] kEnc = Arrays.copyOfRange(kljucBajti, 16, 32);    // ključ za AES

        final byte verzija = tokenBajti[0];                            // bajt 0 = verzija
        final byte[] iv = Arrays.copyOfRange(tokenBajti, 9, 25);       // bajti 9..24 = IV (za verzijo 1 B in časom 8 B)
        final byte[] ct = Arrays.copyOfRange(tokenBajti, 25, tokenBajti.length - 32);  // med IV in značko
        final byte[] znacka = Arrays.copyOfRange(tokenBajti, tokenBajti.length - 32, tokenBajti.length);  // zadnjih 32 B
        final byte[] brezZnacke = Arrays.copyOfRange(tokenBajti, 0, tokenBajti.length - 32);  // overjeni del
        if (verzija != (byte) 0x80) {                                  // napačna verzija
            throw new GeneralSecurityException("Invalid token");
        }

        final Mac mac = Mac.getInstance("HmacSHA256");                 // NAJPREJ preverimo značko
        mac.init(new SecretKeySpec(kHmac, "HmacSHA256"));
        if (!MessageDigest.isEqual(znacka, mac.doFinal(brezZnacke))) { // varna primerjava
            throw new GeneralSecurityException("Invalid token");       // spremenjen žeton / napačen ključ
        }

        final Cipher sifra = Cipher.getInstance("AES/CBC/PKCS5Padding");  // šele nato dešifriramo
        sifra.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kEnc, "AES"), new IvParameterSpec(iv));
        return sifra.doFinal(ct);                                      // dešifrira in odstrani podlogo
    }
}
