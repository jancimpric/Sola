package fri.vp;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.spec.KeySpec;
import java.util.Arrays;
import java.util.Scanner;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class ReadPhoneBookFile {
    public static void main(String[] args) throws Exception {
        // datoteko morate najprej ustvariti s programom pb.py
        final byte[] data = Files.readAllBytes(Path.of("data/phonebook.bin"));
        final byte[] sol = Arrays.copyOfRange(data,0,16);
        final byte[] iv = Arrays.copyOfRange(data,16,32);
        final byte[] ct = Arrays.copyOfRange(data, 32, data.length);

        Scanner sc = new Scanner(System.in);
        System.out.print("Vpisi geslo: ");
        String geslo = sc.nextLine();
        final Key kluc = deriveKey(geslo,sol,1000000);
        final Cipher sajfer = Cipher.getInstance("AES/GCM/NoPadding");
        sajfer.init(Cipher.DECRYPT_MODE, kluc, new GCMParameterSpec(128,iv));
        final byte[] pt = sajfer.doFinal(ct);
        System.out.println(new String(pt, StandardCharsets.UTF_8));
        sc.close();

    }

    // Definirajte pomožno metodo deriveKey in jo uporabite pri branju
    public static Key deriveKey(String password, byte[] salt, int iterations) throws Exception {
        final SecretKeyFactory pbkdf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        final KeySpec specs = new PBEKeySpec(password.toCharArray(), salt, iterations,128);
        final byte[] kluc = pbkdf.generateSecret(specs).getEncoded();
        return new SecretKeySpec(kluc, "AES");
    }
}
