"""
Šifrirane beležke (Varnost podatkov)

Vsaka beležka je v svoji datoteki v trenutnem delovnem imeniku.
Iz enega glavnega gesla izpeljemo dva ključa:

    mac_key (16 B)  -> HMAC-SHA256 naslova -> ime datoteke
    enc_key (16 B)  -> AES-128-GCM (overjena šifra) -> tajnost in celovitost vsebine

Ime datoteke:   hex( HMAC-SHA256(mac_key, naslov.lower())[:16] ) + ".enc"
Vsebina:        Base64( nonce (12 B) || tajnopis || značka (16 B) )

Knjižnica: cryptography  (pip install cryptography)
Zagon:     python encrypted_notes.py
"""

import os                       # os.urandom (sol, nonce), os.rename (demonstracija napada)
import base64                   # Base64 kodiranje vsebine datoteke
from typing import Optional     # tip za get_note (str ali None)

import cryptography.exceptions                                     # InvalidTag (napačna značka)
from cryptography.hazmat.primitives import hashes, hmac            # SHA-256 in HMAC
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC   # izpeljava ključev iz gesla
from cryptography.hazmat.primitives.ciphers.aead import AESGCM     # overjena šifra AES-GCM


# ---------------------------------------------------------------------------
# Izpeljava ključev
# ---------------------------------------------------------------------------
def gen_keys(master_password: str, iterations: int, salt: bytes) -> tuple[bytes, bytes]:
    """
    PBKDF2-HMAC-SHA256 iz gesla, soli in števila iteracij izpelje 32 bajtov.
    Prvih 16 B je mac_key (HMAC), drugih 16 B je enc_key (AES-128-GCM).

    - Sol je naključna in javna: enaka gesla dajo različne ključe (ni mavričnih tabel).
    - Iteracije upočasnijo izpeljavo in podražijo napad s slovarjem.
    - Oba ključa vzamemo iz enega izhoda PBKDF2. Dva klica z enakimi parametri
      bi vrnila dva ENAKA ključa, en ključ za dva namena pa je slaba praksa.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),   # PBKDF2, realiziran s HMAC-SHA256
        length=16 + 16,              # 16 B za mac_key + 16 B za enc_key
        salt=salt,                   # podana sol
        iterations=iterations,       # podano število iteracij
    )
    kljuci = kdf.derive(master_password.encode("utf8"))   # geslo -> bajti -> 32 B ključev
    mac_key = kljuci[:16]                                  # ključ za HMAC
    enc_key = kljuci[16:]                                  # ključ za AES-GCM
    return (mac_key, enc_key)


# ---------------------------------------------------------------------------
# Izpeljava imena datoteke
# ---------------------------------------------------------------------------
def derive_filename(mac_key: bytes, title: str) -> str:
    """
    1. naslov -> male črke ("Varnost podatkov" == "VARNOST podatkov")
    2. HMAC-SHA256 s ključem mac_key (32 B značka)
    3. prvih 16 bajtov (skrajšana značka je še vedno varna)
    4. hex zapis (32 znakov) + ".enc"

    HMAC je determinističen, zato isti naslov vedno da isto ime in obstoj
    beležke preverimo brez dešifriranja. Brez ključa napadalec iz imena ne
    razbere naslova in ne more preveriti ugibanih naslovov.
    """
    naslov = title.lower().encode("utf8")     # male črke, nato bajti (UTF-8)

    h = hmac.HMAC(mac_key, hashes.SHA256())   # HMAC s ključem mac_key in SHA-256
    h.update(naslov)                          # dodamo naslov
    znacka = h.finalize()                     # 32-bajtna značka

    return znacka[:16].hex() + ".enc"         # prvih 16 B -> hex + končnica


# ---------------------------------------------------------------------------
# Šifriranje vsebine
# ---------------------------------------------------------------------------
def encrypt_contents(enc_key: bytes, contents: str) -> bytes:
    """
    1. nov naključen 12-bajtni nonce (z istim ključem se ne sme ponoviti,
       ker je GCM v jedru števčni način -> dvojna podloga)
    2. AES-GCM šifriranje: encrypt vrne tajnopis || značka (16 B)
    3. Base64( nonce || tajnopis || značka )
    """
    nonce = os.urandom(12)                           # 96-bitni nonce, nov ob vsakem šifriranju
    pt = contents.encode("utf8")                     # vsebina (niz) -> bajti

    aesgcm = AESGCM(enc_key)                         # AES-GCM s ključem enc_key
    ct_in_znacka = aesgcm.encrypt(nonce, pt, None)   # tajnopis || značka; AAD = None

    return base64.urlsafe_b64encode(nonce + ct_in_znacka)   # ena vrstica Base64


# ---------------------------------------------------------------------------
# Shranjevanje beležke
# ---------------------------------------------------------------------------
def save_note(mac_key: bytes, enc_key: bytes, title: str, note: str) -> None:
    """Ime datoteke iz naslova, šifrirana vsebina, zapis v trenutni imenik."""
    ime_datoteke = derive_filename(mac_key, title)   # ime datoteke iz naslova
    ct = encrypt_contents(enc_key, note)             # šifrirana vsebina (Base64)
    with open(ime_datoteke, "wb") as f:              # prepiše obstoječo beležko
        f.write(ct)


# ---------------------------------------------------------------------------
# Dešifriranje vsebine
# ---------------------------------------------------------------------------
def decrypt_contents(enc_key: bytes, ct: bytes) -> str:
    """
    Obratni postopek: Base64 -> bajti -> nonce (prvih 12 B) | tajnopis + značka.
    AESGCM.decrypt najprej preveri značko; če je datoteka spremenjena ali je
    ključ napačen, vrže cryptography.exceptions.InvalidTag.
    """
    podatki = base64.urlsafe_b64decode(ct)            # Base64 -> surovi bajti
    nonce, ct_in_znacka = podatki[:12], podatki[12:]  # razdelimo nonce in ostalo

    aesgcm = AESGCM(enc_key)                          # AES-GCM z istim ključem
    pt = aesgcm.decrypt(nonce, ct_in_znacka, None)    # preveri značko in dešifrira

    return pt.decode("utf8")                          # bajti -> niz


# ---------------------------------------------------------------------------
# Priklic beležke
# ---------------------------------------------------------------------------
def get_note(mac_key: bytes, enc_key: bytes, title: str) -> Optional[str]:
    """
    Če datoteka ne obstaja, vrne None (nič ni treba dešifrirati).
    Če obstaja, jo prebere in dešifrira. Izjemo InvalidTag namenoma pustimo,
    da se razširi, saj ponarejene vsebine ne smemo vrniti kot veljavne.
    """
    try:
        with open(derive_filename(mac_key, title), "rb") as f:   # odpremo datoteko beležke
            ct = f.read()                                        # Base64 vsebina
    except FileNotFoundError:                                    # beležke s tem naslovom ni
        return None
    return decrypt_contents(enc_key, ct)                         # dešifriramo in vrnemo


# ---------------------------------------------------------------------------
# Napadi: odgovor na vprašanje
# ---------------------------------------------------------------------------
"""
1. Zakaj lahko napadalec zamenja vsebini dveh beležk in zakaj tega ne zaznamo?

   - Napadalec sme datoteke preimenovati. Datoteko beležke "Seznam opravil"
     preimenuje v ime beležke "Geslo za banko" in obratno. Katera je katera,
     mu sploh ni treba vedeti.
   - Vse beležke so šifrirane z ISTIM ključem enc_key. Značka AES-GCM overi le
     nonce in tajnopis, torej da je tajnopis nastal s ključem enc_key in se od
     takrat ni spremenil.
   - Značka NI vezana na naslov oziroma ime datoteke. Naslov vpliva le na to,
     katero datoteko odpremo, ne pa na samo šifriranje.
   - Ko zahtevamo "Geslo za banko", get_note odpre datoteko s tem imenom, v
     kateri je zdaj tajnopis "Seznama opravil". Ta tajnopis je pristen (narejen
     z našim ključem, nespremenjen), zato decrypt značko uspešno preveri in
     vrne napačno vsebino brez napake.
   - Napadalec značke torej ne ponaredi, le premakne veljaven par
     (tajnopis, značka) v drug kontekst. Overjeno šifriranje zagotavlja
     celovitost tajnopisa, ne pa tudi, KATERI beležki tajnopis pripada.

2. Kako implementacijo spremenimo, da napad preprečimo?

   Uporabimo pridružene podatke (AAD, associated data) overjenega šifriranja.
   AAD se ne šifrirajo in ne shranijo, so pa vključeni v izračun značke.
   Tajnopis tako vežemo na naslov beležke:

   a) aad = title.lower().encode("utf8")   (normaliziran naslov; enakovredno
      bi bilo uporabiti ime datoteke derive_filename(mac_key, title).encode())
   b) encrypt_contents(enc_key, contents, aad) kliče
      aesgcm.encrypt(nonce, pt, aad)   namesto   aesgcm.encrypt(nonce, pt, None)
   c) decrypt_contents(enc_key, ct, aad) kliče
      aesgcm.decrypt(nonce, ct_in_znacka, aad)
   d) save_note pokliče encrypt_contents(enc_key, note, title.lower().encode("utf8"))
   e) get_note pokliče decrypt_contents(enc_key, ct, title.lower().encode("utf8")),
      torej z naslovom, ki ga je ZAHTEVAL uporabnik, ne z nečim iz datoteke.
   f) Po zamenjavi datotek se ob branju "Geslo za banko" tajnopis preverja z
      AAD b"geslo za banko", značka pa je bila izračunana z AAD
      b"seznam opravil". Preverjanje ne uspe, decrypt vrže InvalidTag in
      get_note ne vrne napačne vsebine (izjemo razširi ali jo javi kot
      poškodovano beležko).

   Lastnosti:
   - velikost datotek se NE poveča (AAD se ne shranjuje, izračunamo ga ob branju),
   - pri spreminjanju ene beležke ni treba obdelati ostalih,
   - format datoteke ostane Base64(nonce || tajnopis || značka).

   Omejitev: napadalec lahko beležko še vedno izbriše ali jo zamenja s
   starejšo različico ISTE beležke (rollback), ker je ta za isti naslov
   veljavna. Za to bi potrebovali globalno stanje (npr. števec različic),
   česar naloga ne zahteva.
"""


# ---------------------------------------------------------------------------
# Neobvezno: popravljena različica z AAD (samo za demonstracijo, ni zahtevana)
# ---------------------------------------------------------------------------
def encrypt_contents_aad(enc_key: bytes, contents: str, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return base64.urlsafe_b64encode(nonce + AESGCM(enc_key).encrypt(nonce, contents.encode("utf8"), aad))


def decrypt_contents_aad(enc_key: bytes, ct: bytes, aad: bytes) -> str:
    podatki = base64.urlsafe_b64decode(ct)
    return AESGCM(enc_key).decrypt(podatki[:12], podatki[12:], aad).decode("utf8")


def save_note_aad(mac_key: bytes, enc_key: bytes, title: str, note: str) -> None:
    aad = title.lower().encode("utf8")                   # naslov kot pridruženi podatek
    with open(derive_filename(mac_key, title), "wb") as f:
        f.write(encrypt_contents_aad(enc_key, note, aad))


def get_note_aad(mac_key: bytes, enc_key: bytes, title: str) -> Optional[str]:
    aad = title.lower().encode("utf8")                   # naslov, ki ga zahteva uporabnik
    try:
        with open(derive_filename(mac_key, title), "rb") as f:
            ct = f.read()
    except FileNotFoundError:
        return None
    return decrypt_contents_aad(enc_key, ct, aad)        # InvalidTag, če je datoteka zamenjana


# ---------------------------------------------------------------------------
# Primeri uporabe in demonstracija napada
# ---------------------------------------------------------------------------
def zamenjaj_datoteki(a: str, b: str) -> None:
    """Napadalec zamenja imeni dveh datotek (ključev ne potrebuje)."""
    os.rename(a, "zacasno.enc")
    os.rename(b, a)
    os.rename("zacasno.enc", b)


if __name__ == "__main__":
    # Opomba: sol je ob vsakem zagonu nova, zato so beležke iz prejšnjega zagona
    # neberljive. V pravi aplikaciji bi sol (javno) shranili poleg beležk.
    salt = os.urandom(16)
    mac_key, enc_key = gen_keys("vp", 1000, salt)
    print("mac_key:", mac_key.hex())
    print("enc_key:", enc_key.hex())
    print("ime datoteke:", derive_filename(mac_key, "Varnost podatkov"))
    print()

    # Shranimo in preberemo nekaj beležk
    save_note(mac_key, enc_key, "Varnost podatkov", "Predmet o programiranju in kriptografiji")
    save_note(mac_key, enc_key, "Algoritmi in podatkovne strukture 1", "Povezani seznami, drevesa in grafi")
    for title in ["VARNOST podatkov", "Algoritmi in podatkovne strukture 1", "Ne obstaja"]:
        print(f"{title} -> {get_note(mac_key, enc_key, title)}")
    print()

    # Spremenjena datoteka -> InvalidTag
    ime = derive_filename(mac_key, "Varnost podatkov")
    with open(ime, "rb") as f:
        podatki = bytearray(base64.urlsafe_b64decode(f.read()))
    podatki[20] ^= 1                                    # napadalec obrne en bit tajnopisa
    with open(ime, "wb") as f:
        f.write(base64.urlsafe_b64encode(bytes(podatki)))
    try:
        get_note(mac_key, enc_key, "Varnost podatkov")
    except cryptography.exceptions.InvalidTag:
        print("Spremenjena datoteka: InvalidTag (sprememba zaznana)")
    print()

    # Napad z zamenjavo datotek: osnovna rešitev ga NE zazna
    save_note(mac_key, enc_key, "Geslo za banko", "PIN: 4821")
    save_note(mac_key, enc_key, "Seznam opravil", "Kupi mleko, odnesi smeti")
    zamenjaj_datoteki(derive_filename(mac_key, "Geslo za banko"),
                      derive_filename(mac_key, "Seznam opravil"))
    print("Brez AAD, po zamenjavi:")
    print("  Geslo za banko ->", get_note(mac_key, enc_key, "Geslo za banko"))
    print("  Seznam opravil ->", get_note(mac_key, enc_key, "Seznam opravil"))
    print()

    # Ista zamenjava z AAD: napad je zaznan
    save_note_aad(mac_key, enc_key, "Geslo za banko", "PIN: 4821")
    save_note_aad(mac_key, enc_key, "Seznam opravil", "Kupi mleko, odnesi smeti")
    zamenjaj_datoteki(derive_filename(mac_key, "Geslo za banko"),
                      derive_filename(mac_key, "Seznam opravil"))
    print("Z AAD, po zamenjavi:")
    try:
        get_note_aad(mac_key, enc_key, "Geslo za banko")
    except cryptography.exceptions.InvalidTag:
        print("  Geslo za banko -> InvalidTag (zamenjava zaznana)")
