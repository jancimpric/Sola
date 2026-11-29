"""
=====================================================================================
 K1 - RAZLAGA FUNKCIJ IZ VAJ 1-6 (Python)
=====================================================================================
Koda je ista kot v rešitvah zvezkov (1assignments ... 6assignments) in v 6pb.py.
Spremenjena so le imena spremenljivk (da je lažje razumeti), dodani pa so komentarji.

POZOR: nekatere funkcije imajo v različnih vajah ISTO ime (xor_bytes, change_ct, gen_key).
Če uvoziš celotno datoteko, kasnejša definicija prekrije prejšnjo - pri vsaki je to označeno.
"""

# =====================================================================================
#  IMPORTI
# =====================================================================================
import os                                   # os.urandom(n) -> n naključnih bajtov (kriptografsko varno)
import json                                 # json.dumps (slovar -> niz), json.loads (niz -> slovar)
import time                                 # time.time() -> trenutni čas v sekundah (Fernet)
import math                                 # math.sqrt (monobitni test)
import base64                               # base64.urlsafe_b64encode / decode (Fernet)
import struct                               # struct.pack(">Q", x) -> 8 bajtov big-endian (Fernet)
import random                               # random.sample (naključna permutacija)
import secrets                              # secrets.token_bytes(n) -> varni naključni bajti
import hashlib                              # hashlib.sha256 (zgoščevanje)
from pathlib import Path                    # delo z datotekami in potmi
from collections import Counter             # Counter(niz) -> {znak: število pojavitev}
from typing import Callable                 # tip "funkcija" (za PRG in razlikovalce)

import cryptography.exceptions                                              # za cryptography.exceptions.InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # AES + načini (CTR, CBC)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM               # AES-GCM (overjeno šifriranje)
from cryptography.hazmat.primitives import padding                          # PKCS7 podlaganje (CBC)
from cryptography.hazmat.primitives import hashes, hmac, cmac               # SHA256, HMAC, CMAC
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC            # ključ iz gesla
from cryptography.exceptions import InvalidSignature, InvalidTag            # izjemi ob napačni znački
from cryptography.fernet import InvalidToken                                # izjema za neveljaven Fernet žeton


# #####################################################################################
#  VAJA 1: ZGODOVINSKE ŠIFRE
# #####################################################################################

# ---------------------------------- POMOŽNE FUNKCIJE ----------------------------------

ALPHABET = 'abcčdefghijklmnoprsštuvzž '   # abeceda: male slovenske črke + presledek (26 znakov)


def normalize(msg):
    """Iz niza odstrani vse znake, ki niso v abecedi."""
    msg = " ".join(msg.lower().split())                 # male črke; vsi presledki/nove vrstice -> en presledek
    return "".join(x for x in msg if x in ALPHABET)     # obdržimo le znake, ki so v abecedi


def valid_input(data):
    """Vrne True, če so vsi znaki niza v abecedi."""
    return all(x in ALPHABET for x in data)             # all() -> True, če pogoj velja za vsak znak


def gen_substitution_key():
    """Ustvari naključen ključ za zamenjalno šifro: slovar {črka: zamenjava}."""
    return dict(zip(ALPHABET, random.sample(ALPHABET, len(ALPHABET))))  # pari (črka, premešana črka) -> slovar


def load(filename):
    """Prebere besedilno datoteko in vrne njeno vsebino kot niz."""
    with open(filename, encoding="utf-8") as h:         # odpremo datoteko v kodiranju UTF-8
        return h.read()                                 # vrnemo celotno vsebino

# Uporaba v zvezku (statistika slovenščine za napade):
#   slovenian_corpus = normalize(load("data/oz.txt") + " " + load("data/zs.txt") + ...)
#   freqs_slovene = Counter(slovenian_corpus)                                  # absolutne frekvence
#   total = sum(freqs_slovene.values())                                        # število vseh znakov
#   relative_freqs_slovene = {k: v / total for k, v in freqs_slovene.items()}  # relativne frekvence


# ---------------------------------- NALOGA 1: ZAMIČNA ŠIFRA ----------------------------------
# Vsako črko zamaknemo za toliko mest, kolikor je indeks črke ključa v abecedi.

def enc_shift(key, pt):
    """Šifriranje z zamično šifro."""
    ct = ""                                                                     # ustvarimo prazen tajnopis
    for crka in pt:                                                             # za vsako črko v čistopisu
        nov_indeks = (ALPHABET.index(crka) + ALPHABET.index(key)) % len(ALPHABET)  # indeks črke + zamik, po modulu 26
        ct += ALPHABET[nov_indeks]                                              # dodamo zamaknjeno črko tajnopisu
    return ct                                                                   # vrnemo tajnopis (niz)


def dec_shift(key, ct):
    """Dešifriranje z zamično šifro."""
    pt = ""                                                                     # ustvarimo prazen čistopis
    for crka in ct:                                                             # za vsako črko v tajnopisu
        nov_indeks = (ALPHABET.index(crka) - ALPHABET.index(key)) % len(ALPHABET)  # odštejemo zamik (Python % je vedno >= 0)
        pt += ALPHABET[nov_indeks]                                              # dodamo originalno črko
    return pt                                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 2: VIGENERJEVA ŠIFRA ----------------------------------
# Ključ ponavljamo do dolžine sporočila; i-to črko šifriramo z zamično šifro s ključem k[i mod q].

def enc_vigenere(key, pt):
    """Šifriranje z Vigenerjevo šifro."""
    ct = ""                                                     # prazen tajnopis
    podaljsan_kljuc = ""                                        # ključ, podaljšan na dolžino čistopisa
    for i in range(len(pt)):                                    # za vsako pozicijo čistopisa
        podaljsan_kljuc += key[i % len(key)]                    # ključ ponavljamo: k[0], k[1], ..., k[q-1], k[0], ...
    for i in range(len(pt)):                                    # za vsako pozicijo čistopisa
        ct += enc_shift(podaljsan_kljuc[i], pt[i])              # i-to črko zamaknemo z i-to črko ključa
    return ct                                                   # vrnemo tajnopis


def dec_vigenere(key, ct):
    """Dešifriranje z Vigenerjevo šifro."""
    pt = ""                                                     # prazen čistopis
    podaljsan_kljuc = ""                                        # ključ, podaljšan na dolžino tajnopisa
    for i in range(len(ct)):                                    # za vsako pozicijo tajnopisa
        podaljsan_kljuc += key[i % len(key)]                    # ključ ponavljamo
    for i in range(len(ct)):                                    # za vsako pozicijo tajnopisa
        pt += dec_shift(podaljsan_kljuc[i], ct[i])              # i-to črko odzamaknemo z i-to črko ključa
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 3: ZAMENJALNA ŠIFRA ----------------------------------
# Ključ je permutacija (slovar): vsako črko zamenjamo s pripadajočo vrednostjo v slovarju.

def enc_substitution(key, pt):
    """Šifriranje z zamenjalno šifro."""
    ct = ""                                                     # prazen tajnopis
    for crka in pt:                                             # za vsako črko čistopisa
        ct += key[crka]                                         # v slovarju poiščemo zamenjavo
    return ct                                                   # vrnemo tajnopis


def dec_substitution(key, ct):
    """Dešifriranje z zamenjalno šifro (iščemo KLJUČ slovarja, ki ima dano vrednost)."""
    pt = ""                                                     # prazen čistopis
    for crka in ct:                                             # za vsako črko tajnopisa
        kandidati = [k for k, val in key.items() if val == crka]  # vse črke, ki se zamenjajo v to črko (le ena)
        pt += kandidati[0]                                      # vzamemo prvo (edino)
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 4: SUROVA SILA NA ZAMIČNO ŠIFRO ----------------------------------

def bf_shift(ct):
    """Dešifrira tajnopis z VSEMI ključi. Vrne seznam parov (ključ, čistopis)."""
    rezultati = []                                              # seznam vseh poskusov
    for kljuc in ALPHABET:                                      # vsaka črka abecede je možen ključ (26 ključev)
        rezultati.append((kljuc, dec_shift(kljuc, ct)))         # shranimo par (ključ, dešifrirano besedilo)
    return rezultati                                            # uporabnik sam izbere smiselnega


# ---------------------------------- NALOGA 5.1: STATISTIKA CHI^2 ----------------------------------
# chi^2 = vsota (f_i - E_i)^2 / E_i,  kjer je E_i = N * p_i (pričakovano število pojavitev znaka i)

def chi_sqr(f, p):
    """f = absolutne frekvence v besedilu, p = relativne frekvence jezika. Vrne vrednost chi^2."""
    pricakovane = {}                                            # pričakovane frekvence E_i
    stevilo_znakov = sum(f.values())                            # N = skupno število znakov v besedilu
    for znak in f:                                              # za vsak znak v besedilu
        pricakovane[znak] = stevilo_znakov * p[znak]            # E_i = N * p_i
    vsota = 0                                                   # akumulator za chi^2
    for znak in f:                                              # za vsak znak
        vsota += (f[znak] - pricakovane[znak]) ** 2 / pricakovane[znak]  # prištejemo (f_i - E_i)^2 / E_i
    return vsota                                                # manjša vrednost = bolj podobno jeziku


# ---------------------------------- NALOGA 5.2: AVTOMATSKA SUROVA SILA ----------------------------------

def bf_shift_auto(ct, rel_freqs):
    """Vrne (ključ, čistopis) z najmanjšim chi^2 -> najverjetneje pravi ključ."""
    najmanjsi_chi = 4000000000                                  # začetna "zelo velika" vrednost
    vsi_poskusi = bf_shift(ct)                                  # dešifriramo z vsemi 26 ključi
    for poskus in vsi_poskusi:                                  # poskus = (ključ, čistopis)
        frekvence = Counter(poskus[1])                          # preštejemo znake v čistopisu
        chi = chi_sqr(frekvence, rel_freqs)                     # primerjamo s slovenščino
        if chi < najmanjsi_chi:                                 # če je boljši od dosedanjega najboljšega
            najmanjsi_chi = chi                                 # si zapomnimo novo najmanjšo vrednost
            najboljsi = poskus                                  # in ta poskus
    return najboljsi                                            # vrnemo najboljši par (ključ, čistopis)


# ---------------------------------- NALOGA 6.1: VIGENERE PRI ZNANI DOLŽINI KLJUČA ----------------------------------
# Vsak klen-ti znak je šifriran z isto črko ključa -> vsak "podtajnopis" je zamična šifra.

def bf_vigenere(klen, ct, rel_freqs):
    """Zlomi Vigenerjevo šifro, če poznamo dolžino ključa klen. Vrne (ključ, čistopis)."""
    kljuc = ""                                                  # ključ sestavljamo črko po črko
    pod_tajnopis = ""                                           # znaki, šifrirani z isto črko ključa
    for i in range(klen):                                       # za vsako pozicijo v ključu
        for j in range(i, len(ct), klen):                       # pozicije i, i+klen, i+2*klen, ...
            pod_tajnopis += ct[j]                               # zberemo znake v podtajnopis
        rezultat = bf_shift_auto(pod_tajnopis, rel_freqs)       # podtajnopis zlomimo kot zamično šifro
        kljuc += rezultat[0]                                    # najdena črka = i-ta črka ključa
        pod_tajnopis = ""                                       # izpraznimo za naslednjo pozicijo
    return (kljuc, dec_vigenere(kljuc, ct))                     # vrnemo ključ in dešifriran celoten tajnopis


# ---------------------------------- NALOGA 6.2: VIGENERE PRI NEZNANI DOLŽINI ----------------------------------

def break_vigenere(ct, rel_freqs, max_klen=30):
    """Preizkusi vse dolžine 1..max_klen in vrne (ključ, čistopis) z najmanjšim chi^2."""
    najmanjsi_chi = 4000000000                                  # začetna velika vrednost
    kandidati = []                                              # rezultati za vse dolžine
    for dolzina in range(1, max_klen + 1):                      # dolžine 1, 2, ..., max_klen
        kandidati.append(bf_vigenere(dolzina, ct, rel_freqs))   # napad pri tej dolžini
    for kandidat in kandidati:                                  # kandidat = (ključ, čistopis)
        frekvence = Counter(kandidat[1])                        # frekvence znakov čistopisa
        chi = chi_sqr(frekvence, rel_freqs)                     # ocena podobnosti slovenščini
        if chi < najmanjsi_chi:                                 # boljši od dosedanjega?
            najmanjsi_chi = chi                                 # zapomnimo si vrednost
            najboljsi = kandidat                                # in kandidata
    return najboljsi                                            # vrnemo najboljšega


# #####################################################################################
#  VAJA 2: ENKRATNA PODLOGA (OTP)
# #####################################################################################
# Postroj:  "niz".encode("utf8") -> bajti;  bajti.decode("utf8") -> niz;  bajti.hex(); bytes.fromhex("..")
#           (100).to_bytes(1, 'big');  ord('d') = 100;  chr(100) = 'd'

def gen_key(length):
    """Vrne naključni niz bajtov podane dolžine.  (POZOR: vaja 6 ima drugo funkcijo z istim imenom.)"""
    return secrets.token_bytes(length)                          # kriptografsko varni naključni bajti


# ---------------------------------- NALOGA 2: XOR ----------------------------------

def xor_bytes(s1: bytes, s2: bytes) -> bytes:
    """Izvede XOR med seznamoma bajtov po skupni (krajši) dolžini."""
    rezultat = []                                               # seznam rezultatov XOR
    if len(s2) < len(s1):                                       # če je s2 krajši
        for i in range(len(s2)):                                # gremo do dolžine s2
            rezultat.append(s1[i] ^ s2[i])                      # ^ = XOR istoležnih bajtov
    else:                                                       # sicer je s1 krajši ali enak
        for i in range(len(s1)):                                # gremo do dolžine s1
            rezultat.append(s1[i] ^ s2[i])                      # XOR istoležnih bajtov
    return bytes(rezultat)                                      # seznam števil -> bytes


# ---------------------------------- NALOGA 3: OTP ----------------------------------

def enc_otp(key: bytes, pt: bytes) -> bytes:
    """Šifriranje OTP: c = k XOR m."""
    return xor_bytes(key, pt)                                   # rezultat ima dolžino krajšega (sporočila)


def dec_otp(key: bytes, ct: bytes) -> bytes:
    """Dešifriranje OTP: m = k XOR c (XOR je sam sebi inverz)."""
    return xor_bytes(key, ct)                                   # ista operacija kot šifriranje


# ---------------------------------- NALOGA 4: PRIMER ŠIFRIRANJA/DEŠIFRIRANJA ----------------------------------

def example_enc() -> bytes:
    """Šifrira 'Enkratna podloga je popolno tajna šifra.' z danim ključem."""
    kljuc = bytes.fromhex('3d26ebcbc0b2ad0d15c6be1f6259fd89495451fc2245cd8dad40c480a87bbb3a7525a9ba4abb930417')  # hex -> bajti
    sporocilo = "Enkratna podloga je popolno tajna šifra."  # čistopis kot niz
    sporocilo_bajti = sporocilo.encode("utf8")              # niz -> bajti (š zasede 2 bajta)
    return enc_otp(kljuc, sporocilo_bajti)                  # vrnemo tajnopis


def example_dec() -> bytes:
    """Dešifrira dani tajnopis z istim ključem."""
    kljuc = bytes.fromhex('3d26ebcbc0b2ad0d15c6be1f6259fd89495451fc2245cd8dad40c480a87bbb3a7525a9ba4abb930417')  # ključ
    ct = bytes.fromhex('784880b9a1c6c36c35b6d17b0e369ae8693e34dc522abde2c12eaba0dc1ad15414056c1b23dde16539')     # tajnopis
    return dec_otp(kljuc, ct)                               # vrnemo čistopis (bajti; .decode("utf8") -> niz)


# ---------------------------------- NALOGA 5: NAPAD NA VEČKRATNO PODLOGO ----------------------------------
# c1 XOR c2 = m1 XOR m2 (ključ izgine). Presledek XOR črka = črka z drugo velikostjo (>= 65).

def dec_otp_partial(key: bytes, ct: bytes) -> bytes:
    """Dešifrira samo znake, kjer ključ ni 0 -- sicer vstavi '*'."""
    pt = []                                                 # seznam bajtov čistopisa
    for i in range(len(key)):                               # za vsako pozicijo ključa
        if key[i] == 0:                                     # bajt ključa ni znan
            pt.append(ord("*"))                             # vstavimo kodo znaka '*'
        else:                                               # bajt ključa je znan
            pt.append(key[i] ^ ct[i])                       # normalno dešifriramo
    return bytes(pt)                                        # seznam -> bytes


def load_cts():
    """Prebere 10 tajnopisov data/ct_0.bin ... data/ct_9.bin."""
    cipher_texts = []                                       # seznam tajnopisov
    for i in range(10):                                     # datoteke 0..9
        with open(f"data/ct_{i}.bin", "rb") as h:           # "rb" = branje v binarnem načinu
            cipher_texts.append(h.read())                   # dodamo vse bajte datoteke
    return cipher_texts                                     # vrnemo seznam


def multiple_xor(pos: int, cts: list[bytes]) -> int:
    """Vrne bajt ključa na poziciji pos ali 0, če ga ni mogoče ugotoviti."""
    for c1 in cts:                                          # vsak tajnopis je kandidat, da ima na pos presledek
        kandidat = c1[pos]                                  # bajt kandidata na poziciji pos
        vsi_ustrezajo = all(kandidat ^ c2[pos] == 0 or kandidat ^ c2[pos] > 64 for c2 in cts)  # XOR z vsemi: 0 ali >= 65
        if vsi_ustrezajo:                                   # kandidat ima res presledek
            return kandidat ^ ord(" ")                      # c = k XOR ' '  ->  k = c XOR ' '
    return 0                                                # nihče ni ustrezal -> bajt neznan


def guess_key(cipher_texts: list[bytes]) -> bytearray:
    """Ugotovi ključ po pozicijah (neznani bajti so 0). Vrne bytearray (spremenljiv)."""
    kljuc = []                                              # bajti ključa
    for i in range(len(cipher_texts[0])):                   # za vsako pozicijo (vsi tajnopisi so enako dolgi)
        kljuc.append(multiple_xor(i, cipher_texts))         # poskusimo ugotoviti bajt ključa
    return bytearray(kljuc)                                 # bytearray, da lahko kasneje ročno spreminjamo


def display_ciphertexts(key: bytes, cipher_texts: list[bytes]):
    """Izpiše vse tajnopise, delno dešifrirane z danim ključem."""
    for c in cipher_texts:                                  # za vsak tajnopis
        print(dec_otp_partial(key, c).decode("ascii"))      # dešifriramo, pretvorimo v niz in izpišemo


def complete_key(cipher_texts: list[bytes]) -> bytearray:
    """Vrne celoten 109-bajtni ključ: manjkajoče bajte smo ugotovili ročno (iz smisla besedila)."""
    cts = cipher_texts                                      # krajše ime
    gk = guess_key(cipher_texts)                            # avtomatsko ugotovljen delni ključ
    # Princip vsake vrstice: če vemo, da je v tajnopisu cts[t] na poziciji p črka X,
    # potem je bajt ključa k[p] = ord(X) XOR cts[t][p].
    gk[0] = ord("s") ^ cts[0][0]
    gk[2] = ord("o") ^ cts[0][2]
    gk[3] = ord("v") ^ cts[0][3]
    gk[4] = ord("e") ^ cts[0][4]
    gk[7] = ord("j") ^ cts[0][7]
    gk[11] = ord("e") ^ cts[0][11]
    gk[14] = ord("v") ^ cts[0][14]
    gk[22] = ord("d") ^ cts[0][22]
    gk[23] = ord("n") ^ cts[1][23]                          # tu smo uporabili drugi tajnopis (cts[1])
    gk[36] = ord("e") ^ cts[0][36]
    gk[39] = ord("s") ^ cts[0][39]
    gk[51] = ord("s") ^ cts[0][51]
    gk[60] = ord("s") ^ cts[0][60]
    gk[62] = ord("v") ^ cts[0][62]
    gk[65] = ord("u") ^ cts[0][65]
    gk[68] = ord("r") ^ cts[0][68]
    gk[77] = ord("o") ^ cts[1][77]                          # drugi tajnopis
    gk[85] = ord("s") ^ cts[0][85]
    gk[88] = ord("a") ^ cts[0][88]
    gk[94] = ord("j") ^ cts[0][94]
    gk[97] = ord("u") ^ cts[0][97]
    gk[103] = ord("n") ^ cts[0][103]
    gk[108] = ord("v") ^ cts[0][108]
    return gk                                               # vrnemo popoln ključ


# ---------------------------------- NALOGA 6: GNETLJIVOST TAJNOPISA (OTP) ----------------------------------
# c XOR (star_naslov XOR nov_naslov) -> po dešifriranju dobimo nov naslov. Ključa ne potrebujemo.

def change_ct(ct: bytes, new_email: str) -> bytes:
    """Spremeni prejemnika v tajnopisu brez poznavanja ključa (različica iz vaje 2)."""
    bor_mail = list("bor@student.uni-lj.si".encode("utf8"))        # znan začetek čistopisa kot seznam bajtov
    nov_mail = list(new_email.encode("utf8"))                       # nov naslov kot seznam bajtov
    if len(nov_mail) < len(bor_mail):                               # če je nov naslov krajši
        for i in range(len(bor_mail) - len(nov_mail)):              # razliko v dolžini
            nov_mail.append(ord(" "))                               # zapolnimo s presledki (strežnik jih odstrani)
    razlika = xor_bytes(bor_mail, nov_mail)                         # star XOR nov
    nov_ct = bytearray(ct)                                          # spremenljiva kopija tajnopisa
    for i in range(len(bor_mail)):                                  # samo prva vrstica (naslov prejemnika)
        nov_ct[i] = nov_ct[i] ^ razlika[i]                          # c XOR star XOR nov

    print(ct)                                                       # izpis originalnega tajnopisa
    print(nov_ct)                                                   # izpis spremenjenega (bytearray)
    print(bytes(nov_ct))                                            # izpis spremenjenega (bytes)
    return bytes(nov_ct)                                            # vrnemo spremenjen tajnopis


# #####################################################################################
#  VAJA 3: PSEVDONAKLJUČNI GENERATORJI IN TOKOVNE ŠIFRE
# #####################################################################################

# ---------------------------------- NALOGA 1.1: PONAVLJALEC SEMENA ----------------------------------

def G_repeat(seed: bytes, n: int) -> bytes:
    """Seme ponavljamo, dokler ne dobimo n bajtov."""
    izhod = []                                                  # izhodni bajti
    if n == 0:                                                  # zahtevanih 0 bajtov
        return b''                                              # vrnemo prazne bajte
    for i in range(n):                                          # za vsak izhodni bajt
        izhod.append(seed[i % len(seed)])                       # i-ti bajt = seed[i mod dolžina semena]
    return bytes(izhod)                                         # seznam -> bytes


# ---------------------------------- NALOGA 1.2: LCG ----------------------------------
# X_{i+1} = (a * X_i + c) mod m ; izhod = X_1 || X_2 || ... (vsak po 4 bajte big-endian)

def G_lcg32(seed: bytes, n: int) -> bytes:
    """32-bitni linearni kongruenčni generator."""
    a = 1664525                                                 # množitelj
    c = 1013904223                                              # prištevek
    m = 2 ** 32                                                 # modul
    x = int.from_bytes(seed, 'big') % m                         # X_0 = seme kot število (big-endian) mod 2^32
    izhod = bytearray()                                         # izhodni bajti
    while len(izhod) < n:                                       # dokler nimamo dovolj bajtov
        x = (a * x + c) % m                                     # naslednje stanje (X_0 NI del izhoda)
        izhod.extend(x.to_bytes(4, "big"))                      # stanje zapišemo kot 4 bajte
    return bytes(izhod[:n])                                     # odrežemo na točno n bajtov


# ---------------------------------- REFERENČNI GENERATOR (podan) ----------------------------------

def G_sha256(seed: bytes, n: int) -> bytes:
    """PRG iz SHA-256 v števčnem načinu: SHA256(števec || seme)."""
    res = bytearray()                                           # izhod
    i = 0                                                       # števec
    while len(res) < n:                                         # dokler nimamo dovolj bajtov
        res += hashlib.sha256(i.to_bytes(8, "big") + seed).digest()  # dodamo 32 bajtov zgostitve
        i += 1                                                  # povečamo števec
    return bytes(res)[:n]                                       # odrežemo na n bajtov


# ---------------------------------- OGRODJE ZA MERJENJE PREDNOSTI (podano) ----------------------------------
# Adv = | Pr[A(G(k)) = 1] - Pr[A(r) = 1] |

def adv_prg(A: Callable[[bytes], int], G: Callable[[bytes, int], bytes], n: int, trials: int = 400) -> float:
    """Empirično oceni prednost razlikovalca A proti generatorju G."""
    cnt_G = 0                                                   # kolikokrat A vrne 1 na izhodu G
    for _ in range(trials):                                     # ponovimo trials-krat
        seed = secrets.token_bytes(16)                          # naključno seme
        x = G(seed, n)                                          # izhod generatorja
        cnt_G += A(x)                                           # prištejemo rezultat testa (0 ali 1)
    pG = cnt_G / trials                                         # relativna frekvenca za G

    cnt_R = 0                                                   # kolikokrat A vrne 1 na pravih naključnih
    for _ in range(trials):                                     # ponovimo trials-krat
        r = secrets.token_bytes(n)                              # prave naključne vrednosti
        cnt_R += A(r)                                           # prištejemo rezultat
    pR = cnt_R / trials                                         # relativna frekvenca za naključne
    return abs(pG - pR)                                         # absolutna razlika = prednost


# ---------------------------------- NALOGA 2.1: MONOBITNI RAZLIKOVALEC ----------------------------------

def A_monobit(data: bytes) -> int:
    """Vrne 1, če |N1 - N0| < 10*sqrt(N), sicer 0. Za prazen vhod 0."""
    if data == b'':                                             # prazen vhod
        return 0                                                # ni kaj testirati
    biti = []                                                   # seznam vseh bitov kot znakov '0'/'1'
    for bajt in data:                                           # za vsak bajt
        biti.extend(f'{bajt:08b}')                              # 8-mestni dvojiški zapis, npr. '00110001'
    st_nic = 0                                                  # N0
    st_enic = 0                                                 # N1
    for bit in biti:                                            # preštejemo
        if bit == '0':
            st_nic += 1                                         # ena ničla več
        if bit == '1':
            st_enic += 1                                        # ena enica več

    if abs(st_enic - st_nic) < 10 * math.sqrt(len(data) * 8):   # N = 8 * število bajtov
        return 1                                                # ni zaznanega odstopanja
    else:
        return 0                                                # preveč ničel ali enic


# ---------------------------------- NALOGA 2.2: RAZLIKOVALEC LCG ----------------------------------
# Pri LCG se sodost zaporednih stanj izmenjuje; najnižji bit stanja je v bajtih 3, 7, 11, ...

def A_alternate_even_odd(data: bytes) -> int:
    """0 = sodost se izmenjuje (vzorec LCG), 1 = najden par enake sodosti."""
    if data == b'':                                             # prazen vhod
        return 0
    zadnji_bajti = []                                           # zadnji bajt vsakega 4-bajtnega stanja
    for i in range(3, len(data), 4):                            # indeksi 3, 7, 11, ...
        zadnji_bajti.append(data[i])                            # vsebuje najnižji bit stanja
    for i in range(len(zadnji_bajti) - 1):                      # zaporedni pari
        if (zadnji_bajti[i] + zadnji_bajti[i + 1]) % 2 == 0:    # vsota soda -> enaka sodost
            return 1                                            # vzorec kršen -> 1
    return 0                                                    # vse se izmenjuje -> 0


# ---------------------------------- NALOGA 3: TOKOVNA ŠIFRA ----------------------------------
# V zvezku 3 je xor_bytes podan krajše (deluje enako kot naša iz vaje 2):
#     def xor_bytes(s1, s2): return bytes(x ^ y for x, y in zip(s1, s2))

def sc_enc(key: bytes, pt: bytes, prg=G_lcg32) -> bytes:
    """Šifriranje tokovne šifre: ct = pt XOR G(key, |pt|)."""
    podloga = prg(key, len(pt))                                 # psevdonaključna podloga dolžine čistopisa
    return xor_bytes(pt, podloga)                               # XOR s čistopisom


def sc_dec(key: bytes, ct: bytes, prg=G_lcg32) -> bytes:
    """Dešifriranje: pt = ct XOR G(key, |ct|)."""
    return xor_bytes(ct, prg(key, len(ct)))                     # ista podloga, XOR


# ---------------------------------- NALOGA 3.3: NAPAD Z ZNANIM ČISTOPISOM NA LCG ----------------------------------
# Prvi 4 bajti podloge = ct[0:4] XOR znan_začetek[0:4] = stanje X_1. Iz njega izračunamo vsa naslednja.

def recover_lcg(ct: bytes, known_prefix: bytes) -> bytes:
    """Obnovi celoten čistopis iz tajnopisa in znanega začetka (vsaj 4 bajti)."""
    prvi_blok_podloge = xor_bytes(ct, known_prefix[:4])         # 4 bajti podloge = stanje X_1
    a = 1664525                                                 # parametri LCG so javni
    c = 1013904223
    m = 2 ** 32
    podloga = bytearray()                                       # obnovljena podloga
    x = int.from_bytes(prvi_blok_podloge, 'big')                # stanje X_1 kot število
    podloga.extend(x.to_bytes(4, 'big'))                        # podloga se začne z X_1
    while len(podloga) < len(ct):                               # dokler podloga ni dolga kot tajnopis
        x = (a * x + c) % m                                     # naslednje stanje
        podloga.extend(x.to_bytes(4, 'big'))                    # dodamo 4 bajte
    return xor_bytes(bytes(podloga), ct)                        # dešifriramo celoten tajnopis


# #####################################################################################
#  VAJA 4: BLOČNE ŠIFRE (AES-CTR, AES-CBC, ECB)
# #####################################################################################
# Opomba: v zvezku so te funkcije znotraj uporabljale globalno spremenljivko `key` namesto
# parametra `k`. Pri preimenovanju parametra v `kljuc` sedaj uporabljajo podani ključ.

# ---------------------------------- NALOGA 1: AES-CTR ----------------------------------

def enc_aes_ctr(kljuc: bytes, pt: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """Šifrira čistopis s ključem. Če IV ni podan, ustvari novega. Vrne (IV, tajnopis)."""
    if iv == None:                                              # IV ni podan
        iv = os.urandom(16)                                     # generiramo naključen 16-bajtni IV
    sifrirnik = Cipher(algorithms.AES(kljuc), modes.CTR(iv)).encryptor()  # AES + števčni način + IV, šifrirnik
    ct = sifrirnik.update(pt) + sifrirnik.finalize()            # šifriramo (update) in zaključimo (finalize)
    return (iv, ct)                                             # vrnemo par (IV, tajnopis)


def dec_aes_ctr(kljuc: bytes, ct: bytes, iv: bytes) -> bytes:
    """Dešifrira tajnopis s ključem in IV. Vrne čistopis."""
    desifrirnik = Cipher(algorithms.AES(kljuc), modes.CTR(iv)).decryptor()  # isti ključ in IV, dešifrirnik
    pt = desifrirnik.update(ct) + desifrirnik.finalize()        # dešifriramo
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 2: ŠIFRIRANJE DATOTEKE ----------------------------------

def read_and_encrypt_file(key: bytes, filename: str):
    """Prebere datoteko, jo šifrira z AES-CTR in zapiše v filename + '.enc' kot IV || CT."""
    with open(filename, 'br') as h:                             # odpremo za binarno branje
        data = h.read()                                         # preberemo vse bajte
    iv = os.urandom(16)                                         # naključen IV

    ime_enc = filename + ".enc"                                 # ime šifrirane datoteke
    iv_in_tajnopis = enc_aes_ctr(key, data, iv)                 # vrne par (IV, tajnopis)
    with open(ime_enc, 'wb') as h:                              # odpremo za binarno pisanje
        h.write(iv + iv_in_tajnopis[1])                         # zapišemo IV in tajnopis ([1] = drugi element para)


def read_and_decrypt(key: bytes, filename: str) -> bytes:
    """Prebere datoteko IV || CT in vrne dešifriran čistopis."""
    with open(filename, 'br') as h:                             # binarno branje
        data = h.read()                                         # vsi bajti

    iv = data[:16]                                              # prvih 16 bajtov je IV
    ct = data[16:]                                              # ostalo je tajnopis
    return dec_aes_ctr(key, ct, iv)                             # dešifriramo


# ---------------------------------- NALOGA 3: GNETLJIVOST AES-CTR ----------------------------------
# CTR je tokovna šifra, zato napad deluje enako kot pri OTP (IV ostane nespremenjen).
# (POZOR: ime je enako kot v vaji 2 - ta definicija prekrije prejšnjo; delujeta enako, ta brez izpisov.)

def change_ct(ct: bytes, new_email: str) -> bytes:
    """Spremeni prejemnika v tajnopisu, ne da bi poznal ključ (različica iz vaje 4)."""
    bor_mail = list("bor@student.uni-lj.si".encode("utf8"))    # znan del čistopisa
    nov_mail = list(new_email.encode("utf8"))                   # nov naslov
    if len(nov_mail) < len(bor_mail):                           # krajši naslov
        for i in range(len(bor_mail) - len(nov_mail)):
            nov_mail.append(ord(" "))                           # dopolnimo s presledki
    razlika = []                                                # star XOR nov
    for i in range(len(nov_mail)):                              # po vseh bajtih naslova
        razlika.append(nov_mail[i] ^ bor_mail[i])               # XOR istoležnih bajtov
    razlika = bytes(razlika)                                    # seznam -> bytes
    nov_ct = bytearray(ct)                                      # spremenljiva kopija tajnopisa
    for i in range(len(bor_mail)):                              # prva vrstica
        nov_ct[i] = nov_ct[i] ^ razlika[i]                      # c XOR star XOR nov
    return bytes(nov_ct)                                        # vrnemo spremenjen tajnopis


# ---------------------------------- NALOGA 4: AES-CBC (s podlogo PKCS7) ----------------------------------

def enc_aes_cbc(kljuc: bytes, pt: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """Šifrira v načinu AES-CBC. Če IV ni podan, ustvari naključnega. Vrne (IV, tajnopis)."""
    if iv == None:                                              # IV ni podan
        iv = os.urandom(16)                                     # naključen IV

    podlagalnik = padding.PKCS7(128).padder()                   # podlaganje na blok 128 bitov (16 B)
    podlozen = podlagalnik.update(pt) + podlagalnik.finalize()  # čistopis + podloga (dolžina = večkratnik 16)

    sifrirnik = Cipher(algorithms.AES(kljuc), modes.CBC(iv)).encryptor()  # AES v načinu CBC
    ct = sifrirnik.update(podlozen) + sifrirnik.finalize()      # šifriramo podložene podatke
    return (iv, ct)                                             # vrnemo (IV, tajnopis)


def dec_aes_cbc(kljuc: bytes, ct: bytes, iv: bytes) -> bytes:
    """Dešifrira AES-CBC in odstrani podlogo. Vrne čistopis."""
    desifrirnik = Cipher(algorithms.AES(kljuc), modes.CBC(iv)).decryptor()  # dešifrirnik CBC
    podlozen = desifrirnik.update(ct) + desifrirnik.finalize()  # dešifrirano, še s podlogo
    odstranjevalec = padding.PKCS7(128).unpadder()              # odstranjevalec podloge
    pt = odstranjevalec.update(podlozen) + odstranjevalec.finalize()  # čistopis brez podloge
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 5.1: ECB - OCENE IZ LASTNIH OCEN ----------------------------------
# ECB: enak blok čistopisa -> enak blok tajnopisa. Zapis = 5 blokov po 16 bajtov.

def infer_grades(records: dict[str, bytes], own_id: str, own_grades: tuple[int, ...]) -> dict[str, tuple[int | None, ...]]:
    """Razkrije ocene drugih študentov iz lastnih znanih ocen (neznane = None)."""
    rezultat = {}                                               # {vpisna: (5 ocen)}
    ocene_studenta = [0, 0, 0, 0, 0]                            # začasne ocene trenutnega študenta
    moj_tajnopis = records[own_id]                              # moj 80-bajtni tajnopis
    moji_bloki = [moj_tajnopis[i:i + 16] for i in range(0, 80, 16)]  # razdelimo na 5 blokov po 16 B
    stevec = 2                                                  # (vedno sod -> spodnji pogoj nikoli ne preskoči)
    for vpisna in records:                                      # za vsakega študenta
        if vpisna == own_id or stevec % 2 != 0:                 # sebe preskočimo
            continue
        bloki_studenta = [records[vpisna][j:j + 16] for j in range(0, 80, 16)]  # njegovih 5 blokov
        for poz in range(len(bloki_studenta)):                  # za vsak njegov blok (pozicija ocene)
            for moja_poz in range(len(moji_bloki)):             # primerjamo z vsakim mojim blokom
                if moji_bloki[moja_poz] == bloki_studenta[poz]: # enak tajnopis -> enaka ocena
                    ocene_studenta[poz] = own_grades[moja_poz]  # vpišemo mojo oceno s te pozicije
            if ocene_studenta[poz] == 0:                        # ni bilo ujemanja
                ocene_studenta[poz] = None                      # ocena neznana
        ocene_terka = (ocene_studenta[0], ocene_studenta[1], ocene_studenta[2], ocene_studenta[3], ocene_studenta[4])  # seznam -> terka
        rezultat[vpisna] = ocene_terka                          # shranimo v rezultat
        stevec += 2                                             # (nima vpliva)
        ocene_studenta = [0, 0, 0, 0, 0]                        # ponastavimo za naslednjega študenta
    return rezultat                                             # vrnemo slovar


# ---------------------------------- NALOGA 5.2: ECB - OCENE IZ JAVNE STATISTIKE ----------------------------------

def infer_grades_with_statistics(records: dict[str, bytes], own_id: str, final_counts: dict[int, int]) -> dict[str, tuple[int, ...]]:
    """Iz frekvenc končnih ocen (5. blok) ugotovi pomen vseh blokov in razkrije vse ocene."""
    stevilo_pojavitev = {}                                      # {blok končne ocene: kolikokrat se pojavi}
    for vpisna in records:                                      # vsi študentje (tudi jaz)
        koncna_ocena_blok = records[vpisna][64:]                # 5. blok (bajti 64..79) = končna ocena
        if koncna_ocena_blok in stevilo_pojavitev:              # blok že videli
            stevilo_pojavitev[koncna_ocena_blok] += 1           # povečamo števec
        else:                                                   # prvič
            stevilo_pojavitev[koncna_ocena_blok] = 1            # začnemo z 1

    blok_v_oceno = {}                                           # {blok: ocena}
    for blok in stevilo_pojavitev:                              # za vsak različen blok
        for ocena in final_counts:                              # za vsako oceno iz statistike
            if stevilo_pojavitev[blok] == final_counts[ocena]:  # enaka frekvenca -> ta blok je ta ocena
                blok_v_oceno[blok] = ocena                      # zapomnimo si povezavo

    rezultat = {}                                               # {vpisna: (5 ocen)}
    for vpisna in records:                                      # za vsakega študenta
        if vpisna == own_id:                                    # sebe preskočimo
            continue
        bloki = [records[vpisna][j:j + 16] for j in range(0, 80, 16)]  # 5 blokov študenta
        ocene_studenta = []                                     # njegove ocene
        for blok in bloki:                                      # za vsak blok
            ocene_studenta.append(blok_v_oceno[blok])           # pretvorimo blok v oceno
        ocene_terka = (ocene_studenta[0], ocene_studenta[1], ocene_studenta[2], ocene_studenta[3], ocene_studenta[4])  # v terko
        rezultat[vpisna] = ocene_terka                          # shranimo

    return rezultat                                             # vrnemo slovar


# #####################################################################################
#  VAJA 5: CELOVITOST IN ZGOŠČEVANJE
# #####################################################################################

# ---------------------------------- NALOGA 1: CMAC ----------------------------------

def cmac_sign(key: bytes, msg: bytes) -> bytes:
    """Izračuna značko CMAC z bločno šifro AES."""
    cmac_objekt = cmac.CMAC(algorithms.AES(key))                # CMAC na osnovi AES s ključem
    cmac_objekt.update(msg)                                     # dodamo sporočilo
    return cmac_objekt.finalize()                               # vrnemo značko (16 B)


def cmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """Preveri značko CMAC. True = veljavna."""
    cmac_objekt = cmac.CMAC(algorithms.AES(key))                # nov CMAC z istim ključem
    cmac_objekt.update(msg)                                     # dodamo prejeto sporočilo
    try:
        cmac_objekt.verify(tag)                                 # primerja v konstantnem času; ob neujemanju vrže izjemo
        return True                                             # značka se ujema
    except InvalidSignature:                                    # značka se ne ujema
        return False


# ---------------------------------- NALOGA 2: HMAC ----------------------------------

def hmac_sign(key: bytes, msg: bytes) -> bytes:
    """Izračuna značko HMAC-SHA256."""
    hmac_objekt = hmac.HMAC(key, hashes.SHA256())               # HMAC s ključem in SHA-256
    hmac_objekt.update(msg)                                     # dodamo sporočilo
    znacka = hmac_objekt.finalize()                             # izračunamo značko (32 B)
    return znacka                                               # vrnemo značko


def hmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """Preveri značko HMAC-SHA256. True = veljavna."""
    hmac_objekt = hmac.HMAC(key, hashes.SHA256())               # nov HMAC z istim ključem
    hmac_objekt.update(msg)                                     # dodamo sporočilo
    try:
        hmac_objekt.verify(tag)                                 # varna primerjava (konstanten čas)
        return True                                             # veljavna
    except InvalidSignature:                                    # neveljavna
        return False


# ---------------------------------- NALOGA 6: BRANJE SPOROČILA IZ JAVE ----------------------------------

def open_java_msg():
    """Prebere ključ in značka||sporočilo (zapisala WriteToFileHMAC.java); izpiše le veljavno sporočilo."""
    with open("data/msg.bin.key", "rb") as h:                   # datoteka s ključem
        kljuc = h.read()                                        # surovi bajti ključa
    with open("data/msg.bin", "rb") as h:                       # datoteka z značko in sporočilom
        znacka_in_sporocilo = h.read()                          # vsi bajti
    znacka = znacka_in_sporocilo[:32]                           # prvih 32 bajtov = značka HMAC-SHA256
    msg = znacka_in_sporocilo[32:]                              # ostalo = sporočilo
    izracunana_znacka = hmac_sign(kljuc, msg)                   # sami izračunamo značko
    if (znacka == izracunana_znacka):                           # primerjamo (opomba: == ni v konstantnem času)
        print("sporocilo: ", msg)                               # izpišemo le, če se ujemata


# ---------------------------------- NALOGA 7: DEDUPLIKACIJA ----------------------------------

def deduplication(filepath: str) -> dict[bytes, set[str]]:
    """Vrne slovar {SHA-256 vsebine: množica imen .bin datotek s to vsebino}."""
    skupine = {}                                                # rezultat

    for pot in Path(filepath).rglob("*.bin"):                   # vse .bin datoteke v mapi (in podmapah)
        digest = hashlib.sha256(pot.read_bytes()).digest()      # zgostitev vsebine datoteke
        skupine.setdefault(digest, set()).add(pot.name)         # če ključa ni, ustvari prazno množico; dodaj ime

    return skupine                                              # vrnemo slovar


# #####################################################################################
#  VAJA 6: OVERJENO ŠIFRIRANJE, IZPELJAVA KLJUČA, FERNET
# #####################################################################################

# ---------------------------------- NALOGA 1: AES-GCM ----------------------------------

def enc_gcm(key, pt, nonce):
    """Šifrira z AES-GCM; tajnopis ima na koncu 16-bajtno značko."""
    aesgcm = AESGCM(key)                                        # objekt AES-GCM s ključem
    ct = aesgcm.encrypt(nonce, pt, None)                        # (nonce, čistopis, AAD = None) -> tajnopis + značka
    return ct                                                   # vrnemo tajnopis


def dec_gcm(key, ct, nonce):
    """Preveri značko in dešifrira AES-GCM."""
    aesgcm = AESGCM(key)                                        # objekt AES-GCM
    try:
        return aesgcm.decrypt(nonce, ct, None)                  # preveri značko in dešifrira
    except cryptography.exceptions.InvalidTag:                  # značka ni veljavna (spremenjen tajnopis/napačen ključ)
        print("napacna znacka")                                 # izpišemo opozorilo (funkcija vrne None)


# ---------------------------------- NALOGA 3: IZPELJAVA KLJUČA IZ GESLA (PBKDF2) ----------------------------------
# (POZOR: ime gen_key je enako kot v vaji 2 - ta definicija prekrije prejšnjo.)

def gen_key(password, salt, iterations=1000000):
    """Iz gesla s PBKDF2-HMAC-SHA256 izpelje 16-bajtni ključ."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=salt, iterations=iterations)  # SHA256, 16 B, sol, iteracije
    geslo = password.encode("utf-8")                            # geslo (niz) -> bajti
    kljuc = kdf.derive(geslo)                                   # izpeljemo ključ
    return kljuc                                                # vrnemo ključ


# ---------------------------------- NALOGA 4: TELEFONSKI IMENIK (6pb.py) ----------------------------------
# Datoteka = SOL (16 B) || IV (16 B) || TAJNOPIS + ZNAČKA

def load_phone_book(file: str, geslo) -> dict[str, str]:
    """Prebere in dešifrira imenik; ključ izpelje iz gesla in soli iz datoteke."""
    try:
        with open(file, 'br') as h:                             # binarno branje
            data = h.read()                                     # vsi bajti

        sol, iv, ct = data[:16], data[16:32], data[32:]         # razčlenimo: sol, IV, tajnopis+značka

        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=sol, iterations=1000000)  # enaki parametri kot pri shranjevanju
        kljuc = kdf.derive(geslo.encode("utf-8"))               # isto geslo + ista sol -> isti ključ
        aesgcm = AESGCM(kljuc)                                  # AES-GCM s tem ključem
        try:
            return json.loads(aesgcm.decrypt(iv, ct, None).decode("utf-8"))  # dešifriramo -> niz -> slovar
        except InvalidTag:                                      # napačno geslo ali spremenjena datoteka
            print("napacna znacka")                             # (funkcija vrne None)

    except (FileNotFoundError, json.JSONDecodeError):           # datoteke ni / vsebina ni JSON
        print(f"Could not load {file}, creating an empty phone book.")
        return {}                                               # prazen imenik


def save_phone_book(phone_book: dict[str, str], file: str, geslo):
    """Šifrira imenik z AES-GCM (ključ iz gesla) in ga shrani kot SOL || IV || CT."""
    pt = json.dumps(phone_book).encode("utf8")                  # slovar -> JSON niz -> bajti
    iv = os.urandom(16)                                         # nov naključen IV
    sol = os.urandom(16)                                        # nova naključna sol
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=sol, iterations=1000000)  # PBKDF2
    kljuc = kdf.derive(geslo.encode("utf-8"))                   # ključ iz gesla
    aesgcm = AESGCM(kljuc)                                      # AES-GCM
    ct = aesgcm.encrypt(iv, pt, None)                           # tajnopis + značka

    with open(file, 'wb') as h:                                 # binarno pisanje
        h.write(sol + iv + ct)                                  # sol || IV || tajnopis (gesla ne shranimo)


def add_contact(phone_book, name, number):
    """Doda kontakt v imenik."""
    phone_book[name] = number                                   # ime -> številka
    print(f'Contact {name} added with number {number}.')


def search_contact(phone_book, query):
    """Izpiše kontakte, katerih ime vsebuje iskani niz."""
    hits = [(name, number) for name, number in phone_book.items() if name.find(query) != -1]  # find != -1 -> vsebuje

    if hits:                                                    # našli vsaj enega
        print(f"Found {len(hits)} hits:")
        for name, number in hits:
            print(f"- {name}: {number}")
    else:                                                       # nič zadetkov
        print(f"No entries for query '{query}'")


# ---------------------------------- NALOGA 6: FERNET ----------------------------------
# Ključ (base64url, 32 B): prvih 16 B = ključ za HMAC, drugih 16 B = ključ za AES-128-CBC
# Žeton (base64url): 0x80 || čas (8 B) || IV (16 B) || tajnopis || HMAC-SHA256 (32 B)

def fernet_gen_key():
    """Ustvari Fernet ključ: 32 naključnih bajtov v base64url."""
    return base64.urlsafe_b64encode(os.urandom(32))             # naključni bajti -> base64url


def fernet_encrypt(key, message):
    """Šifrira sporočilo v Fernet žeton."""
    kljuc_bajti = base64.urlsafe_b64decode(key)                 # base64url -> 32 surovih bajtov
    k_hmac = kljuc_bajti[:16]                                   # ključ za HMAC
    k_enc = kljuc_bajti[16:]                                    # ključ za AES
    verzija = b'\x80'                                           # verzija je vedno 0x80
    cas = int(time.time())                                      # trenutni čas v sekundah
    cas_bajti = struct.pack(">Q", cas)                          # 8 bajtov, big-endian (">"), nepredznačeno ("Q")
    iv = os.urandom(16)                                         # naključen IV

    sifra = Cipher(algorithms.AES(k_enc), modes.CBC(iv))        # AES-128-CBC
    sifrirnik = sifra.encryptor()                               # šifrirnik

    dolzina_podloge = 16 - (len(message) % 16)                  # PKCS7: koliko bajtov manjka do večkratnika 16 (1..16)
    podlozeno = message + bytes([dolzina_podloge]) * dolzina_podloge  # dodamo toliko bajtov z vrednostjo dolžine

    ct = sifrirnik.update(podlozeno) + sifrirnik.finalize()     # šifriramo

    za_overiti = verzija + cas_bajti + iv + ct                  # vse, kar overimo s HMAC
    hmac_objekt = hmac.HMAC(k_hmac, hashes.SHA256())            # HMAC-SHA256
    hmac_objekt.update(za_overiti)                              # dodamo podatke
    znacka = hmac_objekt.finalize()                             # značka (32 B)

    token = base64.urlsafe_b64encode(za_overiti + znacka)       # vse skupaj kodiramo v base64url
    return token                                                # vrnemo žeton


def fernet_decrypt(key, token):
    """Preveri in dešifrira Fernet žeton (brez preverjanja časa)."""
    kljuc_bajti = base64.urlsafe_b64decode(key)                 # ključ -> bajti
    token_bajti = base64.urlsafe_b64decode(token)               # žeton -> bajti
    k_hmac = kljuc_bajti[:16]                                   # ključ za HMAC
    k_enc = kljuc_bajti[16:]                                    # ključ za AES

    verzija, cas, iv, ct, znacka = token_bajti[0:1], token_bajti[1:9], token_bajti[9:25], token_bajti[25:-32], token_bajti[-32:]  # razčlenimo
    brez_znacke = token_bajti[:-32]                             # vse razen zadnjih 32 bajtov (to je bilo overjeno)
    if verzija != b'\x80':                                      # napačna verzija
        raise InvalidToken                                      # neveljaven žeton

    hmac_objekt = hmac.HMAC(k_hmac, hashes.SHA256())            # HMAC-SHA256
    hmac_objekt.update(brez_znacke)                             # dodamo overjeni del
    try:
        hmac_objekt.verify(znacka)                              # preverimo značko (konstantni čas)
    except InvalidSignature:                                    # neveljavna značka
        raise InvalidToken                                      # neveljaven žeton

    sifra = Cipher(algorithms.AES(k_enc), modes.CBC(iv))        # AES-128-CBC
    desifrirnik = sifra.decryptor()                             # dešifrirnik
    podlozen = desifrirnik.update(ct) + desifrirnik.finalize()  # dešifriramo (še s podlogo)
    dolzina_podloge = podlozen[-1]                              # zadnji bajt pove dolžino podloge
    pt = podlozen[:-dolzina_podloge]                            # odrežemo podlogo
    return pt                                                   # vrnemo čistopis
