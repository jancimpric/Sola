"""
=====================================================================================
 K1 - RAZLAGA FUNKCIJ IZ VAJ 1-6 (Python)
=====================================================================================
Koda je ista kot v rešitvah zvezkov (1assignments ... 6assignments) in v 6pb.py.
Spremenjena so le imena spremenljivk (da je lažje razumeti), dodani pa so komentarji.

Pri vsaki funkciji je zapisano:
    OPIS          - kaj funkcija/šifra naredi in kaj (ne) zagotavlja (povzeto po prosojnicah)
    IMPORTI       - kateri importi so potrebni, če funkcijo kopiraš samostojno
    DOKUMENTACIJA - povezava do uradne dokumentacije

POZOR: nekatere funkcije imajo v različnih vajah ISTO ime (xor_bytes, change_ct, gen_key).
Če uvoziš celotno datoteko, kasnejša definicija prekrije prejšnjo - pri vsaki je to označeno.

OSNOVNI POJMI (prosojnice 1-4):
  - Simetrična šifra (E, D) nad (K, M, C):  D(k, E(k, m)) = m.
  - Kerckhoffsovo načelo: varnost temelji SAMO na tajnosti ključa, algoritem je javen.
  - Pasivni napadalec = prisluškovalec (le bere tajnopise).
    Aktivni napadalec = lahko tudi spreminja/vstavlja tajnopise (npr. Nandi v FMTP).
  - Popolna tajnost (Shannon): tajnopis ne razkrije NIČESAR o čistopisu, tudi pri neomejeni moči.
  - Semantična varnost: učinkovit napadalec iz tajnopisa ne razbere ničesar (šibkejše od popolne tajnosti).
  - Varnost CPA (večkratna semantična varnost): varno, tudi ko z ISTIM ključem šifriramo več sporočil
    -> šifriranje mora biti slučajnostno (naključen IV) ali z vrednostjo NONCE.
  - Celovitost: zaznamo, če se je podatek spremenil. Celovitost NE nudi tajnosti.
  - Overjeno šifriranje (AE) = varnost CPA + celovitost tajnopisa  ->  varno tudi zoper CCA (aktivne napadalce).
"""

# =====================================================================================
#  VSI IMPORTI NA ENEM MESTU (pri vsaki funkciji so ponovljeni tisti, ki jih potrebuje)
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
#  VAJA 1: ZGODOVINSKE ŠIFRE                         (prosojnice: 1-zgodovina.pdf)
# #####################################################################################
#  Vse zgodovinske šifre so ZLOMLJENE in niso varne za uporabo. Pomembne so za načela:
#  Kerckhoffsovo načelo in načelo zadosti velikega prostora ključev (POTREBEN, ne pa ZADOSTEN pogoj).

# ---------------------------------- POMOŽNE FUNKCIJE ----------------------------------

ALPHABET = 'abcčdefghijklmnoprsštuvzž '   # abeceda Σ: male slovenske črke + presledek (|Σ| = 26)


def normalize(msg):
    """
    OPIS:     Iz niza odstrani vse znake, ki niso v abecedi (velike črke spremeni v male,
              več presledkov/novih vrstic združi v en presledek).
    IMPORTI:  /  (potrebuje globalno spremenljivko ALPHABET)
    """
    msg = " ".join(msg.lower().split())                 # male črke; vsi presledki/nove vrstice -> en presledek
    return "".join(x for x in msg if x in ALPHABET)     # obdržimo le znake, ki so v abecedi


def valid_input(data):
    """
    OPIS:     Vrne True, če so vsi znaki niza v abecedi.
    IMPORTI:  /  (potrebuje ALPHABET)
    """
    return all(x in ALPHABET for x in data)             # all() -> True, če pogoj velja za vsak znak


def gen_substitution_key():
    """
    OPIS:     Ustvari naključen ključ za zamenjalno šifro: slovar {črka: zamenjava} = permutacija abecede.
              (random NI kriptografsko varen generator - za vajo je dovolj.)
    IMPORTI:  import random
    DOKUMENTACIJA: https://docs.python.org/3/library/random.html#random.sample
    """
    return dict(zip(ALPHABET, random.sample(ALPHABET, len(ALPHABET))))  # pari (črka, premešana črka) -> slovar


def load(filename):
    """
    OPIS:     Prebere besedilno datoteko (UTF-8) in vrne njeno vsebino kot niz.
    IMPORTI:  /
    DOKUMENTACIJA: https://docs.python.org/3/library/functions.html#open
    """
    with open(filename, encoding="utf-8") as h:         # odpremo datoteko v kodiranju UTF-8
        return h.read()                                 # vrnemo celotno vsebino

# Uporaba v zvezku (statistika slovenščine za napade):
#   slovenian_corpus = normalize(load("data/oz.txt") + " " + load("data/zs.txt") + ...)
#   freqs_slovene = Counter(slovenian_corpus)                                  # absolutne frekvence
#   total = sum(freqs_slovene.values())                                        # število vseh znakov
#   relative_freqs_slovene = {k: v / total for k, v in freqs_slovene.items()}  # relativne frekvence
#   (Counter: https://docs.python.org/3/library/collections.html#collections.Counter)


# ---------------------------------- NALOGA 1: ZAMIČNA ŠIFRA ----------------------------------
#  ZAMIČNA (Cezarjeva) ŠIFRA:  c[i] = Ind^-1( (Ind(m[i]) + Ind(k)) mod |Σ| )
#  Ključ je ENA črka. NI VARNA: prostor ključev je premajhen (|K| = 26) -> napad s surovo silo.
#  Ni popolno tajna. Ohranja frekvence črk.
#  DOKUMENTACIJA: prosojnice 1-zgodovina.pdf ; https://en.wikipedia.org/wiki/Caesar_cipher

def enc_shift(key, pt):
    """
    OPIS:     Šifriranje z zamično šifro: vsako črko zamakne za Ind(key) mest po abecedi.
    IMPORTI:  /  (potrebuje ALPHABET)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Caesar_cipher
    """
    ct = ""                                                                     # ustvarimo prazen tajnopis
    for crka in pt:                                                             # za vsako črko v čistopisu
        nov_indeks = (ALPHABET.index(crka) + ALPHABET.index(key)) % len(ALPHABET)  # indeks črke + zamik, po modulu 26
        ct += ALPHABET[nov_indeks]                                              # dodamo zamaknjeno črko tajnopisu
    return ct                                                                   # vrnemo tajnopis (niz)


def dec_shift(key, ct):
    """
    OPIS:     Dešifriranje z zamično šifro: vsako črko zamakne NAZAJ za Ind(key) mest.
    IMPORTI:  /  (potrebuje ALPHABET)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Caesar_cipher
    """
    pt = ""                                                                     # ustvarimo prazen čistopis
    for crka in ct:                                                             # za vsako črko v tajnopisu
        nov_indeks = (ALPHABET.index(crka) - ALPHABET.index(key)) % len(ALPHABET)  # odštejemo zamik (Python % je vedno >= 0)
        pt += ALPHABET[nov_indeks]                                              # dodamo originalno črko
    return pt                                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 2: VIGENERJEVA ŠIFRA ----------------------------------
#  VIGENERJEVA ŠIFRA: ključ je beseda dolžine q; če q < n, ga s ponavljanjem podaljšamo na n.
#  Vsak znak m[i] šifriramo z zamično šifro s ključem k[i mod q].
#  NI VARNA: ko poznamo q, je vsak q-ti znak navadna zamična šifra -> frekvenčna analiza.
#  DOKUMENTACIJA: prosojnice 1-zgodovina.pdf ; https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher

def enc_vigenere(key, pt):
    """
    OPIS:     Šifriranje z Vigenerjevo šifro (zamična šifra s ponavljajočim se ključem).
    IMPORTI:  /  (potrebuje enc_shift in ALPHABET)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher
    """
    ct = ""                                                     # prazen tajnopis
    podaljsan_kljuc = ""                                        # ključ, podaljšan na dolžino čistopisa
    for i in range(len(pt)):                                    # za vsako pozicijo čistopisa
        podaljsan_kljuc += key[i % len(key)]                    # ključ ponavljamo: k[0], k[1], ..., k[q-1], k[0], ...
    for i in range(len(pt)):                                    # za vsako pozicijo čistopisa
        ct += enc_shift(podaljsan_kljuc[i], pt[i])              # i-to črko zamaknemo z i-to črko ključa
    return ct                                                   # vrnemo tajnopis


def dec_vigenere(key, ct):
    """
    OPIS:     Dešifriranje z Vigenerjevo šifro.
    IMPORTI:  /  (potrebuje dec_shift in ALPHABET)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher
    """
    pt = ""                                                     # prazen čistopis
    podaljsan_kljuc = ""                                        # ključ, podaljšan na dolžino tajnopisa
    for i in range(len(ct)):                                    # za vsako pozicijo tajnopisa
        podaljsan_kljuc += key[i % len(key)]                    # ključ ponavljamo
    for i in range(len(ct)):                                    # za vsako pozicijo tajnopisa
        pt += dec_shift(podaljsan_kljuc[i], ct[i])              # i-to črko odzamaknemo z i-to črko ključa
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 3: ZAMENJALNA ŠIFRA ----------------------------------
#  ZAMENJALNA ŠIFRA: ključ je poljubna permutacija abecede. |K| = 26! ≈ 4·10^26 (≈ 88 bitov) -
#  prevelik za surovo silo, a šifra vseeno NI VARNA: ohranja frekvence črk -> frekvenčna analiza.
#  Nauk: velik prostor ključev je potreben, ni pa zadosten pogoj za varnost.
#  DOKUMENTACIJA: prosojnice 1-zgodovina.pdf ; https://en.wikipedia.org/wiki/Substitution_cipher

def enc_substitution(key, pt):
    """
    OPIS:     Šifriranje z zamenjalno šifro: vsak znak zamenja s key[znak].
    IMPORTI:  /
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Substitution_cipher
    """
    ct = ""                                                     # prazen tajnopis
    for crka in pt:                                             # za vsako črko čistopisa
        ct += key[crka]                                         # v slovarju poiščemo zamenjavo
    return ct                                                   # vrnemo tajnopis


def dec_substitution(key, ct):
    """
    OPIS:     Dešifriranje z zamenjalno šifro: uporabi INVERZNO permutacijo
              (za vsak znak tajnopisa poišče ključ slovarja, ki ima to vrednost).
    IMPORTI:  /
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Substitution_cipher
    """
    pt = ""                                                     # prazen čistopis
    for crka in ct:                                             # za vsako črko tajnopisa
        kandidati = [k for k, val in key.items() if val == crka]  # vse črke, ki se zamenjajo v to črko (le ena)
        pt += kandidati[0]                                      # vzamemo prvo (edino)
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 4: SUROVA SILA NA ZAMIČNO ŠIFRO ----------------------------------

def bf_shift(ct):
    """
    OPIS:     Napad s surovo silo (angl. brute force) na zamično šifro: tajnopis dešifrira z VSEMI
              26 ključi. Vrne seznam parov (ključ, čistopis); uporabnik sam izbere smiselnega.
              Deluje, ker je prostor ključev majhen.
    IMPORTI:  /  (potrebuje dec_shift in ALPHABET)
    """
    rezultati = []                                              # seznam vseh poskusov
    for kljuc in ALPHABET:                                      # vsaka črka abecede je možen ključ (26 ključev)
        rezultati.append((kljuc, dec_shift(kljuc, ct)))         # shranimo par (ključ, dešifrirano besedilo)
    return rezultati                                            # uporabnik sam izbere smiselnega


# ---------------------------------- NALOGA 5.1: STATISTIKA CHI^2 ----------------------------------

def chi_sqr(f, p):
    """
    OPIS:     Statistika chi^2 - meri, kako podobna je porazdelitev znakov v besedilu porazdelitvi jezika.
                  chi^2 = vsota (f_i - E_i)^2 / E_i,   E_i = N * p_i  (pričakovano število pojavitev)
              f = ABSOLUTNE frekvence v besedilu, p = RELATIVNE frekvence jezika.
              Manjša vrednost = besedilo bolj podobno slovenščini = verjetno pravi ključ.
    IMPORTI:  /
    DOKUMENTACIJA: prosojnice 1-zgodovina.pdf ; https://en.wikipedia.org/wiki/Chi-squared_test
    """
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
    """
    OPIS:     Avtomatiziran napad na zamično šifro: dešifrira z vsemi ključi in vrne par (ključ, čistopis)
              z NAJMANJŠIM chi^2 (porazdelitev najbolj podobna slovenščini).
    IMPORTI:  from collections import Counter   (potrebuje še bf_shift, chi_sqr)
    DOKUMENTACIJA: https://docs.python.org/3/library/collections.html#collections.Counter
    """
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

def bf_vigenere(klen, ct, rel_freqs):
    """
    OPIS:     Napad na Vigenerjevo šifro pri ZNANI dolžini ključa klen: tajnopis razdeli na klen
              podtajnopisov (znaki i, i+klen, i+2klen, ...). Vsak je šifriran z isto črko -> zamična šifra,
              ki jo zlomimo z bf_shift_auto. Črke ključa združimo in dešifriramo celoten tajnopis.
    IMPORTI:  /  (potrebuje bf_shift_auto, dec_vigenere)
    DOKUMENTACIJA: prosojnice 1-zgodovina.pdf (Napad na Vigenerjevo šifro)
    """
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
    """
    OPIS:     Napad na Vigenerjevo šifro pri NEZNANI dolžini ključa: preizkusi vse dolžine 1..q_max,
              za vsako izvede bf_vigenere in vrne rezultat z najmanjšim chi^2.
    IMPORTI:  from collections import Counter   (potrebuje še bf_vigenere, chi_sqr)
    DOKUMENTACIJA: prosojnice 1-zgodovina.pdf
    """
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
#  VAJA 2: ENKRATNA PODLOGA (OTP)                    (prosojnice: 2-ps-otp.pdf)
# #####################################################################################
#  POSTROJ PODATKOV: moderne šifre delujejo na bajtih, zato podatke pretvorimo:
#     "niz".encode("utf8") -> bajti   ("č" v UTF-8 = 2 bajta; ASCII šumnikov ne zna -> UnicodeEncodeError)
#     bajti.decode("utf8") -> niz;   bajti.hex();   bytes.fromhex("..")
#     (100).to_bytes(1, 'big');   int.from_bytes(b, 'big');   ord('d') = 100;   chr(100) = 'd'
#  DOKUMENTACIJA: https://docs.python.org/3/library/stdtypes.html#bytes
#                 https://docs.python.org/3/library/stdtypes.html#int.to_bytes

def gen_key(length):
    """
    OPIS:     Vrne naključni niz bajtov podane dolžine (kriptografsko varen generator).
              (POZOR: vaja 6 ima drugo funkcijo z istim imenom, ki jo prekrije.)
    IMPORTI:  import secrets
    DOKUMENTACIJA: https://docs.python.org/3/library/secrets.html#secrets.token_bytes
    """
    return secrets.token_bytes(length)                          # kriptografsko varni naključni bajti


# ---------------------------------- NALOGA 2: XOR ----------------------------------

def xor_bytes(s1: bytes, s2: bytes) -> bytes:
    """
    OPIS:     Ekskluzivna disjunkcija (XOR, ⊕) po bajtih, po skupni (krajši) dolžini.
              Lastnosti: x ⊕ x = 0, x ⊕ 0 = x -> (m ⊕ k) ⊕ k = m. Če je Y enakomerno porazdeljen,
              je X ⊕ Y tudi enakomerno porazdeljen (osnova OTP).
    IMPORTI:  /
    DOKUMENTACIJA: https://docs.python.org/3/reference/expressions.html#binary-bitwise-operations
    """
    rezultat = []                                               # seznam rezultatov XOR
    if len(s2) < len(s1):                                       # če je s2 krajši
        for i in range(len(s2)):                                # gremo do dolžine s2
            rezultat.append(s1[i] ^ s2[i])                      # ^ = XOR istoležnih bajtov
    else:                                                       # sicer je s1 krajši ali enak
        for i in range(len(s1)):                                # gremo do dolžine s1
            rezultat.append(s1[i] ^ s2[i])                      # XOR istoležnih bajtov
    return bytes(rezultat)                                      # seznam števil -> bytes


# ---------------------------------- NALOGA 3: OTP ----------------------------------
#  ENKRATNA PODLOGA (one-time pad):  E(k, m) = m ⊕ k,   D(k, c) = c ⊕ k
#  + POPOLNO TAJNA (Shannon) - tudi napadalec z neomejeno računsko močjo ne izve nič o čistopisu.
#  - Ključ mora biti (1) pravi naključen, (2) vsaj tako dolg kot sporočilo, (3) uporabljen SAMO ENKRAT.
#    Shannonov izrek: popolna tajnost zahteva |K| >= |M| (dolgi ključi -> nepraktično).
#  - Večkratna (dvojna) podloga: c1 ⊕ c2 = m1 ⊕ m2 -> napadalec razbere čistopise.
#  - NE ZAGOTAVLJA CELOVITOSTI (gnetljivost): c ⊕ p -> po dešifriranju m ⊕ p.
#  DOKUMENTACIJA: prosojnice 2-ps-otp.pdf ; https://en.wikipedia.org/wiki/One-time_pad

def enc_otp(key: bytes, pt: bytes) -> bytes:
    """
    OPIS:     Šifrirni algoritem enkratne podloge: c = k ⊕ m. Ključ je lahko daljši od sporočila.
              Popolno tajna, a ne zagotavlja celovitosti; ključ se sme uporabiti le enkrat.
    IMPORTI:  /  (potrebuje xor_bytes)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/One-time_pad
    """
    return xor_bytes(key, pt)                                   # rezultat ima dolžino krajšega (sporočila)


def dec_otp(key: bytes, ct: bytes) -> bytes:
    """
    OPIS:     Dešifrirni algoritem enkratne podloge: m = k ⊕ c (XOR je sam sebi inverz).
    IMPORTI:  /  (potrebuje xor_bytes)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/One-time_pad
    """
    return xor_bytes(key, ct)                                   # ista operacija kot šifriranje


# ---------------------------------- NALOGA 4: PRIMER ŠIFRIRANJA/DEŠIFRIRANJA ----------------------------------

def example_enc() -> bytes:
    """
    OPIS:     Šifrira 'Enkratna podloga je popolno tajna šifra.' z danim ključem (hex -> bajti).
    IMPORTI:  /  (potrebuje enc_otp)
    DOKUMENTACIJA: https://docs.python.org/3/library/stdtypes.html#bytes.fromhex
    """
    kljuc = bytes.fromhex('3d26ebcbc0b2ad0d15c6be1f6259fd89495451fc2245cd8dad40c480a87bbb3a7525a9ba4abb930417')  # hex -> bajti
    sporocilo = "Enkratna podloga je popolno tajna šifra."  # čistopis kot niz
    sporocilo_bajti = sporocilo.encode("utf8")              # niz -> bajti (š zasede 2 bajta)
    return enc_otp(kljuc, sporocilo_bajti)                  # vrnemo tajnopis


def example_dec() -> bytes:
    """
    OPIS:     Dešifrira dani tajnopis z istim ključem.
    IMPORTI:  /  (potrebuje dec_otp)
    """
    kljuc = bytes.fromhex('3d26ebcbc0b2ad0d15c6be1f6259fd89495451fc2245cd8dad40c480a87bbb3a7525a9ba4abb930417')  # ključ
    ct = bytes.fromhex('784880b9a1c6c36c35b6d17b0e369ae8693e34dc522abde2c12eaba0dc1ad15414056c1b23dde16539')     # tajnopis
    return dec_otp(kljuc, ct)                               # vrnemo čistopis (bajti; .decode("utf8") -> niz)


# ---------------------------------- NALOGA 5: NAPAD NA VEČKRATNO PODLOGO ----------------------------------
#  DVOJNA PODLOGA: isti ključ za več sporočil -> c1 ⊕ c2 = m1 ⊕ m2 (ključ izgine).
#  Trik: presledek (0x20) ⊕ črka = črka z zamenjano velikostjo (>= 65); črka ⊕ črka < 32.
#  Primeri iz prakse (prosojnice 3): projekt Venona, Microsoft PPTP, WEP.

def dec_otp_partial(key: bytes, ct: bytes) -> bytes:
    """
    OPIS:     Delno dešifriranje: dešifrira le znake, kjer bajt ključa ni 0 (ni znan) - tam vstavi '*'.
    IMPORTI:  /
    """
    pt = []                                                 # seznam bajtov čistopisa
    for i in range(len(key)):                               # za vsako pozicijo ključa
        if key[i] == 0:                                     # bajt ključa ni znan
            pt.append(ord("*"))                             # vstavimo kodo znaka '*'
        else:                                               # bajt ključa je znan
            pt.append(key[i] ^ ct[i])                       # normalno dešifriramo
    return bytes(pt)                                        # seznam -> bytes


def load_cts():
    """
    OPIS:     Prebere 10 tajnopisov data/ct_0.bin ... data/ct_9.bin (binarno).
    IMPORTI:  /
    DOKUMENTACIJA: https://docs.python.org/3/library/functions.html#open
    """
    cipher_texts = []                                       # seznam tajnopisov
    for i in range(10):                                     # datoteke 0..9
        with open(f"data/ct_{i}.bin", "rb") as h:           # "rb" = branje v binarnem načinu
            cipher_texts.append(h.read())                   # dodamo vse bajte datoteke
    return cipher_texts                                     # vrnemo seznam


def multiple_xor(pos: int, cts: list[bytes]) -> int:
    """
    OPIS:     Ugotovi bajt ključa na poziciji pos: išče tajnopis, ki ima na pos presledek
              (njegov XOR z vsemi istoležnimi bajti drugih tajnopisov je 0 ali >= 65).
              Tedaj k[pos] = c[pos] ⊕ ' '. Če ga ne najde, vrne 0.
    IMPORTI:  /
    """
    for c1 in cts:                                          # vsak tajnopis je kandidat, da ima na pos presledek
        kandidat = c1[pos]                                  # bajt kandidata na poziciji pos
        vsi_ustrezajo = all(kandidat ^ c2[pos] == 0 or kandidat ^ c2[pos] > 64 for c2 in cts)  # XOR z vsemi: 0 ali >= 65
        if vsi_ustrezajo:                                   # kandidat ima res presledek
            return kandidat ^ ord(" ")                      # c = k ⊕ ' '  ->  k = c ⊕ ' '
    return 0                                                # nihče ni ustrezal -> bajt neznan


def guess_key(cipher_texts: list[bytes]) -> bytearray:
    """
    OPIS:     Ugotovi ključ po pozicijah z multiple_xor (neznani bajti so 0).
              Vrne bytearray (spremenljiv), da lahko bajte kasneje ročno popravimo.
    IMPORTI:  /  (potrebuje multiple_xor)
    DOKUMENTACIJA: https://docs.python.org/3/library/stdtypes.html#bytearray
    """
    kljuc = []                                              # bajti ključa
    for i in range(len(cipher_texts[0])):                   # za vsako pozicijo (vsi tajnopisi so enako dolgi)
        kljuc.append(multiple_xor(i, cipher_texts))         # poskusimo ugotoviti bajt ključa
    return bytearray(kljuc)                                 # bytearray, da lahko kasneje ročno spreminjamo


def display_ciphertexts(key: bytes, cipher_texts: list[bytes]):
    """
    OPIS:     Izpiše vse tajnopise, delno dešifrirane z danim ključem.
    IMPORTI:  /  (potrebuje dec_otp_partial)
    """
    for c in cipher_texts:                                  # za vsak tajnopis
        print(dec_otp_partial(key, c).decode("ascii"))      # dešifriramo, pretvorimo v niz in izpišemo


def complete_key(cipher_texts: list[bytes]) -> bytearray:
    """
    OPIS:     Vrne celoten 109-bajtni ključ: manjkajoče bajte smo ugotovili ročno iz smisla besedila.
              Če vemo, da je v tajnopisu cts[t] na poziciji p črka X: k[p] = ord(X) ⊕ cts[t][p].
    IMPORTI:  /  (potrebuje guess_key)
    """
    cts = cipher_texts                                      # krajše ime
    gk = guess_key(cipher_texts)                            # avtomatsko ugotovljen delni ključ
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
#  GNETLJIVOST (malleability): napadalec spremeni tajnopis c' = c ⊕ p, prejemnik dobi m' = m ⊕ p
#  in tega NE zazna. Z znanim delom čistopisa (naslov prejemnika) ga lahko predvidljivo spremeni.

def change_ct(ct: bytes, new_email: str) -> bytes:
    """
    OPIS:     Napad na gnetljivost OTP (aktivni napadalec Nandi): brez ključa spremeni prejemnika.
              p = star_naslov ⊕ nov_naslov;  c' = c ⊕ p  ->  D(k, c') = nov_naslov || ostanek.
              (Različica iz vaje 2 - z izpisi; vaja 4 ima enako funkcijo, ki to prekrije.)
    IMPORTI:  /  (potrebuje xor_bytes)
    """
    bor_mail = list("bor@student.uni-lj.si".encode("utf8"))        # znan začetek čistopisa kot seznam bajtov
    nov_mail = list(new_email.encode("utf8"))                       # nov naslov kot seznam bajtov
    if len(nov_mail) < len(bor_mail):                               # če je nov naslov krajši
        for i in range(len(bor_mail) - len(nov_mail)):              # razliko v dolžini
            nov_mail.append(ord(" "))                               # zapolnimo s presledki (strežnik jih odstrani)
    razlika = xor_bytes(bor_mail, nov_mail)                         # star ⊕ nov
    nov_ct = bytearray(ct)                                          # spremenljiva kopija tajnopisa
    for i in range(len(bor_mail)):                                  # samo prva vrstica (naslov prejemnika)
        nov_ct[i] = nov_ct[i] ^ razlika[i]                          # c ⊕ star ⊕ nov

    print(ct)                                                       # izpis originalnega tajnopisa
    print(nov_ct)                                                   # izpis spremenjenega (bytearray)
    print(bytes(nov_ct))                                            # izpis spremenjenega (bytes)
    return bytes(nov_ct)                                            # vrnemo spremenjen tajnopis


# #####################################################################################
#  VAJA 3: PSEVDONAKLJUČNI GENERATORJI IN TOKOVNE ŠIFRE     (prosojnice: 3-sc-ss.pdf)
# #####################################################################################
#  PSEVDONAKLJUČNI GENERATOR (PRG): deterministični algoritem G, ki iz kratkega semena ustvari
#  dolg niz, ki "izgleda naključno". Minimalna lastnost varnega PRG: NEPREDVIDLJIVOST.
#  Varen PRG: noben učinkovit razlikovalec A nima nezanemarljive prednosti
#      Adv_PRG[A, G] = | Pr[A(G(k)) = 1] - Pr[A(r) = 1] |.
#  TOKOVNA ŠIFRA: E(k, m) = G(k) ⊕ m,  D(k, c) = G(k) ⊕ c  (OTP z psevdonaključno podlogo).
#  + Če je G varen PRG, je tokovna šifra SEMANTIČNO VARNA (enkratno) - NI pa popolno tajna (kratek ključ).
#  - Ključ se ne sme ponoviti (dvojna podloga), NE zagotavlja celovitosti (gnetljivost).
#  Praktične tokovne šifre: ChaCha20, Salsa20 (zastarele: RC4, A5/1 ...).
#  DOKUMENTACIJA: prosojnice 3-sc-ss.pdf ; https://en.wikipedia.org/wiki/Stream_cipher

# ---------------------------------- NALOGA 1.1: PONAVLJALEC SEMENA ----------------------------------

def G_repeat(seed: bytes, n: int) -> bytes:
    """
    OPIS:     Ponavljalec semena G_Repeat: seed || seed || ... odrezan na n bajtov.
              ZELO slab PRG - izhod je periodičen in predvidljiv.
    IMPORTI:  /
    """
    izhod = []                                                  # izhodni bajti
    if n == 0:                                                  # zahtevanih 0 bajtov
        return b''                                              # vrnemo prazne bajte
    for i in range(n):                                          # za vsak izhodni bajt
        izhod.append(seed[i % len(seed)])                       # i-ti bajt = seed[i mod dolžina semena]
    return bytes(izhod)                                         # seznam -> bytes


# ---------------------------------- NALOGA 1.2: LCG ----------------------------------
#  LCG (generator linearnih kongruenc): X_{n+1} = (a·X_n + c) mod m.
#  Učinkovit in z dobrimi parametri ima polno periodo, a je NEPRIMEREN ZA KRIPTOGRAFIJO:
#  iz nekaj zaporednih izhodov ga enostavno predvidimo (tudi brez poznavanja parametrov),
#  zaporedja so korelirana. (java.util.Random je tudi LCG -> v Javi uporabi SecureRandom.)
#  DOKUMENTACIJA: https://en.wikipedia.org/wiki/Linear_congruential_generator

def G_lcg32(seed: bytes, n: int) -> bytes:
    """
    OPIS:     32-bitni LCG z a = 1664525, c = 1013904223, m = 2^32.
              X_0 = seme (big-endian) mod 2^32; izhod = X_1 || X_2 || ... (vsak po 4 bajte big-endian).
              Seme X_0 NI del izhoda.
    IMPORTI:  /
    DOKUMENTACIJA: https://docs.python.org/3/library/stdtypes.html#int.from_bytes
    """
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
    """
    OPIS:     Referenčni PRG: SHA-256 v števčnem načinu, izhod = SHA256(0 || seme) || SHA256(1 || seme) || ...
              Razlikovalci pri njem ne zaznajo vzorca (to sicer še ni dokaz varnosti).
    IMPORTI:  import hashlib
    DOKUMENTACIJA: https://docs.python.org/3/library/hashlib.html
    """
    res = bytearray()                                           # izhod
    i = 0                                                       # števec
    while len(res) < n:                                         # dokler nimamo dovolj bajtov
        res += hashlib.sha256(i.to_bytes(8, "big") + seed).digest()  # dodamo 32 bajtov zgostitve
        i += 1                                                  # povečamo števec
    return bytes(res)[:n]                                       # odrežemo na n bajtov


# ---------------------------------- OGRODJE ZA MERJENJE PREDNOSTI (podano) ----------------------------------

def adv_prg(A: Callable[[bytes], int], G: Callable[[bytes, int], bytes], n: int, trials: int = 400) -> float:
    """
    OPIS:     Empirična (Monte Carlo) ocena prednosti razlikovalca A proti generatorju G:
                  Adv ≈ | Pr[A(G(k, n)) = 1] - Pr[A(r) = 1] |
              Velika prednost = A loči G od pravih naključnih vrednosti = G ni varen.
              Majhna izmerjena prednost še NE pomeni, da je G varen (le ta test ga ne zazna).
    IMPORTI:  import secrets
              from typing import Callable
    DOKUMENTACIJA: https://docs.python.org/3/library/secrets.html
    """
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
    """
    OPIS:     Monobitni razlikovalec: v naključnem nizu je enic in ničel približno enako.
              Vrne 1, če |N1 - N0| < 10·sqrt(N) (ni odstopanja), sicer 0. Za prazen vhod 0.
              Ne zazna periodičnih nizov z uravnoteženimi biti (npr. 0x55 = 01010101).
    IMPORTI:  import math
    DOKUMENTACIJA: https://docs.python.org/3/library/math.html#math.sqrt
    """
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

def A_alternate_even_odd(data: bytes) -> int:
    """
    OPIS:     Razlikovalec za LCG: pri m = 2^w ter lihih a in c velja X_{i+1} mod 2 = (X_i + 1) mod 2,
              tj. sodost zaporednih stanj se izmenjuje. Najnižji bit stanja je v bajtih 3, 7, 11, ...
              Vrne 0, če se sodost izmenjuje (vzorec LCG zaznan), 1 če najde par enake sodosti.
    IMPORTI:  /
    """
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
    """
    OPIS:     Šifriranje tokovne šifre: ct = pt ⊕ G(key, |pt|).
              Semantično varna le, če je G varen PRG (z G_lcg32 NI - napad recover_lcg).
              Brez nonce: isti ključ se ne sme uporabiti dvakrat. Ne zagotavlja celovitosti.
    IMPORTI:  /  (potrebuje xor_bytes in generator, npr. G_lcg32)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Stream_cipher
    """
    podloga = prg(key, len(pt))                                 # psevdonaključna podloga dolžine čistopisa
    return xor_bytes(pt, podloga)                               # XOR s čistopisom


def sc_dec(key: bytes, ct: bytes, prg=G_lcg32) -> bytes:
    """
    OPIS:     Dešifriranje tokovne šifre: pt = ct ⊕ G(key, |ct|) (ista podloga kot pri šifriranju).
    IMPORTI:  /  (potrebuje xor_bytes in generator)
    DOKUMENTACIJA: https://en.wikipedia.org/wiki/Stream_cipher
    """
    return xor_bytes(ct, prg(key, len(ct)))                     # ista podloga, XOR


# ---------------------------------- NALOGA 3.3: NAPAD Z ZNANIM ČISTOPISOM NA LCG ----------------------------------

def recover_lcg(ct: bytes, known_prefix: bytes) -> bytes:
    """
    OPIS:     Napad z znanim delom čistopisa na tokovno šifro z G_lcg32 (posledica PREDVIDLJIVOSTI LCG):
              podloga[0:4] = ct[0:4] ⊕ znan_začetek[0:4] = stanje X_1. Iz X_1 izračunamo X_2, X_3, ...
              in dešifriramo celoten tajnopis - prvotnega ključa NE potrebujemo.
    IMPORTI:  /  (potrebuje xor_bytes)
    DOKUMENTACIJA: prosojnice 3-sc-ss.pdf (Minimalna lastnost: nepredvidljivost, LCG)
    """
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
#  VAJA 4: BLOČNE ŠIFRE (AES-CTR, AES-CBC, ECB)      (prosojnice: 4-bc-ssmtk-mo.pdf)
# #####################################################################################
#  BLOČNA ŠIFRA = psevdonaključna permutacija (PRP) E: K × X -> X z inverzom D.
#  AES: blok 128 bitov (16 B), ključ 128/192/256 bitov (16/24/32 B). (3DES: blok 64 bitov.)
#  Način delovanja določa, kako šifriramo sporočila, daljša od enega bloka.
#  Knjižnica cryptography - del "hazmat" (nevaren: pričakuje, da veš, kaj počneš).
#     Cipher(algorithms.AES(kljuc), modes.CTR(iv)).encryptor() / .decryptor()
#     ct = sifrirnik.update(pt) + sifrirnik.finalize()
#  Naključne vrednosti (ključ, IV): os.urandom(16) ali secrets.token_bytes(16) - oba kriptografsko varna.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/
#  Opomba: v zvezku so te funkcije znotraj uporabljale globalno spremenljivko `key` namesto
#  parametra `k`. Pri preimenovanju parametra v `kljuc` sedaj uporabljajo podani ključ.

# ---------------------------------- NALOGA 1: AES-CTR ----------------------------------
#  AES-CTR (števčni način z naključnim IV): podloga = E(k, IV) || E(k, IV+1) || ... ; c = m ⊕ podloga
#  + SEMANTIČNO VARNA ZOPER CPA (večkratna semantična varnost) -> varna proti PASIVNIM napadalcem
#    (prisluškovalcem), tudi ko z istim ključem šifriramo več sporočil.
#  + Iz bločne šifre naredi TOKOVNO šifro; podlaganje NI potrebno; šifriranje in dešifriranje
#    se da v celoti povzporediti; potrebuje le PRF (inverza ne). Boljši od CBC (TLS 1.3 ga uporablja v GCM).
#  - IV se pri istem ključu NE SME PONOVITI (sicer dvojna podloga).
#  - NE ZAGOTAVLJA CELOVITOSTI: gnetljiva (napad change_ct), ni varna zoper AKTIVNE napadalce (CCA).
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CTR

def enc_aes_ctr(kljuc: bytes, pt: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """
    OPIS:     Šifrira čistopis z AES-CTR. Če IV ni podan, ustvari naključnega. Vrne par (IV, tajnopis).
              Varna zoper pasivne napadalce (CPA), ne zagotavlja celovitosti.
    IMPORTI:  import os
              from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CTR
    """
    if iv == None:                                              # IV ni podan
        iv = os.urandom(16)                                     # generiramo naključen 16-bajtni IV
    sifrirnik = Cipher(algorithms.AES(kljuc), modes.CTR(iv)).encryptor()  # AES + števčni način + IV, šifrirnik
    ct = sifrirnik.update(pt) + sifrirnik.finalize()            # šifriramo (update) in zaključimo (finalize)
    return (iv, ct)                                             # vrnemo par (IV, tajnopis)


def dec_aes_ctr(kljuc: bytes, ct: bytes, iv: bytes) -> bytes:
    """
    OPIS:     Dešifrira AES-CTR tajnopis s ključem in IV, ki je bil uporabljen pri šifriranju.
              (Vedno "uspe" - spremenjenega tajnopisa NE zazna.)
    IMPORTI:  from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CTR
    """
    desifrirnik = Cipher(algorithms.AES(kljuc), modes.CTR(iv)).decryptor()  # isti ključ in IV, dešifrirnik
    pt = desifrirnik.update(ct) + desifrirnik.finalize()        # dešifriramo
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 2: ŠIFRIRANJE DATOTEKE ----------------------------------

def read_and_encrypt_file(key: bytes, filename: str):
    """
    OPIS:     Prebere datoteko, jo šifrira z AES-CTR in naključnim IV ter zapiše v filename + '.enc'.
              Format datoteke: IV (16 B) || tajnopis  (IV ni skriven, a ga potrebujemo za dešifriranje).
    IMPORTI:  import os   (potrebuje še enc_aes_ctr)
    DOKUMENTACIJA: https://docs.python.org/3/library/os.html#os.urandom
    """
    with open(filename, 'br') as h:                             # odpremo za binarno branje
        data = h.read()                                         # preberemo vse bajte
    iv = os.urandom(16)                                         # naključen IV

    ime_enc = filename + ".enc"                                 # ime šifrirane datoteke
    iv_in_tajnopis = enc_aes_ctr(key, data, iv)                 # vrne par (IV, tajnopis)
    with open(ime_enc, 'wb') as h:                              # odpremo za binarno pisanje
        h.write(iv + iv_in_tajnopis[1])                         # zapišemo IV in tajnopis ([1] = drugi element para)


def read_and_decrypt(key: bytes, filename: str) -> bytes:
    """
    OPIS:     Prebere datoteko IV || tajnopis, jo razdeli (prvih 16 B = IV) in vrne dešifriran čistopis.
    IMPORTI:  /  (potrebuje dec_aes_ctr)
    """
    with open(filename, 'br') as h:                             # binarno branje
        data = h.read()                                         # vsi bajti

    iv = data[:16]                                              # prvih 16 bajtov je IV
    ct = data[16:]                                              # ostalo je tajnopis
    return dec_aes_ctr(key, ct, iv)                             # dešifriramo


# ---------------------------------- NALOGA 3: GNETLJIVOST AES-CTR ----------------------------------

def change_ct(ct: bytes, new_email: str) -> bytes:
    """
    OPIS:     Napad na gnetljivost AES-CTR (aktivni napadalec): CTR je tokovna šifra, zato napad deluje
              enako kot pri OTP - IV pustimo nespremenjen, tajnopisu prištejemo (XOR) star ⊕ nov naslov.
              Dokaz, da semantična varnost (CPA) NE varuje pred aktivnimi napadalci.
              (POZOR: ime je enako kot v vaji 2 - ta definicija prekrije prejšnjo.)
    IMPORTI:  /
    DOKUMENTACIJA: prosojnice 6-ae-kdfs.pdf (Aktivni napadi na večkratno semantično varnost)
    """
    bor_mail = list("bor@student.uni-lj.si".encode("utf8"))    # znan del čistopisa
    nov_mail = list(new_email.encode("utf8"))                   # nov naslov
    if len(nov_mail) < len(bor_mail):                           # krajši naslov
        for i in range(len(bor_mail) - len(nov_mail)):
            nov_mail.append(ord(" "))                           # dopolnimo s presledki
    razlika = []                                                # star ⊕ nov
    for i in range(len(nov_mail)):                              # po vseh bajtih naslova
        razlika.append(nov_mail[i] ^ bor_mail[i])               # XOR istoležnih bajtov
    razlika = bytes(razlika)                                    # seznam -> bytes
    nov_ct = bytearray(ct)                                      # spremenljiva kopija tajnopisa
    for i in range(len(bor_mail)):                              # prva vrstica
        nov_ct[i] = nov_ct[i] ^ razlika[i]                      # c ⊕ star ⊕ nov
    return bytes(nov_ct)                                        # vrnemo spremenjen tajnopis


# ---------------------------------- NALOGA 4: AES-CBC (s podlogo PKCS7) ----------------------------------
#  AES-CBC (veriženje tajnopisnih blokov z naključnim IV): c[0] = E(k, m[0] ⊕ IV), c[i] = E(k, m[i] ⊕ c[i-1])
#  + SEMANTIČNO VARNA ZOPER CPA -> varna proti PASIVNIM napadalcem.
#  - IV mora biti NAKLJUČEN in NEPREDVIDLJIV ter se pri istem ključu ne sme ponoviti.
#  - Šifriranje je nujno zaporedno (dešifriranje se da povzporediti); potrebuje PODLOGO (PKCS#7):
#    če manjka n bajtov, dodamo n bajtov z vrednostjo n; če manjka 0, dodamo cel blok z vrednostmi 16.
#  - Pri AES-CBC je treba po ~2^48 šifriranih blokih zamenjati ključ.
#  - NE ZAGOTAVLJA CELOVITOSTI; ranljiv na napad s PODLOŽNIM OREKLJEM (padding oracle).
#  - Se opušča (TLS 1.3 CBC ne podpira več) - CTR je boljši.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CBC
#                 https://cryptography.io/en/latest/hazmat/primitives/padding/

def enc_aes_cbc(kljuc: bytes, pt: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """
    OPIS:     Šifrira v načinu AES-CBC: najprej podloži čistopis (PKCS7, blok 128 bitov), nato šifrira.
              Če IV ni podan, ustvari naključnega. Vrne (IV, tajnopis).
              Varna zoper pasivne napadalce (CPA), ne zagotavlja celovitosti.
    IMPORTI:  import os
              from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
              from cryptography.hazmat.primitives import padding
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CBC
                   https://cryptography.io/en/latest/hazmat/primitives/padding/
    """
    if iv == None:                                              # IV ni podan
        iv = os.urandom(16)                                     # naključen IV

    podlagalnik = padding.PKCS7(128).padder()                   # podlaganje na blok 128 bitov (16 B)
    podlozen = podlagalnik.update(pt) + podlagalnik.finalize()  # čistopis + podloga (dolžina = večkratnik 16)

    sifrirnik = Cipher(algorithms.AES(kljuc), modes.CBC(iv)).encryptor()  # AES v načinu CBC
    ct = sifrirnik.update(podlozen) + sifrirnik.finalize()      # šifriramo podložene podatke
    return (iv, ct)                                             # vrnemo (IV, tajnopis)


def dec_aes_cbc(kljuc: bytes, ct: bytes, iv: bytes) -> bytes:
    """
    OPIS:     Dešifrira AES-CBC in nato ODSTRANI podlogo PKCS7. Vrne čistopis.
              (Ob neveljavni podlogi unpadder vrže ValueError.)
    IMPORTI:  from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
              from cryptography.hazmat.primitives import padding
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.CBC
                   https://cryptography.io/en/latest/hazmat/primitives/padding/
    """
    desifrirnik = Cipher(algorithms.AES(kljuc), modes.CBC(iv)).decryptor()  # dešifrirnik CBC
    podlozen = desifrirnik.update(ct) + desifrirnik.finalize()  # dešifrirano, še s podlogo
    odstranjevalec = padding.PKCS7(128).unpadder()              # odstranjevalec podloge
    pt = odstranjevalec.update(podlozen) + odstranjevalec.finalize()  # čistopis brez podloge
    return pt                                                   # vrnemo čistopis


# ---------------------------------- NALOGA 5: ECB ----------------------------------
#  ECB (elektronska kodirna knjiga): vsak blok šifriramo NEODVISNO: c[i] = E(k, m[i]).
#  - NI SEMANTIČNO VARNA (če je sporočilo daljše od 1 bloka): m[0] = m[1] -> c[0] = c[1].
#  - Deterministična -> NI večkratno semantično varna: enak čistopis vedno da enak tajnopis.
#  -> Napad na šifrirane ocene: enaki bloki tajnopisa = enake ocene.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.ECB

def infer_grades(records: dict[str, bytes], own_id: str, own_grades: tuple[int, ...]) -> dict[str, tuple[int | None, ...]]:
    """
    OPIS:     Napad na ECB z znanim čistopisom: iz LASTNIH znanih ocen ugotovi, kateri blok tajnopisa
              pomeni katero oceno, nato razkrije ocene drugih študentov (neznane = None).
              Deluje, ker je ECB determinističen: ista ocena + isti ključ = isti blok tajnopisa.
    IMPORTI:  /
    DOKUMENTACIJA: prosojnice 4-bc-ssmtk-mo.pdf (ECB ni semantično varna šifra)
    """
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


def infer_grades_with_statistics(records: dict[str, bytes], own_id: str, final_counts: dict[int, int]) -> dict[str, tuple[int, ...]]:
    """
    OPIS:     Frekvenčni napad na ECB: prešteje pojavitve blokov na mestu KONČNE ocene (5. blok)
              in jih poveže z javno statistiko (vse frekvence so različne -> frekvenca določa oceno).
              Dobljeno povezavo blok -> ocena uporabi na vseh 5 blokih vseh študentov.
    IMPORTI:  /
    DOKUMENTACIJA: prosojnice 4-bc-ssmtk-mo.pdf (Deterministična šifra ni večkratno semantično varna)
    """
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
#  VAJA 5: CELOVITOST IN ZGOŠČEVANJE         (prosojnice: 5-celovitost-zgoscevanje.pdf)
# #####################################################################################
#  OVERITVENA KODA SPOROČILA (MAC) I = (S, V):  značka t = S(k, m);  V(k, m, t) = 1, če je značka prava.
#  Potrebujemo KLJUČ (brez ključa, npr. CRC, napadalec sam izračuna novo značko).
#  Varen MAC: napadalec tudi z napadom z izbranim sporočilom ne more narediti STVARNEGA PONAREDKA
#  (novega veljavnega para (m, t)). Značke so lahko kratke, a ne prekratke (2^-n mora biti zanemarljivo).
#  MAC zagotavlja CELOVITOST (tudi zoper aktivne napadalce), NE pa tajnosti.
#  NAPAD Z MERJENJEM ČASA: značke NE primerjamo z == (ustavi se pri prvem različnem bajtu),
#  ampak z verify() knjižnice ali s primerjavo v konstantnem času.

# ---------------------------------- NALOGA 1: CMAC ----------------------------------
#  CMAC: različica CBC-MAC (overitvena koda iz bločne šifre, npr. AES) s tremi ključi (k, k1, k2);
#  k1 in k2 sta izpeljana iz k in preprečita napad s podaljšanjem sporočila. Varen MAC, če je AES varna PRP.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/

def cmac_sign(key: bytes, msg: bytes) -> bytes:
    """
    OPIS:     Izračuna značko CMAC z bločno šifro AES (značka ima 16 B). Zagotavlja celovitost.
    IMPORTI:  from cryptography.hazmat.primitives import cmac
              from cryptography.hazmat.primitives.ciphers import algorithms
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/
    """
    cmac_objekt = cmac.CMAC(algorithms.AES(key))                # CMAC na osnovi AES s ključem
    cmac_objekt.update(msg)                                     # dodamo sporočilo
    return cmac_objekt.finalize()                               # vrnemo značko (16 B)


def cmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """
    OPIS:     Preveri značko CMAC. True = veljavna. verify() primerja v konstantnem času
              (zaščita pred napadom z merjenjem časa) in ob neujemanju vrže InvalidSignature.
    IMPORTI:  from cryptography.hazmat.primitives import cmac
              from cryptography.hazmat.primitives.ciphers import algorithms
              from cryptography.exceptions import InvalidSignature
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/
    """
    cmac_objekt = cmac.CMAC(algorithms.AES(key))                # nov CMAC z istim ključem
    cmac_objekt.update(msg)                                     # dodamo prejeto sporočilo
    try:
        cmac_objekt.verify(tag)                                 # primerja v konstantnem času; ob neujemanju vrže izjemo
        return True                                             # značka se ujema
    except InvalidSignature:                                    # značka se ne ujema
        return False


# ---------------------------------- NALOGA 2: HMAC ----------------------------------
#  HMAC: overitvena koda iz zgoščevalne funkcije H (tipično SHA-256):
#      HMAC(k, m) = H( (k ⊕ opad) || H( (k ⊕ ipad) || m ) )
#  Domnevno varna psevdonaključna funkcija -> varen MAC. (Naivni H(k || m) NI varen - napad s podaljšanjem.)
#  Varnost ne zahteva odpornosti na trke (zato je npr. HMAC-SHA1-96 v IPsec še vedno varen).
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/

def hmac_sign(key: bytes, msg: bytes) -> bytes:
    """
    OPIS:     Izračuna značko HMAC-SHA256 (32 B). Zagotavlja celovitost, ne tajnosti.
    IMPORTI:  from cryptography.hazmat.primitives import hashes, hmac
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/
    """
    hmac_objekt = hmac.HMAC(key, hashes.SHA256())               # HMAC s ključem in SHA-256
    hmac_objekt.update(msg)                                     # dodamo sporočilo
    znacka = hmac_objekt.finalize()                             # izračunamo značko (32 B)
    return znacka                                               # vrnemo značko


def hmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """
    OPIS:     Preveri značko HMAC-SHA256 v konstantnem času. True = veljavna.
    IMPORTI:  from cryptography.hazmat.primitives import hashes, hmac
              from cryptography.exceptions import InvalidSignature
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/
    """
    hmac_objekt = hmac.HMAC(key, hashes.SHA256())               # nov HMAC z istim ključem
    hmac_objekt.update(msg)                                     # dodamo sporočilo
    try:
        hmac_objekt.verify(tag)                                 # varna primerjava (konstanten čas)
        return True                                             # veljavna
    except InvalidSignature:                                    # neveljavna
        return False


# ---------------------------------- NALOGA 6: BRANJE SPOROČILA IZ JAVE ----------------------------------

def open_java_msg():
    """
    OPIS:     Python različica ReadFromFileHMAC.java: prebere ključ (data/msg.bin.key) in
              značka || sporočilo (data/msg.bin), sam izračuna HMAC-SHA256 in sporočilo izpiše le,
              če se znački ujemata (celovitost datoteke na disku).
              Opomba: == ni primerjava v konstantnem času (varneje: hmac_verify ali hmac.compare_digest).
    IMPORTI:  /  (potrebuje hmac_sign -> from cryptography.hazmat.primitives import hashes, hmac)
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/
    """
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
#  ZGOŠČEVALNA FUNKCIJA H: M -> T, |T| << |M| (rezultat = zgostitev/izvleček). Ključa NIMA.
#  Odporna na trke: učinkovito ne najdemo m1 ≠ m2 z H(m1) = H(m2). Primeri: SHA-2 (SHA-256), SHA-3.
#  SHA-1 in MD5 imata znane trke. Paradoks rojstnega dne: splošen napad najde trk po ~2^(n/2) poskusih.
#  SHA-256: konstrukcija Merkle-Damgard + kompresijska funkcija Davies-Meyer (bločna šifra SHACAL-2).
#  DOKUMENTACIJA: https://docs.python.org/3/library/hashlib.html
#                 https://cryptography.io/en/latest/hazmat/primitives/cryptographic-hashes/

def deduplication(filepath: str) -> dict[bytes, set[str]]:
    """
    OPIS:     Deduplikacija (prihranek prostora, ne varnost): za vsako .bin datoteko izračuna SHA-256
              vsebine. Vrne slovar {zgostitev: množica imen datotek z enako vsebino}.
              Ker je SHA-256 odporna na trke, ima enaka zgostitev = enaka vsebina.
    IMPORTI:  import hashlib
              from pathlib import Path
    DOKUMENTACIJA: https://docs.python.org/3/library/hashlib.html
                   https://docs.python.org/3/library/pathlib.html#pathlib.Path.rglob
    """
    skupine = {}                                                # rezultat

    for pot in Path(filepath).rglob("*.bin"):                   # vse .bin datoteke v mapi (in podmapah)
        digest = hashlib.sha256(pot.read_bytes()).digest()      # zgostitev vsebine datoteke
        skupine.setdefault(digest, set()).add(pot.name)         # če ključa ni, ustvari prazno množico; dodaj ime

    return skupine                                              # vrnemo slovar


# #####################################################################################
#  VAJA 6: OVERJENO ŠIFRIRANJE, IZPELJAVA KLJUČA, FERNET    (prosojnice: 6-ae-kdfs.pdf)
# #####################################################################################
#  OVERJENO ŠIFRIRANJE (AE): E: K × M × N -> C,  D: K × C × N -> M ∪ {⊥} (⊥ = napaka, neveljaven tajnopis).
#  Zagotavlja: (1) semantično varnost zoper CPA in (2) celovitost tajnopisa
#  -> varno zoper napad z IZBRANIM TAJNOPISOM (CCA) = tajnost tudi zoper AKTIVNE napadalce + overjenost sporočil.
#  NE varuje pred napadi s ponavljanjem (replay) in napadi po stranskih kanalih.
#  Kombinacije šifre in MAC (ločena ključa kE in kI):
#    - šifriraj-nato-overi (Encrypt-then-MAC, IPsec): VEDNO varno -> priporočeno (Fernet).
#    - overi-nato-šifriraj (SSL): načeloma varno, a lahko ranljivo (napad s podložnim orakljem).
#    - šifriraj-in-overi (SSH): problematično, ne uporabljamo.
#  Standardi: GCM, CCM, EAX, ChaCha20-Poly1305 (TLS 1.3 dovoljuje le overjeno šifriranje).

# ---------------------------------- NALOGA 1: AES-GCM ----------------------------------
#  AES-GCM (Galois/Counter Mode): šifrira z AES v števčnem načinu (CTR), nad tajnopisom izračuna
#  značko s Carter-Wegman MAC (GHASH). = OVERJENO ŠIFRIRANJE s pridruženimi podatki (AEAD).
#  + Varen zoper PASIVNE in AKTIVNE napadalce (CPA + celovitost tajnopisa -> CCA).
#  + Spremenjen tajnopis -> dešifriranje vrže InvalidTag.
#  - NONCE se z istim ključem NE SME ponoviti (priporočeno 12 B). Značka: 16 B na koncu tajnopisa.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM

def enc_gcm(key, pt, nonce):
    """
    OPIS:     Overjeno šifriranje z AES-GCM. Vrne tajnopis, ki ima na koncu 16-bajtno značko.
              AAD (pridruženi podatki) = None.
    IMPORTI:  from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
    """
    aesgcm = AESGCM(key)                                        # objekt AES-GCM s ključem
    ct = aesgcm.encrypt(nonce, pt, None)                        # (nonce, čistopis, AAD = None) -> tajnopis + značka
    return ct                                                   # vrnemo tajnopis


def dec_gcm(key, ct, nonce):
    """
    OPIS:     Preveri značko in dešifrira AES-GCM. Ob napačni znački (spremenjen tajnopis ali napačen
              ključ/nonce) decrypt vrže InvalidTag - tu ga ujamemo, izpišemo in vrnemo None.
    IMPORTI:  from cryptography.hazmat.primitives.ciphers.aead import AESGCM
              import cryptography.exceptions
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
    """
    aesgcm = AESGCM(key)                                        # objekt AES-GCM
    try:
        return aesgcm.decrypt(nonce, ct, None)                  # preveri značko in dešifrira
    except cryptography.exceptions.InvalidTag:                  # značka ni veljavna (spremenjen tajnopis/napačen ključ)
        print("napacna znacka")                                 # izpišemo opozorilo (funkcija vrne None)


# ---------------------------------- NALOGA 3: IZPELJAVA KLJUČA IZ GESLA (PBKDF2) ----------------------------------
#  KDF (funkcija izpeljave ključa): iz izvornega ključa ustvari enega ali več ključev.
#    - enakomerno porazdeljen izvorni ključ: KDF(k, ctx, L) = F(k, ctx||0) || ... (PRF)
#    - neenakomeren izvorni ključ: HKDF (izvleči-nato-razširi, s soljo)
#    - GESLO (nizka entropija, ~20 bitov): HKDF NI primeren (napad s slovarjem). Potrebujemo:
#        * naključno, javno SOL - enaka gesla dajo različne ključe, prepreči predračunavanje (mavrične tabele)
#        * UPOČASNITEV - veliko iteracij (npr. 1.000.000)
#      Standard PKCS#5: PBKDF2 (HMAC). Alternativi: Argon2, Scrypt.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#pbkdf2
#  (POZOR: ime gen_key je enako kot v vaji 2 - ta definicija prekrije prejšnjo.)

def gen_key(password, salt, iterations=1000000):
    """
    OPIS:     Iz gesla s PBKDF2-HMAC-SHA256 izpelje 16-bajtni (AES-128) ključ.
              Sol (16 B, naključna, javna) se shrani poleg podatkov; geslo se NE shrani.
              Objekt kdf je za enkratno uporabo (derive lahko pokličemo le enkrat).
    IMPORTI:  from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
              from cryptography.hazmat.primitives import hashes
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#pbkdf2
    """
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=salt, iterations=iterations)  # SHA256, 16 B, sol, iteracije
    geslo = password.encode("utf-8")                            # geslo (niz) -> bajti
    kljuc = kdf.derive(geslo)                                   # izpeljemo ključ
    return kljuc                                                # vrnemo ključ


# ---------------------------------- NALOGA 4: TELEFONSKI IMENIK (6pb.py) ----------------------------------
#  Imenik zavarujemo z AES-GCM (tajnost + celovitost), ključ izpeljemo iz gesla s PBKDF2.
#  Datoteka = SOL (16 B) || IV (16 B) || TAJNOPIS + ZNAČKA. Za vsako shranjevanje NOVA sol in NOV IV.
#  (Razlika z 4pb_solved.py: tam AES-CTR s fiksnim ključem v kodi -> ranljivo zoper aktivnega napadalca.)

def load_phone_book(file: str, geslo) -> dict[str, str]:
    """
    OPIS:     Prebere datoteko, iz gesla in shranjene soli izpelje ključ (PBKDF2) ter z AES-GCM
              preveri značko in dešifrira imenik. Pri napačnem geslu/spremenjeni datoteki -> InvalidTag
              (izpiše "napacna znacka" in vrne None). Če datoteke ni, vrne prazen imenik.
    IMPORTI:  import json
              from cryptography.hazmat.primitives.ciphers.aead import AESGCM
              from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
              from cryptography.hazmat.primitives import hashes
              from cryptography.exceptions import InvalidTag
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
                   https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#pbkdf2
    """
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
    """
    OPIS:     Imenik (slovar -> JSON -> bajti) overjeno šifrira z AES-GCM; ključ izpelje iz gesla
              z novo naključno soljo. Zapiše SOL || IV || TAJNOPIS+ZNAČKA. Gesla ne shrani.
    IMPORTI:  import os, json
              from cryptography.hazmat.primitives.ciphers.aead import AESGCM
              from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
              from cryptography.hazmat.primitives import hashes
    DOKUMENTACIJA: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
                   https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#pbkdf2
    """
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
    """
    OPIS:     Doda kontakt (ime -> številka) v imenik.
    IMPORTI:  /
    """
    phone_book[name] = number                                   # ime -> številka
    print(f'Contact {name} added with number {number}.')


def search_contact(phone_book, query):
    """
    OPIS:     Izpiše kontakte, katerih ime vsebuje iskani niz.
    IMPORTI:  /
    """
    hits = [(name, number) for name, number in phone_book.items() if name.find(query) != -1]  # find != -1 -> vsebuje

    if hits:                                                    # našli vsaj enega
        print(f"Found {len(hits)} hits:")
        for name, number in hits:
            print(f"- {name}: {number}")
    else:                                                       # nič zadetkov
        print(f"No entries for query '{query}'")


# ---------------------------------- NALOGA 6: FERNET ----------------------------------
#  FERNET: overjena šifra po principu ŠIFRIRAJ-NATO-OVERI (Encrypt-then-MAC):
#     šifriranje AES-128-CBC (PKCS7) + overjanje HMAC-SHA256 -> tajnost in celovitost (overjeno šifriranje).
#  Ključ (base64url, 32 B): prvih 16 B = ključ za HMAC (signing key), drugih 16 B = ključ za AES (encryption key).
#  Žeton (base64url):  0x80 (verzija) || čas (8 B, big-endian) || IV (16 B) || tajnopis || HMAC (32 B)
#  HMAC se računa čez VSE pred njim. Pri dešifriranju NAJPREJ preverimo značko, šele nato dešifriramo.
#  DOKUMENTACIJA: https://cryptography.io/en/latest/fernet/
#                 https://github.com/fernet/spec/blob/master/Spec.md
#                 https://docs.python.org/3/library/base64.html#base64.urlsafe_b64encode

def fernet_gen_key():
    """
    OPIS:     Ustvari Fernet ključ: 32 naključnih bajtov, kodiranih z base64url.
    IMPORTI:  import os, base64
    DOKUMENTACIJA: https://github.com/fernet/spec/blob/master/Spec.md#key-format
    """
    return base64.urlsafe_b64encode(os.urandom(32))             # naključni bajti -> base64url


def fernet_encrypt(key, message):
    """
    OPIS:     Šifrira sporočilo v Fernet žeton: AES-128-CBC z naključnim IV (ročna PKCS7 podloga),
              nato HMAC-SHA256 čez verzija || čas || IV || tajnopis (šifriraj-nato-overi), vse v base64url.
    IMPORTI:  import os, time, struct, base64
              from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
              from cryptography.hazmat.primitives import hashes, hmac
    DOKUMENTACIJA: https://github.com/fernet/spec/blob/master/Spec.md#generating
                   https://docs.python.org/3/library/struct.html
    """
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
    """
    OPIS:     Preveri in dešifrira Fernet žeton (brez preverjanja časa): razčleni žeton, preveri verzijo,
              NAJPREJ preveri HMAC (konstantni čas), šele nato dešifrira AES-CBC in odstrani podlogo.
              Ob neveljavni verziji ali znački vrže InvalidToken (ne uporablja assert).
    IMPORTI:  import base64
              from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
              from cryptography.hazmat.primitives import hashes, hmac
              from cryptography.exceptions import InvalidSignature
              from cryptography.fernet import InvalidToken
    DOKUMENTACIJA: https://github.com/fernet/spec/blob/master/Spec.md#verifying
    """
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
