"""
Pogovor med agentoma Ana in Bor: AES-GCM (overjena šifra)

Ana in Bor si delita skupno geslo (podano kot niz v main). Iz gesla in javne
soli oba s PBKDF2-HMAC-SHA256 izpeljeta isti 16-bajtni ključ za AES-128-GCM.
Agenta tečeta vsak v svoji niti, sporočila si pošiljata prek javnega kanala
(vrste queue.Queue), ki ga lahko napadalec bere in spreminja.

Format sporočila na kanalu:  nonce (12 B) || tajnopis || značka (16 B)

Zagon:  python komunikacija_gcm.py
"""

import os                       # os.urandom (sol, nonce)
import queue                    # kanal med agentoma
import threading                # vsak agent v svoji niti

from cryptography.exceptions import InvalidTag                     # napačna značka
from cryptography.hazmat.primitives import hashes                  # SHA-256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC   # izpeljava ključa iz gesla
from cryptography.hazmat.primitives.ciphers.aead import AESGCM     # overjena šifra AES-GCM

NONCE_LEN = 12          # 96-bitni nonce za GCM
ITERACIJE = 100_000     # število iteracij PBKDF2


def gen_key(password: str, salt: bytes, iterations: int = ITERACIJE) -> bytes:
    """PBKDF2-HMAC-SHA256: geslo + sol -> 16-bajtni ključ za AES-128-GCM."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf8"))


def encrypt(key: bytes, pt: bytes) -> bytes:
    """Nov naključen nonce za vsako sporočilo (ne sme se ponoviti), vrne nonce || tajnopis || značka."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, pt, None)   # encrypt vrne tajnopis || značka


def decrypt(key: bytes, sporocilo: bytes) -> bytes:
    """Razdeli nonce in tajnopis+značko; decrypt najprej preveri značko (sicer InvalidTag)."""
    nonce, ct = sporocilo[:NONCE_LEN], sporocilo[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, None)


# ---------------------------------------------------------------------------
# Agenta
# ---------------------------------------------------------------------------
def ana(password: str, salt: bytes, k_boru: queue.Queue, od_bora: queue.Queue) -> None:
    key = gen_key(password, salt)                            # Ana izpelje ključ iz gesla
    for besedilo in ["Živjo Bor, a greva jutri na kavo?", "Ob desetih pred faksom.", "Se vidiva!"]:
        sporocilo = encrypt(key, besedilo.encode("utf8"))    # šifriramo
        print(f"[Ana] pošiljam: {besedilo!r}\n      na kanal: {sporocilo.hex()}")
        k_boru.put(sporocilo)                                # pošljemo Boru

        odgovor = od_bora.get()                              # počakamo na Borov odgovor
        try:
            print(f"[Ana] prejela: {decrypt(key, odgovor).decode('utf8')!r}")
        except InvalidTag:
            print("[Ana] značka ni veljavna, sporočilo zavržem")
    k_boru.put(None)                                         # konec pogovora


def bor(password: str, salt: bytes, od_ane: queue.Queue, k_ani: queue.Queue) -> None:
    key = gen_key(password, salt)                            # Bor izpelje isti ključ
    while (sporocilo := od_ane.get()) is not None:           # beremo do konca pogovora
        try:
            besedilo = decrypt(key, sporocilo).decode("utf8")    # preverimo značko in dešifriramo
            print(f"[Bor] prejel: {besedilo!r}")
            odgovor = f"Prejel sem {len(besedilo)} znakov, velja!"
        except InvalidTag:
            print("[Bor] značka ni veljavna, sporočilo zavržem")
            odgovor = "Tvoje sporočilo je bilo spremenjeno!"
        k_ani.put(encrypt(key, odgovor.encode("utf8")))      # šifriran odgovor Ani


class Kanal(queue.Queue):
    """Javni kanal. Napadalec (Nandi) lahko sporočila spremeni; tu obrne en bit 2. sporočila."""

    def __init__(self, napad_na: int | None = None):
        super().__init__()
        self.stevec, self.napad_na = 0, napad_na

    def put(self, item, *args, **kwargs):
        self.stevec += 1
        if item is not None and self.stevec == self.napad_na:
            item = bytearray(item)
            item[NONCE_LEN] ^= 1                             # napadalec spremeni prvi bajt tajnopisa
            item = bytes(item)
            print("[Nandi] spremenil sem en bit tajnopisa")
        super().put(item, *args, **kwargs)


def main():
    geslo = "hunter2"                       # skupno geslo Ane in Bora
    salt = os.urandom(16)                   # javna naključna sol (lahko bi jo Ana poslala v čistopisu)

    ana_bor = Kanal(napad_na=2)             # kanal Ana -> Bor (napadalec spremeni 2. sporočilo)
    bor_ana = Kanal()                       # kanal Bor -> Ana

    niti = [threading.Thread(target=ana, args=(geslo, salt, ana_bor, bor_ana)),
            threading.Thread(target=bor, args=(geslo, salt, ana_bor, bor_ana))]
    for t in niti:
        t.start()
    for t in niti:
        t.join()


if __name__ == "__main__":
    main()
