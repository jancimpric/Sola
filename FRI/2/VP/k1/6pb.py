import json
import os
from getpass import getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.exceptions import InvalidTag

file_path = "data/phonebook.bin"


def load_phone_book(file: str, geslo) -> dict[str, str]:
    try:
        with open(file, 'br') as h:
            data = h.read()

        sol, iv, ct = data[:16], data[16:32], data[32:]

        kdf = PBKDF2HMAC(algorithm = hashes.SHA256(),length=16,salt=sol, iterations=1000000)
        kluc = kdf.derive(geslo.encode("utf-8"))
        aesgcm = AESGCM(kluc)
        try: 
            return json.loads(aesgcm.decrypt(iv,ct,None).decode("utf-8"))
        except InvalidTag:
            print("napacna znacka")

    except (FileNotFoundError, json.JSONDecodeError):
        print(f"Could not load {file}, creating an empty phone book.")
        return {}


def save_phone_book(phone_book: dict[str, str], file: str, geslo):
    pt = json.dumps(phone_book).encode("utf8")
    iv = os.urandom(16)
    sol = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm = hashes.SHA256(),length=16,salt=sol, iterations=1000000)
    kluc = kdf.derive(geslo.encode("utf-8"))
    aesgcm = AESGCM(kluc)
    ct = aesgcm.encrypt(iv, pt, None)
    
    with open(file, 'wb') as h:
        h.write(sol + iv + ct)


def add_contact(phone_book, name, number):
    phone_book[name] = number
    print(f'Contact {name} added with number {number}.')


def search_contact(phone_book, query):
    hits = [(name, number) for name, number in phone_book.items() if name.find(query) != -1]

    if hits:
        print(f"Found {len(hits)} hits:")
        for name, number in hits:
            print(f"- {name}: {number}")
    else:
        print(f"No entries for query '{query}'")

def main():
    # Za vnos gesla uporabimo modul getpass
    password = getpass("Vpiši geslo: ")
    phone_book = load_phone_book(file_path, password)

    print(f"Found {len(phone_book)} contacts.")

    while True:
        print("\nPhone Book Menu:")
        print("1. Add Contact")
        print("2. Search Contact")
        print("3. Exit")

        choice = input("Enter your choice (1/2/3): ")

        match choice:
            case '1':
                name = input("Enter contact name: ")
                number = input("Enter contact number: ")
                add_contact(phone_book, name, number)
            case '2':
                name = input("Enter contact name to search: ")
                search_contact(phone_book, name)
            case '3':
                save_phone_book(phone_book, file_path, password)
                print("Phone book saved. Goodbye!")
                break
            case _:
                print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
