"""
ecc_demo.py - конзолно приложение за демонстрация на криптография на елиптични криви.

Режими:
  python ecc_demo.py            - интерактивно меню
  python ecc_demo.py --all      - последователно изпълнение на всички демонстрации
  python ecc_demo.py --demo N   - само демонстрация N (1..5)
"""
import argparse
import os
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import ecc_math as em

LINE = "=" * 72


def title(text: str) -> None:
    print("\n" + LINE + f"\n  {text}\n" + LINE)


def pub_bytes(public_key) -> bytes:
    """Сериализация на публичен ключ в несвит X9.62 формат (0x04 || X || Y)."""
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint)


def pub_point(public_key):
    nums = public_key.public_numbers()
    return (nums.x, nums.y)


def derive_key(shared_secret: bytes) -> bytes:
    """HKDF-SHA256: от общия секрет се извежда 256-битов ключ за AES."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"ECC kursova rabota").derive(shared_secret)


# ------------------------------------------------------------ Демо 1 ----
def demo_toy_curve() -> None:
    title("1. Малка крива: y^2 = x^3 + 2x + 2 (mod 17)")
    c = em.TOY
    pts = em.toy_points(c)
    print(f"Брой афинни точки: {len(pts)}  (с точката в безкрайността: {len(pts) + 1})")
    print("Точки:", pts)
    print(f"\nБазова точка G = {c.G}, ред n = {c.n}")
    print("\n k | k*G")
    print("---+-----------")
    for k in range(1, c.n + 1):
        P = em.scalar_mult(c, k, c.G)
        print(f"{k:2d} | {'O (безкрайност)' if P is None else P}")
    P, Q = (5, 1), (6, 3)
    print(f"\nСъбиране: {P} + {Q} = {em.point_add(c, P, Q)}")
    print(f"Удвояване: 2*{P} = {em.point_add(c, P, P)}")


# ------------------------------------------------------------ Демо 2 ----
def demo_p256_arithmetic() -> None:
    title("2. Аритметика върху NIST P-256 - собствена имплементация")
    c = em.P256
    print(f"Крива : {c.name}")
    print(f"p     = {c.p:064x}")
    print(f"b     = {c.b:064x}")
    print(f"n     = {c.n:064x}")
    print(f"G лежи на кривата : {em.is_on_curve(c, c.G)}")
    print(f"n*G = O           : {em.scalar_mult(c, c.n, c.G) is None}")

    d = int.from_bytes(os.urandom(32), "big") % (c.n - 1) + 1
    t0 = time.perf_counter()
    mine = em.scalar_mult(c, d, c.G)
    t_mine = (time.perf_counter() - t0) * 1000
    ladder = em.montgomery_ladder(c, d, c.G)
    t0 = time.perf_counter()
    lib = pub_point(ec.derive_private_key(d, ec.SECP256R1()).public_key())
    t_lib = (time.perf_counter() - t0) * 1000
    print(f"\nСлучаен частен ключ d = {d:064x}")
    print(f"Q = d*G (Double-and-Add) x = {mine[0]:064x}")
    print(f"Съвпада с Montgomery ladder : {mine == ladder}")
    print(f"Съвпада с библиотеката cryptography : {mine == lib}")
    print(f"Време: собствена имплементация {t_mine:.2f} ms, cryptography {t_lib:.3f} ms")


# ------------------------------------------------------------ Демо 3 ----
def demo_ecdh(message: str = "Тайно съобщение от Алиса към Боб!") -> None:
    title("3. ECDH + HKDF + AES-256-GCM (P-256)")
    alice = ec.generate_private_key(ec.SECP256R1())
    bob = ec.generate_private_key(ec.SECP256R1())
    A, B = pub_bytes(alice.public_key()), pub_bytes(bob.public_key())
    print(f"Публичен ключ на Алиса ({len(A)} B): {A.hex()[:44]}...")
    print(f"Публичен ключ на Боб   ({len(B)} B): {B.hex()[:44]}...")

    s_a = alice.exchange(ec.ECDH(), bob.public_key())
    s_b = bob.exchange(ec.ECDH(), alice.public_key())
    print(f"\nОбщ секрет (Алиса): {s_a.hex()}")
    print(f"Общ секрет (Боб)  : {s_b.hex()}")
    print(f"Секретите съвпадат: {s_a == s_b}")

    d_a = alice.private_numbers().private_value
    own = em.scalar_mult(em.P256, d_a, pub_point(bob.public_key()))
    print(f"Собствена имплементация d_A*Q_B -> x съвпада: {own[0].to_bytes(32, 'big') == s_a}")

    key_a, key_b = derive_key(s_a), derive_key(s_b)
    print(f"\nHKDF ключ (Алиса): {key_a.hex()}")
    print(f"HKDF ключ (Боб)  : {key_b.hex()}")

    nonce = os.urandom(12)
    ct = AESGCM(key_a).encrypt(nonce, message.encode("utf-8"), b"ECC-demo")
    print(f"\nОткрит текст : {message}")
    print(f"Шифротекст   : {ct.hex()}")
    pt = AESGCM(key_b).decrypt(nonce, ct, b"ECC-demo")
    print(f"Декриптирано от Боб: {pt.decode('utf-8')}")

    bad = bytearray(ct)
    bad[0] ^= 0x01
    try:
        AESGCM(key_b).decrypt(nonce, bytes(bad), b"ECC-demo")
        print("Модифициран шифротекст: приет (ГРЕШКА!)")
    except InvalidTag:
        print("Модифициран шифротекст: ОТХВЪРЛЕН (InvalidTag) - целостността е защитена")


# ------------------------------------------------------------ Демо 4 ----
def demo_ecdsa(message: str = "Договор №42 - сума 1000 лв.") -> None:
    title("4. Цифров подпис ECDSA (P-256, SHA-256)")
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    data = message.encode("utf-8")
    sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig)
    print(f"Съобщение : {message}")
    print(f"r = {r:064x}\ns = {s:064x}")
    print(f"Дължина на подписа (DER): {len(sig)} байта")

    def check(label, m, signature):
        try:
            pub.verify(signature, m, ec.ECDSA(hashes.SHA256()))
            print(f"{label}: ВАЛИДЕН")
        except InvalidSignature:
            print(f"{label}: НЕВАЛИДЕН")

    check("Проверка на оригиналното съобщение  ", data, sig)
    check("Проверка на променено съобщение     ", b"Dogovor 42 - suma 9000", sig)

    d = priv.private_numbers().private_value
    Q = pub_point(pub)
    my_sig = em.ecdsa_sign(em.P256, d, data)
    ok_lib = True
    try:
        pub.verify(encode_dss_signature(*my_sig), data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        ok_lib = False
    print(f"\nПодпис от собствената имплементация, проверен от cryptography: {ok_lib}")
    print(f"Подпис от cryptography, проверен от собствената имплементация : "
          f"{em.ecdsa_verify(em.P256, Q, data, (r, s))}")


# ------------------------------------------------------------ Демо 5 ----
def demo_benchmark(n_iter: int = 30) -> None:
    title("5. Сравнение ECC (P-256) и RSA-2048")

    def avg(fn, n):
        t0 = time.perf_counter()
        for _ in range(n):
            fn()
        return (time.perf_counter() - t0) / n * 1000

    msg = b"benchmark"
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_sig = ec_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    t_ec_gen = avg(lambda: ec.generate_private_key(ec.SECP256R1()), n_iter)
    t_ec_sign = avg(lambda: ec_priv.sign(msg, ec.ECDSA(hashes.SHA256())), n_iter)
    t_ec_ver = avg(lambda: ec_pub.verify(ec_sig, msg, ec.ECDSA(hashes.SHA256())), n_iter)

    rsa_priv = rsa.generate_private_key(65537, 2048)
    rsa_pub = rsa_priv.public_key()
    pad, h = padding.PKCS1v15(), hashes.SHA256()
    rsa_sig = rsa_priv.sign(msg, pad, h)
    t_rsa_gen = avg(lambda: rsa.generate_private_key(65537, 2048), 5)
    t_rsa_sign = avg(lambda: rsa_priv.sign(msg, pad, h), n_iter)
    t_rsa_ver = avg(lambda: rsa_pub.verify(rsa_sig, msg, pad, h), n_iter)

    der = serialization.Encoding.DER
    rsa_pub_len = len(rsa_pub.public_bytes(der, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"{'Показател':<30}{'ECC P-256':>14}{'RSA-2048':>14}")
    print("-" * 58)
    print(f"{'Генериране на ключ (ms)':<30}{t_ec_gen:>14.3f}{t_rsa_gen:>14.1f}")
    print(f"{'Подписване (ms)':<30}{t_ec_sign:>14.3f}{t_rsa_sign:>14.3f}")
    print(f"{'Проверка на подпис (ms)':<30}{t_ec_ver:>14.3f}{t_rsa_ver:>14.3f}")
    print(f"{'Публичен ключ (байта)':<30}{len(pub_bytes(ec_pub)):>14}{rsa_pub_len:>14}")
    print(f"{'Дължина на подпис (байта)':<30}{len(ec_sig):>14}{len(rsa_sig):>14}")
    print(f"\n(средно от {n_iter} изпълнения; генериране на RSA ключ - от 5)")


DEMOS = {
    "1": ("Малка елиптична крива (точки и умножение)", demo_toy_curve),
    "2": ("Аритметика върху P-256 (собствена имплементация)", demo_p256_arithmetic),
    "3": ("ECDH + HKDF + AES-256-GCM", demo_ecdh),
    "4": ("Цифров подпис ECDSA", demo_ecdsa),
    "5": ("Сравнение ECC и RSA", demo_benchmark),
}


def menu() -> None:
    while True:
        title("КРИПТОГРАФИЯ НА ЕЛИПТИЧНИ КРИВИ - демонстрационно приложение")
        for key, (name, _) in DEMOS.items():
            print(f"  {key}. {name}")
        print("  6. Криптиране на собствено съобщение (ECDH + AES-GCM)")
        print("  7. Подписване на собствено съобщение (ECDSA)")
        print("  0. Изход")
        choice = input("\nИзбор: ").strip()
        if choice == "0":
            break
        elif choice in DEMOS:
            DEMOS[choice][1]()
        elif choice == "6":
            demo_ecdh(input("Въведете съобщение: ") or "Здравей, свят!")
        elif choice == "7":
            demo_ecdsa(input("Въведете съобщение: ") or "Здравей, свят!")
        else:
            print("Невалиден избор.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--all", action="store_true", help="изпълнява всички демонстрации")
    ap.add_argument("--demo", choices=DEMOS.keys(), help="изпълнява една демонстрация")
    args = ap.parse_args()
    if args.all:
        for _, fn in DEMOS.values():
            fn()
    elif args.demo:
        DEMOS[args.demo][1]()
    else:
        menu()
