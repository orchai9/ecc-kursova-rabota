"""
ecc_math.py - собствена (учебна) имплементация на аритметиката на елиптични криви
над просто поле F_p във форма на Weierstrass: y^2 = x^3 + a*x + b (mod p).

Модулът реализира:
  * проверка дали точка лежи на кривата;
  * събиране и удвояване на точки (афинни координати);
  * умножение на точка по скалар (Double-and-Add и Montgomery ladder);
  * ECDSA подписване и проверка (за сравнение с библиотеката cryptography).

ВНИМАНИЕ: кодът е с образователна цел и не е устойчив на атаки по странични
канали. За реална употреба се ползва библиотеката cryptography.
"""
import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]   # None представлява точката в безкрайността O


@dataclass(frozen=True)
class Curve:
    name: str
    p: int          # модул на крайното поле
    a: int
    b: int
    G: Tuple[int, int]   # базова точка
    n: int          # ред на базовата точка
    h: int = 1      # кофактор


# Малка "играчка" крива за илюстрация: y^2 = x^3 + 2x + 2 (mod 17), #E = 19 [Paar & Pelzl]
TOY = Curve("y^2 = x^3 + 2x + 2 (mod 17)", p=17, a=2, b=2, G=(5, 1), n=19)

# NIST P-256 (secp256r1) - параметри съгласно NIST SP 800-186 / SEC 2
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256 = Curve(
    "NIST P-256 (secp256r1)",
    p=_P256_P,
    a=_P256_P - 3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)


def inv_mod(x: int, p: int) -> int:
    """Мултипликативно обратно число по модул p (разширен алгоритъм на Евклид)."""
    return pow(x, -1, p)


def is_on_curve(c: Curve, P: Point) -> bool:
    if P is None:
        return True
    x, y = P
    return (y * y - (x ** 3 + c.a * x + c.b)) % c.p == 0


def point_neg(c: Curve, P: Point) -> Point:
    return None if P is None else (P[0], (-P[1]) % c.p)


def point_add(c: Curve, P: Point, Q: Point) -> Point:
    """Събиране на две точки (включително удвояване и неутрален елемент)."""
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return None                                   # P + (-P) = O
    if P == Q:
        lam = (3 * x1 * x1 + c.a) * inv_mod(2 * y1, c.p) % c.p      # допирателна
    else:
        lam = (y2 - y1) * inv_mod(x2 - x1, c.p) % c.p               # секуща
    x3 = (lam * lam - x1 - x2) % c.p
    y3 = (lam * (x1 - x3) - y1) % c.p
    return (x3, y3)


def scalar_mult(c: Curve, k: int, P: Point) -> Point:
    """Double-and-Add (отляво надясно): Q = k*P."""
    if k < 0:
        return scalar_mult(c, -k, point_neg(c, P))
    R: Point = None
    for bit in bin(k)[2:]:
        R = point_add(c, R, R)             # удвояване
        if bit == "1":
            R = point_add(c, R, P)         # събиране
    return R


def montgomery_ladder(c: Curve, k: int, P: Point) -> Point:
    """Montgomery ladder: за всеки бит се изпълняват и събиране, и удвояване."""
    R0, R1 = None, P
    for bit in bin(k)[2:]:
        if bit == "0":
            R1 = point_add(c, R0, R1)
            R0 = point_add(c, R0, R0)
        else:
            R0 = point_add(c, R0, R1)
            R1 = point_add(c, R1, R1)
    return R0


def toy_points(c: Curve):
    """Всички афинни точки на малка крива (пълно изброяване)."""
    return [(x, y) for x in range(c.p) for y in range(c.p) if is_on_curve(c, (x, y))]


# ---------------------------------------------------------------- ECDSA ---
def _hash_to_int(c: Curve, msg: bytes) -> int:
    digest = hashlib.sha256(msg).digest()
    z = int.from_bytes(digest, "big")
    extra = len(digest) * 8 - c.n.bit_length()
    return z >> extra if extra > 0 else z


def ecdsa_sign(c: Curve, d: int, msg: bytes) -> Tuple[int, int]:
    z = _hash_to_int(c, msg)
    while True:
        k = secrets.randbelow(c.n - 1) + 1          # еднократно (nonce) k
        R = scalar_mult(c, k, c.G)
        r = R[0] % c.n
        if r == 0:
            continue
        s = inv_mod(k, c.n) * (z + r * d) % c.n
        if s != 0:
            return r, s


def ecdsa_verify(c: Curve, Q: Point, msg: bytes, sig: Tuple[int, int]) -> bool:
    r, s = sig
    if not (1 <= r < c.n and 1 <= s < c.n):
        return False
    z = _hash_to_int(c, msg)
    w = inv_mod(s, c.n)
    u1, u2 = z * w % c.n, r * w % c.n
    X = point_add(c, scalar_mult(c, u1, c.G), scalar_mult(c, u2, Q))
    return X is not None and X[0] % c.n == r
