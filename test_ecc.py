"""Автоматични тестове (unittest) за ecc_math.py и за интеграцията с cryptography."""
import os
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import ecc_math as em
from ecc_demo import derive_key, pub_point


def rand_scalar(c):
    return int.from_bytes(os.urandom(32), "big") % (c.n - 1) + 1


class TestToyCurve(unittest.TestCase):
    def test_group_order(self):
        self.assertEqual(len(em.toy_points(em.TOY)) + 1, 19)
        self.assertIsNone(em.scalar_mult(em.TOY, 19, em.TOY.G))

    def test_known_values(self):
        self.assertEqual(em.scalar_mult(em.TOY, 2, em.TOY.G), (6, 3))
        self.assertEqual(em.scalar_mult(em.TOY, 3, em.TOY.G), (10, 6))

    def test_all_results_on_curve(self):
        for k in range(1, 20):
            self.assertTrue(em.is_on_curve(em.TOY, em.scalar_mult(em.TOY, k, em.TOY.G)))


class TestP256(unittest.TestCase):
    c = em.P256

    def test_generator_and_order(self):
        self.assertTrue(em.is_on_curve(self.c, self.c.G))
        self.assertIsNone(em.scalar_mult(self.c, self.c.n, self.c.G))

    def test_identity_and_inverse(self):
        P = em.scalar_mult(self.c, rand_scalar(self.c), self.c.G)
        self.assertEqual(em.point_add(self.c, P, None), P)
        self.assertIsNone(em.point_add(self.c, P, em.point_neg(self.c, P)))

    def test_associativity_and_distributivity(self):
        a, b = rand_scalar(self.c), rand_scalar(self.c)
        A = em.scalar_mult(self.c, a, self.c.G)
        B = em.scalar_mult(self.c, b, self.c.G)
        self.assertEqual(em.point_add(self.c, A, B),
                         em.scalar_mult(self.c, (a + b) % self.c.n, self.c.G))
        self.assertEqual(em.scalar_mult(self.c, b, A), em.scalar_mult(self.c, a, B))

    def test_matches_library_public_key(self):
        d = rand_scalar(self.c)
        lib = pub_point(ec.derive_private_key(d, ec.SECP256R1()).public_key())
        self.assertEqual(em.scalar_mult(self.c, d, self.c.G), lib)
        self.assertEqual(em.montgomery_ladder(self.c, d, self.c.G), lib)


class TestProtocols(unittest.TestCase):
    def test_ecdh_agreement(self):
        a, b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(a.exchange(ec.ECDH(), b.public_key()),
                         b.exchange(ec.ECDH(), a.public_key()))

    def test_ecdh_hkdf_aesgcm(self):
        a, b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        ka = derive_key(a.exchange(ec.ECDH(), b.public_key()))
        kb = derive_key(b.exchange(ec.ECDH(), a.public_key()))
        nonce = os.urandom(12)
        ct = AESGCM(ka).encrypt(nonce, b"hello", None)
        self.assertEqual(AESGCM(kb).decrypt(nonce, ct, None), b"hello")
        with self.assertRaises(InvalidTag):
            AESGCM(kb).decrypt(nonce, ct[:-1] + bytes([ct[-1] ^ 1]), None)

    def test_ecdsa_own_signature_verified_by_library(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        d = priv.private_numbers().private_value
        sig = em.ecdsa_sign(em.P256, d, b"msg")
        priv.public_key().verify(encode_dss_signature(*sig), b"msg", ec.ECDSA(hashes.SHA256()))
        with self.assertRaises(InvalidSignature):
            priv.public_key().verify(encode_dss_signature(*sig), b"msg2", ec.ECDSA(hashes.SHA256()))

    def test_ecdsa_library_signature_verified_by_own(self):
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        priv = ec.generate_private_key(ec.SECP256R1())
        sig = decode_dss_signature(priv.sign(b"msg", ec.ECDSA(hashes.SHA256())))
        Q = pub_point(priv.public_key())
        self.assertTrue(em.ecdsa_verify(em.P256, Q, b"msg", sig))
        self.assertFalse(em.ecdsa_verify(em.P256, Q, b"other", sig))


if __name__ == "__main__":
    unittest.main(verbosity=2)
