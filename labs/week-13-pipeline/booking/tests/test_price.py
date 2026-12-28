import unittest

from price import price


class PriceTest(unittest.TestCase):
    def test_family(self):
        self.assertEqual(price(2, 1), 3100)

    def test_negative_numbers_are_refused(self):
        with self.assertRaises(ValueError):
            price(-1, 0)
