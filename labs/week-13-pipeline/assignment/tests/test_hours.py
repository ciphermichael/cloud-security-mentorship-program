import unittest

from hours import text


class HoursTest(unittest.TestCase):
    def test_open_and_closed_days(self):
        self.assertEqual(text("Wednesday"), "9:00 to 19:00")
        self.assertEqual(text("sunday"), "closed")
