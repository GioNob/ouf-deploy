"""Single missing journal entry at each interruption boundary."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_return_losses(self):
        self.check_losses("return")
