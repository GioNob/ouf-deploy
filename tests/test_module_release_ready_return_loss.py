"""Single missing journal entry at each interruption boundary."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_apply_losses(self):
        self.check_losses("apply")

    def test_failed_apply_losses(self):
        self.check_losses("failed-apply")
