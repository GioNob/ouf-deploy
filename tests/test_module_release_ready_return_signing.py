"""Independent return cases: signing."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_signed_ready_before_result_republication_single_loss_matrix(self):
        self.signed_republication("none")

    def test_DEP_58QM_07_signed_spring_before_republication(self):
        for profile in ("spring-proof", "spring-reader"):
            self.signed_republication(profile)
