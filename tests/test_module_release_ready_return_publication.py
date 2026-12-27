"""Independent return cases: publication."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_DEP_58Q_16_review_and_ready_publication(self):
        self.ready_publication("none")

    def test_DEP_58QM_08_spring_ready_publication(self):
        self.ready_publication("spring-proof")

    def test_spring_reader_publication(self):
        self.ready_publication("spring-reader")
