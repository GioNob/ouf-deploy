"""Independent return cases: boundaries."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_DEP_58Q_02_apply_boundaries_then_interrupted_approved_return(self):
        self.matrix(self.apply_points(), applying=True)

    def test_DEP_58Q_03_ready_return_boundaries(self):
        self.matrix(self.return_points(), applying=False)
