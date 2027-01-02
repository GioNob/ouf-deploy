"""Independent return cases: spring."""
import unittest
from module_release_return_cases import ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_DEP_58QL_17_spring_losses_at_shared_interruption_points(self):
        self.spring_shared_losses(after_candidate_stop=False)

    def test_DEP_58QM_06_spring_journal_after_candidate_stop(self):
        self.spring_shared_losses(after_candidate_stop=True)
