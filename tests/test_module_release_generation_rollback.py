"""Interruption matrix for rollback."""
import unittest

from module_generation_matrix import matrix


@matrix("rollback")
class Effects(unittest.TestCase):
    pass
