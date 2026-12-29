"""Interruption matrix for migrate."""
import unittest

from module_generation_matrix import matrix


@matrix("migrate")
class Effects(unittest.TestCase):
    pass
