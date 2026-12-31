"""Debian installe pycryptodome sous le nom Cryptodome ; l'émulateur importe Crypto."""
import sys

import Cryptodome

sys.modules[__name__] = Cryptodome
